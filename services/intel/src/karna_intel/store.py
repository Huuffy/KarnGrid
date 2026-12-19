"""The merged, enriched, deduplicated intel feed and the per-scope fleet index used for relevance.

Base items (real, lake): intel__intel_item (news, vendor PSIRT, NVD, OSV), cyber__csaf_advisory (CISA ICS CSAF, CVEs from
cyber__csaf_vulnerability) and cyber__certin_ciad (CERT-In advisories). Ingested items (SQLite in_item) come from
recorded-snapshot replays or pushed feed bodies. Everything is enriched with the CSAF vendor vocabulary and
deduplicated once per (lake snapshot, ingest version).
"""
from __future__ import annotations

import json
import re
import threading
import tomllib
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any

from karna_common.settings import ROOT
from karna_contracts import Scope

from .enrich import Vocab, dedupe, enrich
from .lakeviews import Lake
from .relevance import FleetIndex


def _iso(v: Any) -> Any:
    if isinstance(v, datetime):
        return (v if v.tzinfo else v.replace(tzinfo=timezone.utc)).astimezone(timezone.utc).isoformat()
    if isinstance(v, date):
        return datetime(v.year, v.month, v.day, tzinfo=timezone.utc).isoformat()
    return v


def load_targets() -> dict[str, dict[str, Any]]:
    p = ROOT / "config" / "devsecops" / "targets.toml"
    if not p.exists():
        return {}
    with open(p, "rb") as f:
        return tomllib.load(f).get("targets", {})


def sbom_purls(target: str) -> list[str]:
    """purls from the latest CycloneDX SBOM the devsecops scans wrote for a target (if any)."""
    p = ROOT / "store" / "devsecops" / "sbom" / f"{target}.cdx.json"
    if not p.exists():
        return []
    try:
        doc = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    return [c["purl"] for c in doc.get("components", []) if c.get("purl")]


class ItemStore:
    def __init__(self, lake: Lake, repo: Any):
        self.lake, self.repo = lake, repo
        self._lock = threading.Lock()
        self._key: Any = None
        self._items: list[dict[str, Any]] = []
        self._vocab: Vocab | None = None
        self._fleet: dict[Any, FleetIndex] = {}

    # ---------------- vocabulary + base items
    def vocab(self) -> Vocab:
        if self._vocab is None:
            self._vocab = Vocab.build((r["vendor_raw"], r["vendor"]) for r in self.lake.sql_public(
                "SELECT vendor_raw, vendor FROM cyber__csaf_vendor_map"))
        return self._vocab

    def base_items(self) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for r in self.lake.sql_public(
                "SELECT id, source, kind, published, title, url, summary, cves, vendors, products, cwes, techniques, "
                "categories, purls FROM intel__intel_item"):
            aliases = re.findall(r"\b(?:SSA|SSB|ICSA|ICSMA|GHSA)-[0-9A-Za-z\-]+", r["title"] or "")[:3]
            out.append({k: _iso(v) for k, v in r.items()} | {"aliases": [a.upper() for a in aliases], "severity": None,
                                                           "cvss": None, "dataset": "intel/intel_item"})
        for r in self.lake.sql_public(
                "SELECT a.advisory_id, a.title, a.published, a.url, a.summary, a.vendors, a.sector_tags, a.countries, "
                "list(DISTINCT v.cve) FILTER (WHERE v.cve IS NOT NULL) AS cves, max(v.cvss_v3_base) AS cvss, "
                "list(DISTINCT v.cwe_id) FILTER (WHERE v.cwe_id IS NOT NULL) AS cwes "
                "FROM cyber__csaf_advisory a LEFT JOIN cyber__csaf_vulnerability v USING (advisory_id) "
                "GROUP BY ALL"):
            out.append({"id": r["advisory_id"], "source": "cisa_csaf", "kind": "ics_advisory",
                        "published": _iso(r["published"]), "title": f"{r['advisory_id']}: {r['title']}", "url": r["url"],
                        "summary": (r["summary"] or "")[:600], "cves": r["cves"] or [], "vendors": r["vendors"] or [],
                        "products": [], "cwes": r["cwes"] or [], "techniques": [],
                        "categories": [f"sector:{s}" for s in r["sector_tags"] or []], "purls": [],
                        "aliases": [r["advisory_id"]], "cvss": r["cvss"], "severity": None,
                        "dataset": "cyber/csaf_advisory"})
        for r in self.lake.sql_public(
                "SELECT code, title, issued, severity, software_affected, overview, vendor_information, cves, url "
                "FROM cyber__certin_ciad"):
            out.append({"id": r["code"], "source": "certin", "kind": "certin_advisory", "published": _iso(r["issued"]),
                        "title": f"{r['code']}: {r['title']}", "url": r["url"], "summary": (r["overview"] or "")[:600],
                        "cves": r["cves"] or [], "vendors": [], "products": [], "cwes": [], "techniques": [],
                        "categories": [], "purls": [], "aliases": [r["code"]], "cvss": None,
                        "severity": (r["severity"] or "").lower() or None,
                        "software_affected": r["software_affected"], "_entity_text": r["vendor_information"] or "",
                        "dataset": "cyber/certin_ciad"})
        return out

    def all_items(self) -> list[dict[str, Any]]:
        key = (str(self.lake.path), self.repo.version() if self.repo else None)
        with self._lock:
            if key != self._key:
                v = self.vocab()
                ingested = self.repo.items() if self.repo else []
                merged = dedupe([enrich(i, v) for i in ingested + self.base_items()])
                merged.sort(key=lambda i: i.get("published") or "", reverse=True)
                self._items, self._key = merged, key
            return self._items

    def get(self, item_id: str) -> dict[str, Any] | None:
        u = item_id.upper()
        return next((i for i in self.all_items() if i["id"] == item_id or item_id in i.get("merged_ids", [])
                     or u in (i.get("aliases") or [])), None)

    # ---------------- fleet index (scoped)
    def fleet(self, scope: Scope) -> FleetIndex:
        key = (str(self.lake.path), scope)
        with self._lock:
            hit = self._fleet.get(key)
        if hit is not None:
            return hit
        fx = FleetIndex()
        for r in self.lake.sql_scoped("fleet__device_vulnerability", scope, "device_id, cve",
                                      tail="AND coalesce(vex_status, 'affected') NOT IN ('not_affected', 'fixed')"):
            fx.cve_devices.setdefault(r["cve"], set()).add(r["device_id"])
        for r in self.lake.sql_scoped("fleet__device", scope, "vendor, model, count(*) AS n",
                                      tail="GROUP BY vendor, model"):
            fx.model_devices[(r["vendor"], r["model"])] = r["n"]
            fx.vendor_devices[r["vendor"]] = fx.vendor_devices.get(r["vendor"], 0) + r["n"]
            if r["model"]:
                fx.vendor_models.setdefault(r["vendor"], []).append(r["model"])
        fx.ot_devices = self.lake.sql_scoped("fleet__device", scope, "count(*) AS n",
                                             tail="AND purdue_level <= 2")[0]["n"]
        for name, t in load_targets().items():
            for p in list(t.get("packages", [])) + sbom_purls(name):
                fx.purl_repos.setdefault(p.split("@", 1)[0].lower(), []).append(name)
        with self._lock:
            if len(self._fleet) >= 6:
                self._fleet.pop(next(iter(self._fleet)))
            self._fleet[key] = fx
        return fx
