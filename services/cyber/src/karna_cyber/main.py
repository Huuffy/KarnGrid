"""cyber service (port 8007, WP-S7).

Run: .venv/Scripts/python -m uvicorn karna_cyber.main:build_app --factory --host 127.0.0.1 --port 8007

- Vulnerability correlation: device -> firmware/CSAF product -> CVE (fleet__device_vulnerability), VEX applied
  (dataset vex_status + CSAF known_not_affected/fixed for the device's product), enriched with EPSS, KEV (due date,
  required action), CSAF advisory + remediation text and CERT-In CIAD references; remediation SLA.
- Device posture hygiene score (formula in karna_cyber.domain), supply-chain scorecards and SBOM/HBOM coverage,
  the firmware install gate (ledger + vendor signature; ledger down = 'unverified'), and internet exposure paths
  over fleet__topology_edge.
Every read is scoped through LakeReader; out-of-scope devices are 404.
"""
from __future__ import annotations

import os
import re
from contextlib import asynccontextmanager
from datetime import date, datetime, timezone
from functools import lru_cache
from typing import Any, Literal

import asyncio
import httpx
from fastapi import Depends, FastAPI, HTTPException, Query as Q, Request
from pydantic import BaseModel, ConfigDict, Field

from karna_common.app import create_app
from karna_common.audit import AuditLog
from karna_common.auth import Principal, require
from karna_common.bus import Bus
from karna_common.lake import LakeReader, Query
from karna_common.oltp import Oltp
from karna_common.service_auth import service_token
from karna_common.settings import load_toml
from karna_contracts import Scope, ScopeLevel

from . import domain
from .lakeviews import Lake, NotEvaluated, missing_views, not_evaluated_http
from .repo import CyberRepo

DEV_ID = re.compile(r"^[A-Za-z0-9_\-:.]{3,64}$")
CVE_ID = re.compile(r"^CVE-\d{4}-\d{4,7}$")
HEX64 = re.compile(r"^[0-9a-f]{64}$")
ADV_ID = re.compile(r"^[A-Za-z0-9_\-.]{3,48}$")
PROVENANCE = "fleet: synthetic on real assets (WP-D3); CVE/KEV/EPSS/CSAF/CIAD: real"


class InstallCheckIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    device_id: str = Field(pattern=DEV_ID.pattern)
    sha256: str = Field(pattern=r"^(0x)?[0-9a-fA-F]{64}$")


def _scope_key(s: Scope) -> tuple[str, str]:
    return (s.level.value if hasattr(s.level, "value") else str(s.level), s.code)


def _iso(v: Any) -> Any:
    return v.isoformat() if isinstance(v, (date, datetime)) else v


class LedgerClient:
    """Reads ledger firmware status. The caller's bearer token is forwarded (ledger's /verify routes require
    ledger:read) together with a cyber service token in X-Karna-Service; any failure -> None (= unverified)."""

    def __init__(self, base_url: str | None = None, timeout: float = 4.0, transport: Any = None):
        self.base = (base_url or os.environ.get("KARNA_LEDGER_URL") or "http://127.0.0.1:8011").rstrip("/")
        self.timeout, self.transport = timeout, transport

    def verify_firmware(self, sha256: str, bearer: str | None) -> tuple[dict[str, Any] | None, str | None]:
        headers = {"X-Karna-Service": service_token("cyber", "ledger")}
        if bearer:
            headers["Authorization"] = bearer
        try:
            with httpx.Client(timeout=self.timeout, transport=self.transport) as c:
                r = c.get(f"{self.base}/verify/firmware/{sha256}", headers=headers)
            if r.status_code != 200:
                return None, f"ledger HTTP {r.status_code}"
            body = r.json()
            if not isinstance(body, dict) or "trusted" not in body:
                return None, "ledger response without a trust verdict"
            return body, None
        except (httpx.HTTPError, ValueError) as e:
            return None, f"{type(e).__name__}"


def build_app(lake: LakeReader | None = None, oltp: Oltp | None = None, bus: Any = None,
              ledger: LedgerClient | None = None, today: date | None = None, run_background: bool = True) -> FastAPI:
    reader = lake or LakeReader()
    L = Lake(reader)
    oltp = oltp or Oltp()
    bus = bus or Bus(oltp, "cyber")
    audit = AuditLog(oltp, "cyber")
    repo = CyberRepo(oltp)
    ledger = ledger or LedgerClient()
    cfg = load_toml("thresholds")["cyber"]

    def _today() -> date:
        return today or datetime.now(timezone.utc).date()

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        tasks = [asyncio.create_task(bus.relay_forever())] if run_background and hasattr(bus, "relay_forever") else []
        yield
        for t in tasks:
            t.cancel()

    app = create_app("cyber", lifespan=lifespan, ready_checks={"lake_views": lambda: not missing_views()})

    def guard(fn):
        try:
            return fn()
        except NotEvaluated as e:
            raise not_evaluated_http(e) from None

    # ---------------------------------------------------------------- lake helpers
    def device_or_404(p: Principal, device_id: str) -> dict[str, Any]:
        if not DEV_ID.match(device_id):
            raise HTTPException(422, detail="bad device id")
        rows = L.scoped("fleet__device", p.scope, Query(where="device_id = ?", params=[device_id], limit=1))
        if not rows:
            raise HTTPException(404, detail="not_found")  # out of scope looks identical to missing
        return rows[0]

    def cve_meta(cves: list[str]) -> dict[str, dict[str, Any]]:
        if not cves:
            return {}
        rows = L.sql_public(
            "SELECT cve, cvss, cvss_v3, nvd_cvss3, epss, epss_percentile, kev, kev_date_added, kev_due_date, "
            "kev_ransomware, csaf_advisories, csaf_vendors, cwes, certin_ciad, has_csaf_remediation, "
            "has_csaf_vendor_fix FROM cyber__cve WHERE cve IN (SELECT unnest(?))", [cves])
        return {r["cve"]: r for r in rows}

    def kev_rows(cves: list[str]) -> dict[str, dict[str, Any]]:
        if not cves:
            return {}
        rows = L.sql_public("SELECT cve, vendor_project, product, vulnerability_name, date_added, due_date, "
                            "required_action, known_ransomware_campaign_use, short_description FROM cyber__kev "
                            "WHERE cve IN (SELECT unnest(?))", [cves])
        return {r["cve"]: r for r in rows}

    def epss_rows(cves: list[str]) -> dict[str, dict[str, Any]]:
        if not cves:
            return {}
        rows = L.sql_public("SELECT cve, epss, percentile, score_date, model_version FROM cyber__epss "
                            "WHERE cve IN (SELECT unnest(?))", [cves])
        return {r["cve"]: r for r in rows}

    def ciad_rows(cves: list[str]) -> dict[str, list[dict[str, Any]]]:
        out: dict[str, list[dict[str, Any]]] = {}
        if not cves:
            return out
        for r in L.sql_public("SELECT code, cve, issued, severity FROM cyber__certin_ciad_cve "
                              "WHERE cve IN (SELECT unnest(?)) ORDER BY issued DESC", [cves]):
            out.setdefault(r["cve"], []).append({"code": r["code"], "issued": _iso(r["issued"]), "severity": r["severity"]})
        return out

    def adv_published(advs: list[str]) -> dict[str, Any]:
        if not advs:
            return {}
        return {r["advisory_id"]: r["published"] for r in L.sql_public(
            "SELECT advisory_id, published FROM cyber__csaf_advisory WHERE advisory_id IN (SELECT unnest(?))", [advs])}

    def clock_start(first_seen: Any, release: Any, published: Any) -> tuple[Any, str]:
        """SLA clock: the device's first_seen, else the CVE release date, else the CSAF advisory publication."""
        if first_seen:
            return domain._d(first_seen), "first_seen"
        if release:
            return domain._d(release), "release_date"
        return domain._d(published), "advisory_published"

    def enrich(cve: str, m: dict[str, Any] | None, kev: dict[str, Any] | None, ep: dict[str, Any] | None,
               ciad: list[dict[str, Any]] | None) -> dict[str, Any]:
        m = m or {}
        cvss = m.get("cvss")
        return {
            "cve": cve, "cvss": cvss, "severity": domain.severity(cvss), "cwes": m.get("cwes") or [],
            "epss": (ep or {}).get("epss", m.get("epss")), "epss_percentile": (ep or {}).get("percentile", m.get("epss_percentile")),
            "epss_date": _iso((ep or {}).get("score_date")),
            "kev": bool(m.get("kev")), "kev_due_date": _iso((kev or {}).get("due_date") or m.get("kev_due_date")),
            "kev_date_added": _iso((kev or {}).get("date_added") or m.get("kev_date_added")),
            "kev_required_action": (kev or {}).get("required_action"),
            "kev_ransomware": (kev or {}).get("known_ransomware_campaign_use") or m.get("kev_ransomware"),
            "csaf_advisories": m.get("csaf_advisories") or [], "has_vendor_fix": bool(m.get("has_csaf_vendor_fix")),
            "certin_ciad": ciad or [{"code": c} for c in (m.get("certin_ciad") or [])],
            "certin_advised": bool(ciad or m.get("certin_ciad")),
        }

    @lru_cache(maxsize=8)
    def vuln_index(path: str, key: tuple[str, str], scope: Scope) -> dict[str, Any]:
        """Per-CVE aggregates for one scope over one snapshot (immutable, so cached by snapshot path)."""
        pairs = L.sql_scoped("fleet__device_vulnerability", scope,
                             "device_id, cve, advisory_id, coalesce(first_seen, release_date) AS first_seen, cvss_v3_base",
                             tail="AND coalesce(vex_status, 'affected') NOT IN ('not_affected', 'fixed')")
        crit = {r["device_id"] for r in L.sql_scoped("fleet__device", scope, "device_id",
                                                       tail="AND criticality >= ?", params=[cfg["sla_crit_min"]])}
        cves = sorted({r["cve"] for r in pairs})
        meta = cve_meta(cves)
        pub = adv_published(sorted({r["advisory_id"] for r in pairs}))
        today_ = _today()
        per: dict[str, dict[str, Any]] = {}
        adv_devices: dict[str, set[str]] = {}
        breached_devices: set[str] = set()
        for r in pairs:
            start, _src = clock_start(r["first_seen"], None, pub.get(r["advisory_id"]))
            c = per.setdefault(r["cve"], {"devices": set(), "crit_devices": set(), "advisories": set(),
                                          "first_seen": start, "sla": None, "cvss_dv": r["cvss_v3_base"]})
            c["devices"].add(r["device_id"])
            if r["device_id"] in crit:
                c["crit_devices"].add(r["device_id"])
            c["advisories"].add(r["advisory_id"])
            adv_devices.setdefault(r["advisory_id"], set()).add(r["device_id"])
            if start and (c["first_seen"] is None or start < c["first_seen"]):
                c["first_seen"] = start
            m = meta.get(r["cve"], {})
            cv = m.get("cvss") if m.get("cvss") is not None else r["cvss_v3_base"]
            s = domain.sla(cvss=cv, kev=bool(m.get("kev")),
                           criticality=cfg["sla_crit_min"] if r["device_id"] in crit else 0,
                           first_seen=start, today=today_, cfg=cfg)
            if s["state"] == "breached":
                breached_devices.add(r["device_id"])
            prev = c["sla"]
            if prev is None or (s["days_left"] is not None and (prev["days_left"] is None or s["days_left"] < prev["days_left"])):
                c["sla"] = s
        rows = []
        for cve, c in per.items():
            m = meta.get(cve, {})
            cv = m.get("cvss") if m.get("cvss") is not None else c["cvss_dv"]
            rows.append({"cve": cve, "n_devices": len(c["devices"]), "n_critical_assets": len(c["crit_devices"]),
                         "advisories": sorted(c["advisories"]), "sla_clock_start": _iso(c["first_seen"]),
                         "cvss": cv, "cvss_source": "nvd/csaf (cyber__cve)" if m.get("cvss") is not None else "csaf (device row)",
                         "severity": domain.severity(cv), "epss": m.get("epss"),
                         "epss_percentile": m.get("epss_percentile"), "kev": bool(m.get("kev")),
                         "kev_due_date": _iso(m.get("kev_due_date")), "certin_ciad": m.get("certin_ciad") or [],
                         "has_vendor_fix": bool(m.get("has_csaf_vendor_fix")), "cwes": m.get("cwes") or [],
                         "sla": c["sla"]})
        rows.sort(key=lambda r: (not r["kev"], -(r["cvss"] or 0), -(r["epss"] or 0), -r["n_devices"]))
        return {"rows": rows, "adv_devices": {k: len(v) for k, v in adv_devices.items()},
                "devices_affected": len({r["device_id"] for r in pairs}), "breached_devices": len(breached_devices),
                "missing_cve_meta": sorted(set(cves) - set(meta))}

    def vindex(p: Principal) -> dict[str, Any]:
        return vuln_index(str(L.path), _scope_key(p.scope), p.scope)

    # ---------------------------------------------------------------- vulnerabilities
    @app.get("/vulnerabilities")
    def vulnerabilities(kev: bool | None = None, severity: str | None = Q(None, pattern="^(critical|high|medium|low|unknown)$"),
                        sla: str | None = Q(None, pattern="^(breached|due_soon|open)$"),
                        certin: bool | None = None, q: str | None = Q(None, max_length=64),
                        limit: int = Q(100, ge=1, le=1000), offset: int = Q(0, ge=0),
                        p: Principal = Depends(require("cyber:read"))) -> dict[str, Any]:
        def run():
            idx = vindex(p)
            rows = idx["rows"]
            if kev is not None:
                rows = [r for r in rows if r["kev"] == kev]
            if severity:
                rows = [r for r in rows if r["severity"] == severity]
            if sla:
                rows = [r for r in rows if r["sla"] and r["sla"]["state"] == sla]
            if certin is not None:
                rows = [r for r in rows if bool(r["certin_ciad"]) == certin]
            if q:
                ql = q.lower()
                rows = [r for r in rows if ql in r["cve"].lower() or any(ql in a.lower() for a in r["advisories"])]
            return {"provenance": PROVENANCE, "total": len(rows), "items": rows[offset:offset + limit]}
        return guard(run)

    @app.get("/vulnerabilities/summary")
    def vuln_summary(p: Principal = Depends(require("cyber:read"))) -> dict[str, Any]:
        def run():
            idx = vindex(p)
            sev: dict[str, int] = {}
            sla_states: dict[str, int] = {}
            for r in idx["rows"]:
                sev[r["severity"]] = sev.get(r["severity"], 0) + 1
                st = (r["sla"] or {}).get("state", "not_evaluated")
                sla_states[st] = sla_states.get(st, 0) + 1
            return {"provenance": PROVENANCE, "cves": len(idx["rows"]), "devices_affected": idx["devices_affected"],
                    "devices_with_breached_sla": idx["breached_devices"], "by_severity": sev, "by_sla_state": sla_states,
                    "kev_cves": sum(r["kev"] for r in idx["rows"]),
                    "certin_advised_cves": sum(bool(r["certin_ciad"]) for r in idx["rows"]),
                    "kev_on_critical_assets": sum(1 for r in idx["rows"] if r["kev"] and r["n_critical_assets"]),
                    "cves_without_reference_row": idx["missing_cve_meta"],
                    "sla_policy": {"kev_or_critical_on_criticality_ge": cfg["sla_crit_min"],
                                   "days": cfg["sla_kev_or_critical_on_crit_days"], "bands": cfg["sla_days"],
                                   "source": "CEA Cyber Security Regulations 2021 Art 14(b); bands utility practice"}}
        return guard(run)

    @app.get("/vulnerabilities/{cve}")
    def vulnerability(cve: str, device_limit: int = Q(200, ge=1, le=2000),
                      p: Principal = Depends(require("cyber:read"))) -> dict[str, Any]:
        if not CVE_ID.match(cve):
            raise HTTPException(422, detail="bad CVE id")

        def run():
            m = cve_meta([cve]).get(cve)
            if m is None:
                raise HTTPException(404, detail="not_found")
            out = enrich(cve, m, kev_rows([cve]).get(cve), epss_rows([cve]).get(cve), ciad_rows([cve]).get(cve))
            out["csaf"] = L.sql_public(
                "SELECT advisory_id, title, cwe_id, cwe_name, cvss_v3_base, cvss_v3_vector, cvss_v3_severity, "
                "release_date FROM cyber__csaf_vulnerability WHERE cve = ? ORDER BY advisory_id", [cve])
            out["remediations"] = _dedupe_rem(L.sql_public(
                "SELECT advisory_id, category, details, url, date FROM cyber__csaf_remediation WHERE cve = ? "
                "ORDER BY advisory_id, rem_idx", [cve]))
            devs = L.sql_scoped("fleet__device_vulnerability", p.scope, "device_id, advisory_id, vex_status, first_seen, sldc_code",
                                params=[cve, device_limit], tail="AND cve = ? ORDER BY device_id LIMIT ?")
            out["affected_devices_in_scope"] = [{k: _iso(v) for k, v in d.items()} for d in devs]
            return out
        return guard(run)

    def _dedupe_rem(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        seen, out = set(), []
        for r in rows:
            k = (r["category"], (r["details"] or "").strip()[:300])
            if k in seen:
                continue
            seen.add(k)
            out.append(r)
        return out

    # ---------------------------------------------------------------- devices
    @app.get("/devices/{device_id}/vulnerabilities")
    def device_vulns(device_id: str, p: Principal = Depends(require("cyber:read"))) -> dict[str, Any]:
        def run():
            dev = device_or_404(p, device_id)
            rows = L.scoped("fleet__device_vulnerability", p.scope,
                            Query(where="device_id = ?", params=[device_id], order_by="cve", limit=5000))
            cves = sorted({r["cve"] for r in rows})
            advs = sorted({r["advisory_id"] for r in rows})
            meta, kev, ep, ciad = cve_meta(cves), kev_rows(cves), epss_rows(cves), ciad_rows(cves)
            pub = adv_published(advs)
            # CSAF product status for this device's product (VEX from the vendor advisory)
            pids = {(r["advisory_id"]): r["product_id"] for r in L.sql_public(
                "SELECT advisory_id, product_id FROM cyber__csaf_product WHERE advisory_id IN (SELECT unnest(?)) "
                "AND full_name = ?", [advs, dev["csaf_product"]])} if advs and dev.get("csaf_product") else {}
            status: dict[tuple[str, str], str] = {}
            for v in L.sql_public("SELECT advisory_id, cve, known_affected, fixed, known_not_affected FROM "
                                  "cyber__csaf_vulnerability WHERE advisory_id IN (SELECT unnest(?))", [advs]) if advs else []:
                pid = pids.get(v["advisory_id"])
                if not pid:
                    continue
                if pid in (v["known_not_affected"] or []):
                    status[(v["advisory_id"], v["cve"])] = "not_affected"
                elif pid in (v["fixed"] or []):
                    status[(v["advisory_id"], v["cve"])] = "fixed"
                elif pid in (v["known_affected"] or []):
                    status[(v["advisory_id"], v["cve"])] = "known_affected"
            rems: dict[str, list[dict[str, Any]]] = {}
            for r in L.sql_public("SELECT advisory_id, cve, category, details, url, product_ids FROM cyber__csaf_remediation "
                                  "WHERE cve IN (SELECT unnest(?)) ORDER BY rem_idx", [cves]) if cves else []:
                pid = pids.get(r["advisory_id"])
                if pid and r["product_ids"] and pid not in r["product_ids"]:
                    continue
                rems.setdefault(r["cve"], []).append({k: r[k] for k in ("advisory_id", "category", "details", "url")})
            items, excluded = [], []
            for r in rows:
                csaf_status = status.get((r["advisory_id"], r["cve"]))
                vex = r.get("vex_status") or "affected"
                row = enrich(r["cve"], meta.get(r["cve"]), kev.get(r["cve"]), ep.get(r["cve"]), ciad.get(r["cve"]))
                if row["cvss"] is None and r.get("cvss_v3_base") is not None:
                    row["cvss"], row["severity"] = r["cvss_v3_base"], domain.severity(r["cvss_v3_base"])
                start, src = clock_start(r["first_seen"], r.get("release_date"), pub.get(r["advisory_id"]))
                row |= {"advisory_id": r["advisory_id"], "via": r["via"], "vex_status": vex, "csaf_product_status": csaf_status,
                        "first_seen": _iso(r["first_seen"]), "sla_clock_start": _iso(start), "sla_clock_source": src,
                        "remediations": _dedupe_rem(rems.get(r["cve"], []))[:5],
                        "sla": domain.sla(cvss=row["cvss"], kev=row["kev"], criticality=dev.get("criticality"),
                                          first_seen=start, today=_today(), cfg=cfg)}
                (excluded if vex in ("not_affected", "fixed") or csaf_status in ("not_affected", "fixed") else items).append(row)
            items.sort(key=lambda x: (not x["kev"], -(x["cvss"] or 0)))
            return {"device": _device_summary(dev), "provenance": PROVENANCE, "vulnerabilities": items,
                    "excluded_by_vex": excluded,
                    "correlation": "device.csaf_product -> CSAF product tree -> CVE (fleet__device_vulnerability)"}
        return guard(run)

    def _device_summary(d: dict[str, Any]) -> dict[str, Any]:
        keys = ("device_id", "class", "name", "site_id", "region", "sldc_code", "criticality", "vendor", "model",
                "csaf_product", "firmware_version", "firmware_date", "firmware_sha256", "network_zone", "purdue_level",
                "lon", "lat", "provenance")
        return {k: _iso(d.get(k)) for k in keys}

    @app.get("/devices/{device_id}/posture")
    def device_posture(device_id: str, p: Principal = Depends(require("cyber:read"))) -> dict[str, Any]:
        def run():
            d = device_or_404(p, device_id)
            inputs = {k: d.get(k) for k in ("default_creds_changed", "protocols", "protocols_secured", "open_ports",
                                            "firmware_signed", "eol", "internet_exposed", "vendor_remote_access",
                                            "logging_capable", "ntp_source", "patch_lag_days")}
            return {"device": _device_summary(d), "posture": domain.posture(d, cfg), "inputs": inputs,
                    "provenance": d.get("provenance")}
        return guard(run)

    POSTURE_COLS = ["device_id", "class", "sldc_code", "region", "default_creds_changed", "protocols", "protocols_secured",
                    "open_ports", "firmware_signed", "eol", "internet_exposed", "vendor_remote_access", "logging_capable",
                    "ntp_source"]

    @lru_cache(maxsize=8)
    def posture_index(path: str, key: tuple[str, str], scope: Scope) -> list[tuple[str, str, str, float, str, tuple[str, ...]]]:
        rows = L.sql_scoped("fleet__device", scope, ", ".join(POSTURE_COLS))
        out = []
        for r in rows:
            ps = domain.posture(r, cfg)
            out.append((r["device_id"], r["class"], r["sldc_code"], ps["score"], ps["band"],
                        tuple(f["factor"] for f in ps["factors"])))
        return out

    @app.get("/posture")
    def posture(group_by: Literal["class", "sldc_code"] = "class", worst: int = Q(20, ge=0, le=200),
                p: Principal = Depends(require("cyber:read"))) -> dict[str, Any]:
        def run():
            idx = posture_index(str(L.path), _scope_key(p.scope), p.scope)
            groups: dict[str, dict[str, Any]] = {}
            factors: dict[str, int] = {}
            for dev_id, cls, area, score, band, fs in idx:
                g = groups.setdefault(cls if group_by == "class" else (area or "?"),
                                      {"n": 0, "sum": 0.0, "green": 0, "amber": 0, "red": 0})
                g["n"] += 1
                g["sum"] += score
                g[band] += 1
                for f in fs:
                    factors[f] = factors.get(f, 0) + 1
            out = [{"key": k, "devices": g["n"], "avg_score": round(g["sum"] / g["n"], 1), "green": g["green"],
                    "amber": g["amber"], "red": g["red"]} for k, g in groups.items()]
            out.sort(key=lambda x: x["avg_score"])
            worst_rows = sorted(idx, key=lambda t: t[3])[:worst]
            return {"provenance": "fleet attributes: synthetic (WP-D3)", "devices": len(idx), "groups": out,
                    "factor_counts": dict(sorted(factors.items(), key=lambda kv: -kv[1])),
                    "worst": [{"device_id": t[0], "class": t[1], "sldc_code": t[2], "score": t[3], "band": t[4],
                               "factors": list(t[5])} for t in worst_rows],
                    "formula": "100 - sum(penalties); see GET /posture/formula"}
        return guard(run)

    @app.get("/posture/formula")
    def posture_formula(_: Principal = Depends(require("cyber:read"))) -> dict[str, Any]:
        return {"formula": "score = clamp(100 - sum(penalties), 0, 100)", "penalties": cfg["posture_penalty"],
                "bands": {"green_min": cfg["posture_green_min"], "amber_min": cfg["posture_amber_min"]},
                "protocol_baseline_ports": cfg["protocol_ports"], "source": "config/thresholds.toml [cyber]"}

    # ---------------------------------------------------------------- supply chain
    VENDOR_SELECT = (
        "vendor, count(*) AS devices, count(DISTINCT model) AS models, list(DISTINCT country_of_origin) AS countries, "
        "avg(CASE WHEN trusted_source THEN 1 ELSE 0 END) AS trusted_source, "
        "avg(CASE WHEN lab_certificate IS NOT NULL AND lab_certificate <> 'none' THEN 1 ELSE 0 END) AS lab_certificate, "
        "avg(CASE WHEN iec62443_certified THEN 1 ELSE 0 END) AS iec62443_certified, "
        "avg(CASE WHEN firmware_signed THEN 1 ELSE 0 END) AS firmware_signed, "
        "avg(CASE WHEN sbom_available THEN 1 ELSE 0 END) AS sbom_available, "
        "avg(CASE WHEN hbom_available THEN 1 ELSE 0 END) AS hbom_available, "
        "avg(CASE WHEN eol THEN 0 ELSE 1 END) AS not_eol, "
        "avg(CASE WHEN prior_reference_country THEN 1 ELSE 0 END) AS prior_reference_share, "
        "sum(CASE WHEN prior_reference_country THEN 1 ELSE 0 END) AS prior_reference_devices, "
        "sum(coalesce(cve_count, 0)) AS cve_instances, avg(patch_lag_days) AS avg_patch_lag_days, "
        "sum(CASE WHEN lab_certificate = 'CPRI' THEN 1 ELSE 0 END) AS cert_cpri, "
        "sum(CASE WHEN lab_certificate = 'ERDA' THEN 1 ELSE 0 END) AS cert_erda, "
        "sum(CASE WHEN lab_certificate = 'YMPL' THEN 1 ELSE 0 END) AS cert_ympl")

    def _vendor_card(r: dict[str, Any], adv: dict[str, dict[str, Any]]) -> dict[str, Any]:
        shares = {k: r[k] for k in domain.VENDOR_SHARES}
        sc = domain.vendor_score(shares, r["prior_reference_share"], cfg["vendor_weights"])
        a = adv.get(r["vendor"], {})
        return {"vendor": r["vendor"], "devices": r["devices"], "models": r["models"],
                "countries_of_origin": sorted(c for c in r["countries"] if c),
                "prior_reference_country": bool(r["prior_reference_devices"]),
                "prior_reference_devices": r["prior_reference_devices"],
                "goi_permission_reference": None if not r["prior_reference_devices"] else
                "not recorded in the fleet registry (MoP order 2 Jul 2020 needs a GoI permission reference)",
                "shares": {k: round(float(v or 0), 3) for k, v in shares.items()},
                "lab_certificates": {"CPRI": r["cert_cpri"], "ERDA": r["cert_erda"], "YMPL": r["cert_ympl"]},
                "cve_instances": r["cve_instances"], "avg_patch_lag_days": round(float(r["avg_patch_lag_days"] or 0), 1),
                "csaf_advisories": a.get("n_advisories"), "csaf_products": a.get("n_products"),
                "in_csaf": bool(a), "scorecard": sc}

    def vendor_adv() -> dict[str, dict[str, Any]]:
        return {r["vendor"]: r for r in L.sql_public(
            "SELECT vendor, sum(n_advisories) AS n_advisories, sum(n_products) AS n_products FROM cyber__csaf_vendor_map "
            "GROUP BY vendor")}

    @app.get("/vendors")
    def vendors(p: Principal = Depends(require("cyber:read"))) -> dict[str, Any]:
        def run():
            adv = vendor_adv()
            rows = L.sql_scoped("fleet__device", p.scope, VENDOR_SELECT, tail="GROUP BY vendor ORDER BY devices DESC")
            cards = [_vendor_card(r, adv) for r in rows]
            return {"provenance": "fleet: synthetic (WP-D3); CSAF vendor map: real", "weights": cfg["vendor_weights"],
                    "formula": "sum(weight x share) - prior_reference_country weight x share, clamped [0,100]",
                    "vendors": cards}
        return guard(run)

    @app.get("/vendors/detail")
    def vendor(vendor: str = Q(alias="name", min_length=1, max_length=80),
               p: Principal = Depends(require("cyber:read"))) -> dict[str, Any]:
        """Vendor names contain '/' (e.g. 'Hitachi Energy / ABB'), so the name is a query parameter."""

        def run():
            rows = L.sql_scoped("fleet__device", p.scope, VENDOR_SELECT, params=[vendor], tail="AND vendor = ? GROUP BY vendor")
            if not rows:
                raise HTTPException(404, detail="not_found")
            card = _vendor_card(rows[0], vendor_adv())
            card["by_class"] = L.sql_scoped("fleet__device", p.scope, "class, model, count(*) AS devices, "
                                            "list(DISTINCT csaf_product) AS csaf_products", params=[vendor],
                                            tail="AND vendor = ? GROUP BY class, model ORDER BY devices DESC")
            card["aliases"] = [r["vendor_raw"] for r in L.sql_public(
                "SELECT vendor_raw FROM cyber__csaf_vendor_map WHERE vendor = ? ORDER BY n_advisories DESC LIMIT 50", [vendor])]
            card["recent_advisories"] = [
                {k: _iso(v) for k, v in r.items()} for r in L.sql_public(
                    "SELECT advisory_id, title, published, sector_tags, n_cves FROM cyber__csaf_advisory "
                    "WHERE list_contains(vendors, ?) ORDER BY published DESC LIMIT 20", [vendor])]
            return card
        return guard(run)

    @app.get("/supply-chain/coverage")
    def sbom_coverage(p: Principal = Depends(require("cyber:read"))) -> dict[str, Any]:
        def run():
            rows = L.sql_scoped("fleet__device", p.scope,
                                "class, count(*) AS devices, "
                                "sum(CASE WHEN sbom_available THEN 1 ELSE 0 END) AS sbom, "
                                "sum(CASE WHEN hbom_available THEN 1 ELSE 0 END) AS hbom, "
                                "sum(CASE WHEN firmware_sha256 IS NOT NULL THEN 1 ELSE 0 END) AS has_firmware_hash, "
                                "sum(CASE WHEN csaf_product IS NOT NULL THEN 1 ELSE 0 END) AS has_csaf_product, "
                                "sum(CASE WHEN firmware_version IS NOT NULL THEN 1 ELSE 0 END) AS has_firmware_version, "
                                "sum(CASE WHEN country_of_origin IS NOT NULL THEN 1 ELSE 0 END) AS has_country, "
                                "sum(CASE WHEN lab_certificate IS NOT NULL AND lab_certificate <> 'none' THEN 1 ELSE 0 END) AS lab_certified, "
                                "sum(CASE WHEN iec62443_certified THEN 1 ELSE 0 END) AS iec62443, "
                                "sum(CASE WHEN trusted_source THEN 1 ELSE 0 END) AS trusted_source",
                                tail="GROUP BY class ORDER BY devices DESC")
            fields = ("has_firmware_hash", "has_csaf_product", "has_firmware_version", "has_country")
            for r in rows:
                n = r["devices"] or 1
                r["sbom_pct"] = round(100 * r["sbom"] / n, 1)
                r["hbom_pct"] = round(100 * r["hbom"] / n, 1)
                r["field_completeness_pct"] = round(100 * sum(r[f] for f in fields) / (len(fields) * n), 1)
            tot = sum(r["devices"] for r in rows) or 1
            return {"provenance": "fleet: synthetic (WP-D3)", "classes": rows,
                    "total": {"devices": tot, "sbom_pct": round(100 * sum(r["sbom"] for r in rows) / tot, 1),
                              "hbom_pct": round(100 * sum(r["hbom"] for r in rows) / tot, 1)},
                    "completeness_fields": list(fields)}
        return guard(run)

    @app.get("/sbom/{sha256}")
    def sbom(sha256: str, p: Principal = Depends(require("cyber:read"))) -> dict[str, Any]:
        sha = sha256.lower().removeprefix("0x")
        if not HEX64.match(sha):
            raise HTTPException(422, detail="expected a SHA-256 hex digest")

        def run():
            devs = L.scoped("fleet__device", p.scope, Query(
                columns=["device_id", "vendor", "model", "csaf_product", "firmware_version", "firmware_date",
                         "sbom_available", "hbom_available", "class", "sldc_code"],
                where="firmware_sha256 = ?", params=[sha], limit=500))
            if not devs:
                raise HTTPException(404, detail="not_found")
            d0 = devs[0]
            comps = L.sql_public(
                "SELECT advisory_id, product_id, full_name, vendor, product_family, product, version, version_range, "
                "branch_category, cpe FROM cyber__csaf_product WHERE full_name = ? ORDER BY advisory_id", [d0["csaf_product"]]) \
                if d0.get("csaf_product") else []
            return {"firmware_sha256": sha, "vendor": d0["vendor"], "model": d0["model"],
                    "firmware_version": d0["firmware_version"], "firmware_date": _iso(d0["firmware_date"]),
                    "vendor_sbom_supplied": bool(d0["sbom_available"]), "vendor_hbom_supplied": bool(d0["hbom_available"]),
                    "components": comps,
                    "component_source": "inferred from the CSAF product tree (real advisories); a vendor CycloneDX SBOM "
                                        "is not in the registry" if not d0["sbom_available"] else
                                        "CSAF product tree (vendor SBOM flagged available; document not stored)",
                    "devices_in_scope": len(devs), "devices": devs[:50]}
        return guard(run)

    # ---------------------------------------------------------------- firmware gate
    @app.post("/firmware/install-check")
    def install_check(body: InstallCheckIn, request: Request,
                      p: Principal = Depends(require("firmware:approve"))) -> dict[str, Any]:
        sha = body.sha256.lower().removeprefix("0x")

        def run():
            dev = device_or_404(p, body.device_id)
            led, err = ledger.verify_firmware(sha, request.headers.get("authorization"))
            res = domain.firmware_gate(ledger=led, ledger_error=err, device=dev, sha256=sha)
            res["current_firmware_sha256"] = dev.get("firmware_sha256")
            res["same_as_installed"] = dev.get("firmware_sha256") == sha
            with oltp.tx() as con:
                cid = repo.add_check(actor=p.username, device=dev, sha256=sha, result=res, ledger=led, con=con)
                bus.publish("firmware.install_check", {"check_id": cid, "device_id": dev["device_id"], "sha256": sha,
                                                       "decision": res["decision"], "reasons": res["reasons"],
                                                       "actor": p.username},
                            region=dev.get("region"), sldc_code=dev.get("sldc_code"), con=con)
            audit.append(p.username, "firmware.install_check", target=f"device:{dev['device_id']}",
                         outcome=res["decision"], detail={"check_id": cid, "sha256": sha, "reasons": res["reasons"]})
            return {"check_id": cid, "device_id": dev["device_id"], **res}
        return guard(run)

    @app.get("/firmware/checks")
    def firmware_checks(device_id: str | None = Q(None, pattern=DEV_ID.pattern), limit: int = Q(100, ge=1, le=1000),
                        p: Principal = Depends(require("cyber:read"))) -> dict[str, Any]:
        s = p.scope
        region = s.code if s.level == ScopeLevel.region else None
        area = s.code if s.level == ScopeLevel.area else None
        return {"items": repo.checks(region=region, area=area, device_id=device_id, limit=limit)}

    @app.get("/firmware/{sha256}")
    def firmware(sha256: str, request: Request, p: Principal = Depends(require("cyber:read"))) -> dict[str, Any]:
        sha = sha256.lower().removeprefix("0x")
        if not HEX64.match(sha):
            raise HTTPException(422, detail="expected a SHA-256 hex digest")

        def run():
            agg = L.sql_scoped("fleet__device", p.scope, "vendor, model, firmware_version, any_value(firmware_signed) AS signed, "
                               "count(*) AS devices, list(DISTINCT sldc_code) AS areas", params=[sha],
                               tail="AND firmware_sha256 = ? GROUP BY vendor, model, firmware_version")
            if not agg:
                raise HTTPException(404, detail="not_found")
            led, err = ledger.verify_firmware(sha, request.headers.get("authorization"))
            return {"sha256": sha, "installed": agg,
                    "ledger": led if led is not None else {"state": "grey", "label": f"unverified: {err}",
                                                           "trusted": None}}
        return guard(run)

    # ---------------------------------------------------------------- advisories
    @app.get("/advisories")
    def advisories(source: Literal["csaf", "certin"] = "csaf", sector: str | None = Q(None, max_length=40),
                   relevant: bool = False, q: str | None = Q(None, max_length=64), limit: int = Q(50, ge=1, le=500),
                   offset: int = Q(0, ge=0), p: Principal = Depends(require("cyber:read"))) -> dict[str, Any]:
        def run():
            idx = vindex(p)
            if source == "csaf":
                where, params = "TRUE", []
                if sector:
                    where += " AND list_contains(sector_tags, ?)"
                    params.append(sector)
                if q:
                    where += " AND (title ILIKE ? OR advisory_id ILIKE ?)"
                    params += [f"%{q}%", f"%{q}%"]
                if relevant:
                    ids = sorted(idx["adv_devices"])
                    where += " AND advisory_id IN (SELECT unnest(?))"
                    params.append(ids)
                total = L.sql_public(f"SELECT count(*) AS n FROM cyber__csaf_advisory WHERE {where}", params)[0]["n"]
                rows = L.sql_public(
                    f"SELECT advisory_id, title, published, current_release, url, sector_tags, countries, vendors, "
                    f"n_vulnerabilities, n_cves, n_products FROM cyber__csaf_advisory WHERE {where} "
                    f"ORDER BY published DESC LIMIT ? OFFSET ?", [*params, limit, offset])
                for r in rows:
                    r["devices_in_scope"] = idx["adv_devices"].get(r["advisory_id"], 0)
                return {"source": "CISA ICS CSAF", "total": total,
                        "items": [{k: _iso(v) for k, v in r.items()} for r in rows]}
            by_cve = {r["cve"]: r["n_devices"] for r in idx["rows"]}
            rows = L.sql_public("SELECT code, any_value(issued) AS issued, any_value(severity) AS severity, "
                                "list(cve ORDER BY cve) AS cves FROM cyber__certin_ciad_cve GROUP BY code "
                                "ORDER BY issued DESC, code DESC")
            out = []
            for r in rows:
                n = sum(by_cve.get(c, 0) for c in r["cves"])
                if relevant and not n:
                    continue
                if q and q.lower() not in r["code"].lower() and not any(q.upper() in c for c in r["cves"]):
                    continue
                out.append({"code": r["code"], "issued": _iso(r["issued"]), "severity": r["severity"],
                            "n_cves": len(r["cves"]), "cves": r["cves"][:50], "device_cve_instances_in_scope": n})
            return {"source": "CERT-In CIAD", "total": len(out), "items": out[offset:offset + limit]}
        return guard(run)

    @app.get("/advisories/{advisory_id}")
    def advisory(advisory_id: str, p: Principal = Depends(require("cyber:read"))) -> dict[str, Any]:
        if not ADV_ID.match(advisory_id):
            raise HTTPException(422, detail="bad advisory id")

        def run():
            idx = vindex(p)
            if advisory_id.upper().startswith("CIAD-"):
                rows = L.sql_public("SELECT code, cve, issued, severity FROM cyber__certin_ciad_cve WHERE code = ?", [advisory_id])
                if not rows:
                    raise HTTPException(404, detail="not_found")
                cves = [r["cve"] for r in rows]
                meta = cve_meta(cves)
                by_cve = {r["cve"]: r["n_devices"] for r in idx["rows"]}
                return {"code": advisory_id, "issued": _iso(rows[0]["issued"]), "severity": rows[0]["severity"],
                        "cves": [enrich(c, meta.get(c), None, None, None) | {"devices_in_scope": by_cve.get(c, 0)} for c in cves]}
            a = L.sql_public("SELECT * FROM cyber__csaf_advisory WHERE advisory_id = ?", [advisory_id])
            if not a:
                raise HTTPException(404, detail="not_found")
            out = {k: _iso(v) for k, v in a[0].items() if k not in ("json_path", "year_dir")}
            out["vulnerabilities"] = L.sql_public(
                "SELECT cve, title, cwe_id, cwe_name, cvss_v3_base, cvss_v3_severity, release_date FROM "
                "cyber__csaf_vulnerability WHERE advisory_id = ? ORDER BY vuln_idx", [advisory_id])
            out["products"] = L.sql_public(
                "SELECT product_id, full_name, vendor, product, version, version_range, cpe FROM cyber__csaf_product "
                "WHERE advisory_id = ? ORDER BY product_id LIMIT 200", [advisory_id])
            out["remediations"] = _dedupe_rem(L.sql_public(
                "SELECT cve, category, details, url, date FROM cyber__csaf_remediation WHERE advisory_id = ? "
                "ORDER BY vuln_idx, rem_idx", [advisory_id]))[:100]
            out["devices_in_scope"] = idx["adv_devices"].get(advisory_id, 0)
            return out
        return guard(run)

    # ---------------------------------------------------------------- exposure
    ex = cfg["exposure"]

    @lru_cache(maxsize=8)
    def exposure_graph(path: str, key: tuple[str, str], scope: Scope) -> domain.ExposureGraph:
        kinds = list(ex["edge_kinds"])
        edges = L.sql_scoped("fleet__topology_edge", scope, "src, dst, kind, label", params=[kinds],
                             tail="AND list_contains(?, kind)")
        return domain.ExposureGraph.from_edges(edges)

    def graph(p: Principal) -> domain.ExposureGraph:
        return exposure_graph(str(L.path), _scope_key(p.scope), p.scope)

    @app.get("/exposure")
    def exposure(max_hops: int = Q(None, ge=1, le=6), p: Principal = Depends(require("cyber:read"))) -> dict[str, Any]:
        hops = max_hops or int(ex["max_hops"])

        def run():
            g = graph(p)
            dist, parent = g.bfs(hops)
            reach = [n for n in dist if n != domain.INTERNET]
            direct = [n for n, d in dist.items() if d == 1]
            info = {r["device_id"]: r for r in L.scoped("fleet__device", p.scope, Query(
                columns=["device_id", "class", "criticality", "sldc_code", "name"],
                where="list_contains(?, device_id)", params=[reach], limit=None))} if reach else {}
            by_hop: dict[int, int] = {}
            by_class: dict[str, int] = {}
            for n in reach:
                by_hop[dist[n]] = by_hop.get(dist[n], 0) + 1
                c = info.get(n, {}).get("class", "out_of_scope_or_unknown")
                by_class[c] = by_class.get(c, 0) + 1
            jewels = sorted((n for n in reach if info.get(n, {}).get("class") in ex["crown_jewel_classes"]),
                            key=lambda n: (dist[n], -(info[n].get("criticality") or 0)))
            paths = []
            for n in jewels[:20]:
                hops_ = []
                m = n
                while m != domain.INTERNET:
                    pr, k, lab = parent[m]
                    hops_.append({"from": pr, "to": m, "kind": k, "label": lab})
                    m = pr
                paths.append({"target": n, "class": info[n]["class"], "criticality": info[n]["criticality"],
                              "hops": hops_[::-1]})
            return {"provenance": "fleet__topology_edge: synthetic topology on real assets (WP-D3)",
                    "edge_kinds": ex["edge_kinds"], "max_hops": hops, "internet_facing_devices": len(direct),
                    "reachable_devices": len(reach), "reachable_by_hop": by_hop, "reachable_by_class": by_class,
                    "crown_jewels_reachable": len(jewels), "crown_jewel_classes": ex["crown_jewel_classes"],
                    "sample_paths": paths}
        return guard(run)

    @app.get("/exposure/{device_id}")
    def device_exposure(device_id: str, max_hops: int = Q(6, ge=1, le=10),
                        p: Principal = Depends(require("cyber:read"))) -> dict[str, Any]:
        def run():
            d = device_or_404(p, device_id)
            path = graph(p).path_to(device_id, max_hops)
            return {"device_id": device_id, "class": d["class"], "internet_exposed_flag": d.get("internet_exposed"),
                    "reachable_from_internet": path is not None, "hops": len(path) if path else None, "path": path or [],
                    "edge_kinds": ex["edge_kinds"]}
        return guard(run)

    app.state.repo, app.state.bus, app.state.audit = repo, bus, audit
    return app
