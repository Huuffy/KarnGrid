"""Normalise -> extract -> classify -> dedupe.

Vendor/product vocabularies are data-driven: the fleet's vendors and models (fleet__device) plus the CSAF vendor
normalisation map (cyber__csaf_vendor_map raw -> canonical). Nothing is hard-coded per vendor.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Iterable

# Topic rules: (category, regex over title + summary/entity text). Versioned with the module.
RULES_VERSION = "intel-classify v1"
TOPIC_RULES: list[tuple[str, re.Pattern[str]]] = [
    ("ransomware", re.compile(r"\bransomware|lockbit|akira|blackcat|clop\b", re.I)),
    ("ics_ot", re.compile(r"\b(ics|ot|scada|plc|hmi|rtu|dcs|substation|iec[ -]?6\d{4}|modbus|dnp3|iec[ -]?104|industrial)\b", re.I)),
    ("iot", re.compile(r"\b(iot|router|camera|nvr|dvr|firmware|embedded|smart meter|gateway)\b", re.I)),
    ("botnet", re.compile(r"\b(botnet|mirai|mozi|gafgyt|c2|command[- ]and[- ]control)\b", re.I)),
    ("phishing", re.compile(r"\b(phishing|credential harvest|lookalike|typosquat)\w*", re.I)),
    ("supply_chain", re.compile(r"\b(supply[- ]chain|npm package|pypi|malicious package|dependency|sbom)\b", re.I)),
    ("exploited", re.compile(r"\b(actively exploited|exploited in the wild|in the wild|zero[- ]day|0-day|kev)\b", re.I)),
    ("poc", re.compile(r"\b(proof[- ]of[- ]concept|poc|exploit code|public exploit|metasploit|nuclei template)\b", re.I)),
    ("ddos", re.compile(r"\bddos|denial[- ]of[- ]service\b", re.I)),
    ("data_breach", re.compile(r"\b(breach|leak|exposed data|data theft|exfiltrat\w*)\b", re.I)),
    ("apt", re.compile(r"\b(apt\d*|nation[- ]state|state[- ]sponsored|volt typhoon|sandworm|lazarus|typhoon)\b", re.I)),
    ("cloud", re.compile(r"\b(aws|azure|gcp|cloud|kubernetes|s3 bucket|iam)\b", re.I)),
    ("energy", re.compile(r"\b(power grid|utility|utilities|energy|electric\w*|grid|smart grid|ami)\b", re.I)),
    ("water", re.compile(r"\b(water|wastewater|desalination)\b", re.I)),
    ("health", re.compile(r"\b(hospital|medical|healthcare|infusion|patient)\b", re.I)),
]
KIND_CATEGORY = {"ics_advisory": "advisory", "vendor_advisory": "advisory", "certin_advisory": "advisory",
                 "package_advisory": "advisory", "cve": "vulnerability", "news": "news",
                 "attack_technique_change": "new_attack_method"}


def _norm(s: str) -> str:
    return re.sub(r"[^a-z0-9]+", " ", (s or "").lower()).strip()


@dataclass
class Vocab:
    """alias (normalised) -> canonical vendor, from the CSAF vendor normalisation map (real, national reference)."""
    vendor_alias: dict[str, str] = field(default_factory=dict)

    @classmethod
    def build(cls, vendor_map: Iterable[tuple[str, str]]) -> "Vocab":
        v = cls()
        for raw, canon in vendor_map:
            if not canon:
                continue
            for name in [canon, raw, *re.split(r"\s*/\s*", canon)]:
                n = _norm(name or "")
                if len(n) >= 3 and n not in STOP_ALIASES:
                    v.vendor_alias.setdefault(n, canon)
        return v

    def vendors_in(self, text: str) -> list[str]:
        t = f" {_norm(text)} "
        out = []
        for alias, canon in sorted(self.vendor_alias.items(), key=lambda kv: -len(kv[0])):
            if f" {alias} " in t and canon not in out:
                out.append(canon)
        return out

    def canonical(self, vendor: str) -> str | None:
        n = _norm(vendor)
        if n in self.vendor_alias:
            return self.vendor_alias[n]
        for alias, canon in sorted(self.vendor_alias.items(), key=lambda kv: -len(kv[0])):
            if len(alias) >= 4 and f" {alias} " in f" {n} ":
                return canon
        return None


# Generic words that appear as vendor aliases in the CSAF map but would match ordinary prose.
STOP_ALIASES = {"the", "inc", "ltd", "llc", "corp", "group", "systems", "software", "electric", "energy", "open",
                "general", "digital", "network", "networks", "security", "technologies", "technology", "solutions",
                "industrial", "automation", "products", "services", "international", "global", "control", "power",
                "smart", "data", "cloud", "web", "home", "best", "advanced", "national", "unknown", "other"}


def match_text(item: dict[str, Any]) -> str:
    return " ".join(filter(None, [item.get("title"), item.get("summary"), item.get("_entity_text"),
                                  item.get("software_affected"), " ".join(item.get("products") or []),
                                  item.get("vendor_hint")]))


def enrich(item: dict[str, Any], vocab: Vocab) -> dict[str, Any]:
    """Canonical vendors (CSAF vocabulary) and topic categories; keeps `match_text` for scoped product matching."""
    text = match_text(item)
    canon: list[str] = []
    for v in item.get("vendors") or []:
        c = vocab.canonical(v)
        if c and c not in canon:
            canon.append(c)
    for c in vocab.vendors_in(text):
        if c not in canon:
            canon.append(c)
    cats = [KIND_CATEGORY.get(item.get("kind", ""), "other")]
    for name, rx in TOPIC_RULES:
        if rx.search(text) and name not in cats:
            cats.append(name)
    out = dict(item)
    out.pop("_entity_text", None)
    out["raw_vendors"] = item.get("vendors") or []
    out["vendors"] = canon
    out["match_text"] = text[:4000]
    out["categories"] = list(dict.fromkeys((item.get("categories") or []) + cats))
    out["classifier"] = RULES_VERSION
    return out


def _dedupe_keys(it: dict[str, Any]) -> set[str]:
    if it.get("kind") == "news":
        return {"url:" + (it.get("url") or "").split("?")[0].rstrip("/").lower(), "title:" + _norm(it.get("title", ""))}
    keys = {f"alias:{a.upper()}" for a in it.get("aliases") or [] if not str(a).upper().startswith("CVE-")}
    cves = sorted(set(it.get("cves") or []))
    if cves and len(cves) <= 20:
        keys.add("cves:" + ",".join(cves))
    if not keys:
        keys.add("title:" + _norm(it.get("title", "")))
    return keys


def dedupe(items: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    """Merge items that share an advisory alias (GHSA/ICSA/SSA/CIAD id) or the same exact CVE set; news by URL or
    title. The first item wins; others are recorded in `sources` / `merged_ids` and their entities unioned."""
    out: list[dict[str, Any]] = []
    index: dict[str, int] = {}
    for it in items:
        keys = _dedupe_keys(it)
        hit = next((index[k] for k in keys if k in index), None)
        if hit is None:
            it = dict(it)
            it.setdefault("sources", [it.get("source")])
            it.setdefault("merged_ids", [])
            index.update({k: len(out) for k in keys})
            out.append(it)
            continue
        base = out[hit]
        if it.get("source") not in base["sources"]:
            base["sources"].append(it.get("source"))
        base["merged_ids"].append(it["id"])
        for k in ("cves", "vendors", "products", "cwes", "techniques", "purls", "aliases", "categories"):
            base[k] = list(dict.fromkeys((base.get(k) or []) + (it.get(k) or [])))
        for k in ("cvss", "severity", "summary", "url"):
            if not base.get(k) and it.get(k):
                base[k] = it[k]
        index.update({k: hit for k in keys})
    return out
