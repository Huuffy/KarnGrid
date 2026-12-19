"""Relevance to our assets: match an intel item against the caller's fleet, code repos and OT estate.

    match levels (strongest wins):  cve (exact CVE on an in-scope device)       weight 1.0
                                    product (canonical vendor + fleet model)    weight 0.8
                                    purl (package used by a registered code repo) weight 0.8
                                    technique (ATT&CK for ICS technique; OT devices in scope) weight 0.5
                                    vendor (vendor only; NOT counted as relevant) weight 0.3
    score = weight x max(CVSS, EPSS x 10) x (2 if KEV) x (1.5 if a public PoC is mentioned)
    "affects N of your assets" = distinct in-scope devices hit by the strongest match (code repos for purl).
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from karna_common.settings import load_toml as _lt
WEIGHTS = dict(_lt("policy")["intel"]["weights"])
RELEVANT = set(_lt("policy")["intel"]["relevant_kinds"])


@dataclass
class FleetIndex:
    cve_devices: dict[str, set[str]] = field(default_factory=dict)
    vendor_devices: dict[str, int] = field(default_factory=dict)
    model_devices: dict[tuple[str, str], int] = field(default_factory=dict)
    vendor_models: dict[str, list[str]] = field(default_factory=dict)
    ot_devices: int = 0
    purl_repos: dict[str, list[str]] = field(default_factory=dict)   # "pkg:npm/node-red" -> ["node-red", ...]


GENERIC = {"series", "devices", "device", "with", "firmware", "family", "families", "version", "versions", "cpu",
           "module", "modules", "all", "other", "and", "the", "for", "incl", "including", "variants", "models", "model",
           "software", "server", "system", "systems", "controller", "controllers", "switch", "switches", "router",
           "routers", "gateway", "gateways", "pn", "dp", "plc", "plcs", "hmi", "rtu", "product", "products", "based",
           "ethernet", "managed", "industrial", "web", "edition", "update", "prior", "before", "multiple", "and", "or",
           "v", "x", "a", "b", "c", "s", "in", "of", "on", "to", "hub", "unit", "units", "type", "types", "respective",
           "communication", "secure", "access", "manager", "primary", "license", "data", "flow", "incl", "net",
           "monitoring", "panel", "panels", "basic", "generation", "1st", "2nd"}


BRAND = {"simatic", "siplus", "sinec", "sinema", "sipass", "ruggedcom", "ecostruxure", "modicon", "powerlogic",
         "abb", "hitachi", "siemens", "schneider", "rockwell", "allen", "bradley", "moxa", "net"}


def _norm(s: str, split_digits: bool = False) -> str:
    s = (s or "").lower()
    if split_digits:  # coretec4 -> coretec 4 (a second text variant; model tokens are never split)
        s = re.sub(r"(?<=[a-z]{3})(?=\d)", " ", s)
    return re.sub(r"[^a-z0-9]+", " ", s).strip()


def _distinctive(t: str) -> bool:
    mixed = any(c.isdigit() for c in t) and any(c.isalpha() for c in t)
    return (mixed and len(t) >= 2) or (t not in GENERIC and t not in BRAND and len(t) >= 4 and not t.isdigit())


def _signatures(model: str, vendor_tokens: set[str]) -> list[str]:
    """Distinctive adjacent word pairs of a model name (e.g. 's7 1200', 'coretec 4', 'microscada pro', 'm221 plc'):
    at least one token is distinctive (a letters+digits code, or a non-generic word >= 4 chars), neither token is
    an umbrella brand (SIMATIC, SIPLUS, ...) or the vendor's own name, and the pair is >= 5 characters."""
    toks = [t for t in _norm(model).split() if t not in vendor_tokens]
    return [f"{a} {b}" for a, b in zip(toks, toks[1:])
            if (_distinctive(a) or _distinctive(b)) and a not in BRAND and b not in BRAND and len(a) + len(b) >= 4]


def fleet_models(item: dict[str, Any], fx: FleetIndex) -> dict[str, list[str]]:
    """Fleet models of the item's vendors named in the item text: the whole model name, or one of its distinctive
    word pairs (see _signatures)."""
    raw = item.get("match_text") or item.get("title") or ""
    texts = (f" {_norm(raw)} ", f" {_norm(raw, split_digits=True)} ")
    out: dict[str, list[str]] = {}
    for v in item.get("vendors") or []:
        vt = set(_norm(v).split())
        for m in fx.vendor_models.get(v, ()):
            nm = _norm(m)
            sigs = _signatures(m, vt)
            if any((len(nm) >= 4 and f" {nm} " in t) or any(f" {sg} " in t for sg in sigs) for t in texts):
                out.setdefault(v, []).append(m)
    return out


def _purl_key(p: str) -> str:
    return p.split("@", 1)[0].lower()


def match(item: dict[str, Any], fx: FleetIndex, cve_meta: dict[str, dict[str, Any]]) -> dict[str, Any]:
    level, n, detail = None, 0, {}
    hit_cves = [c for c in item.get("cves") or [] if c in fx.cve_devices]
    if hit_cves:
        devs: set[str] = set()
        for c in hit_cves:
            devs |= fx.cve_devices[c]
        level, n, detail = "cve", len(devs), {"cves": hit_cves}
    if level is None:
        prods = {(v, m) for v, ms in fleet_models(item, fx).items() for m in ms}
        if prods:
            n = sum(fx.model_devices.get(k, 0) for k in prods)
            if n:
                level, detail = "product", {"models": sorted(f"{v} / {m}" for v, m in prods)}
    if level is None:
        repos = sorted({r for p in item.get("purls") or [] for r in fx.purl_repos.get(_purl_key(p), [])})
        if repos:
            level, n, detail = "purl", len(repos), {"repos": repos}
    if level is None and any(t.startswith("T0") for t in item.get("techniques") or []) and fx.ot_devices:
        level, n, detail = "technique", fx.ot_devices, {"techniques": item["techniques"]}
    if level is None:
        vs = [v for v in item.get("vendors") or [] if fx.vendor_devices.get(v)]
        if vs:
            level, n, detail = "vendor", sum(fx.vendor_devices[v] for v in vs), {"vendors": vs}
    cvss = [x for x in [item.get("cvss")] + [cve_meta.get(c, {}).get("cvss") for c in item.get("cves") or []] if x is not None]
    epss = [cve_meta.get(c, {}).get("epss") or 0 for c in item.get("cves") or []]
    kev = any(cve_meta.get(c, {}).get("kev") for c in item.get("cves") or []) or "exploited" in (item.get("categories") or [])
    poc = "poc" in (item.get("categories") or [])
    base = max([*cvss, *(e * 10 for e in epss), 0.0])
    if base == 0.0 and level:
        base = 5.0  # unscored item (news/technique): neutral midpoint, disclosed in `severity_basis`
    score = (WEIGHTS.get(level, 0) * base * (2 if kev else 1) * (1.5 if poc else 1)) if level else 0.0
    return {"match": level, "relevant": level in RELEVANT, "affects_assets": n if level in RELEVANT else 0,
            "affects_label": (f"affects {n} of your {'code repos' if level == 'purl' else 'assets'}"
                              if level in RELEVANT and n else None),
            "detail": detail, "kev": bool(kev), "poc": poc, "score": round(score, 2),
            "severity_basis": "max(CVSS, EPSS x 10)" if cvss or any(epss) else ("neutral 5.0" if level else None)}
