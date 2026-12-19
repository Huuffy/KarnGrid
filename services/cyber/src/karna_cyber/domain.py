"""Pure cyber logic (clock-injected, no I/O): severity bands, remediation SLA, device posture hygiene score,
vendor scorecards, exposure walk and the firmware install gate decision. All weights come from
config/thresholds.toml [cyber]; nothing here hard-codes a region, state or vendor.

Posture hygiene score (IoT controls; documented formula)
--------------------------------------------------------------
    score = clamp(100 - sum(penalties), 0, 100)
    penalties (config [cyber.posture_penalty]):
      default_creds          default credentials not changed
      insecure_protocol      insecure_protocol_each x n(protocols with secured flag 0), capped at insecure_protocol_cap
      extra_port             extra_port_each x n(open ports not in the baseline of the declared protocols), capped
                             (baseline ports per protocol: [cyber.protocol_ports])
      unsigned_firmware      firmware image not vendor-signed
      eol                    device or firmware end-of-life
      internet_exposed       reachable from the internet
      vendor_remote_access   standing vendor remote access
      no_logging             not capable of security logging
      ntp_none / ntp_local   no time source / a non-traceable local clock (CERT-In Directions (i): NTP from NPL/NIC)
    band: green >= posture_green_min, amber >= posture_amber_min, else red.

Remediation SLA (CEA Cyber Security Regulations 2021 Art 14(b))
---------------------------------------------------------------------
    KEV-listed OR cvss >= critical_cvss_min on an asset with criticality >= sla_crit_min -> sla_kev_or_critical_on_crit_days
    otherwise the severity band's days from sla_days. Due = first_seen + days; breached if due < today,
    due_soon if due within sla_due_soon_days.
"""
from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from datetime import date, datetime, timedelta
from typing import Any, Iterable

INTERNET = "INTERNET"


def severity(cvss: float | None) -> str:
    if cvss is None:
        return "unknown"
    if cvss >= 9.0:
        return "critical"
    if cvss >= 7.0:
        return "high"
    if cvss >= 4.0:
        return "medium"
    if cvss > 0:
        return "low"
    return "none"


def _d(v: Any) -> date | None:
    if v is None:
        return None
    if isinstance(v, datetime):
        return v.date()
    if isinstance(v, date):
        return v
    return date.fromisoformat(str(v)[:10])


def sla(*, cvss: float | None, kev: bool, criticality: int | None, first_seen: Any, today: date,
        cfg: dict[str, Any]) -> dict[str, Any]:
    sev = severity(cvss)
    crit = int(criticality or 0)
    if (kev or (cvss is not None and cvss >= cfg["critical_cvss_min"])) and crit >= cfg["sla_crit_min"]:
        days, rule = int(cfg["sla_kev_or_critical_on_crit_days"]), "kev_or_critical_on_critical_asset (CEA 2021 Art 14(b))"
    elif sev in cfg["sla_days"]:
        days, rule = int(cfg["sla_days"][sev]), f"severity_{sev}"
    else:
        return {"sla_days": None, "due": None, "state": "not_evaluated", "rule": "no CVSS score",
                "days_left": None}
    start = _d(first_seen)
    if start is None:
        return {"sla_days": days, "due": None, "state": "not_evaluated", "rule": rule + " (no first_seen)",
                "days_left": None}
    due = start + timedelta(days=days)
    left = (due - today).days
    state = "breached" if left < 0 else ("due_soon" if left <= cfg["sla_due_soon_days"] else "open")
    return {"sla_days": days, "due": due.isoformat(), "state": state, "rule": rule, "days_left": left}


# ---------------------------------------------------------------- posture
def _split(s: str | None) -> list[str]:
    return [x.strip() for x in (s or "").split(",") if x.strip()]


def posture(dev: dict[str, Any], cfg: dict[str, Any]) -> dict[str, Any]:
    pen = cfg["posture_penalty"]
    factors: list[dict[str, Any]] = []

    def add(factor: str, penalty: float, detail: str) -> None:
        if penalty > 0:
            factors.append({"factor": factor, "penalty": penalty, "detail": detail})

    if dev.get("default_creds_changed") is False:
        add("default_creds", pen["default_creds"], "default credentials still in use")
    insecure = [p.split(":")[0] for p in _split(dev.get("protocols_secured")) if p.endswith(":0")]
    add("insecure_protocol", min(pen["insecure_protocol_each"] * len(insecure), pen["insecure_protocol_cap"]),
        f"unsecured: {', '.join(insecure)}" if insecure else "")
    baseline: set[int] = set()
    for proto in _split(dev.get("protocols")):
        baseline.update(int(p) for p in cfg["protocol_ports"].get(proto, []))
    extra = sorted({int(p) for p in _split(dev.get("open_ports")) if p.isdigit() and int(p) not in baseline})
    add("extra_port", min(pen["extra_port_each"] * len(extra), pen["extra_port_cap"]),
        f"open beyond protocol baseline: {', '.join(map(str, extra))}" if extra else "")
    if dev.get("firmware_signed") is False:
        add("unsigned_firmware", pen["unsigned_firmware"], "firmware image is not vendor-signed")
    if dev.get("eol") is True:
        add("eol", pen["eol"], "end-of-life: no further vendor fixes")
    if dev.get("internet_exposed") is True:
        add("internet_exposed", pen["internet_exposed"], "reachable from the internet")
    if dev.get("vendor_remote_access") is True:
        add("vendor_remote_access", pen["vendor_remote_access"], "standing vendor remote access")
    if dev.get("logging_capable") is False:
        add("no_logging", pen["no_logging"], "no security event logging")
    ntp = dev.get("ntp_source")
    if ntp == "none":
        add("ntp_none", pen["ntp_none"], "no time source (CERT-In Directions (i))")
    elif ntp == "local":
        add("ntp_local", pen["ntp_local"], "local clock not traceable to NPL/NIC")
    score = max(0.0, min(100.0, 100.0 - sum(f["penalty"] for f in factors)))
    band = "green" if score >= cfg["posture_green_min"] else ("amber" if score >= cfg["posture_amber_min"] else "red")
    return {"score": round(score, 1), "band": band, "factors": factors, "extra_ports": extra,
            "insecure_protocols": insecure,
            "formula": "100 - sum(penalties), clamped to [0,100]; weights config/thresholds.toml [cyber.posture_penalty]"}


# ---------------------------------------------------------------- vendor scorecard
VENDOR_SHARES = ("trusted_source", "lab_certificate", "iec62443_certified", "firmware_signed", "sbom_available",
                 "hbom_available", "not_eol")


def vendor_score(shares: dict[str, float], prior_ref_share: float, w: dict[str, float]) -> dict[str, Any]:
    parts = {k: round(w[k] * float(shares.get(k) or 0.0), 2) for k in VENDOR_SHARES}
    penalty = round(w["prior_reference_country"] * float(prior_ref_share or 0.0), 2)
    score = max(0.0, min(100.0, sum(parts.values()) - penalty))
    band = "green" if score >= 70 else ("amber" if score >= 45 else "red")
    return {"score": round(score, 1), "band": band, "components": parts, "prior_reference_penalty": penalty}


# ---------------------------------------------------------------- exposure
@dataclass
class ExposureGraph:
    adj: dict[str, list[tuple[str, str, str]]]   # node -> [(neighbour, kind, label)]

    @classmethod
    def from_edges(cls, edges: Iterable[dict[str, Any]]) -> "ExposureGraph":
        adj: dict[str, list[tuple[str, str, str]]] = {}
        for e in edges:
            s, d, k, lab = e["src"], e["dst"], e["kind"], e.get("label") or ""
            adj.setdefault(s, []).append((d, k, lab))
            if s != INTERNET:  # the internet only ever initiates
                adj.setdefault(d, []).append((s, k, lab))
        return cls(adj)

    def bfs(self, max_hops: int) -> tuple[dict[str, int], dict[str, tuple[str, str, str]]]:
        dist: dict[str, int] = {INTERNET: 0}
        parent: dict[str, tuple[str, str, str]] = {}
        q: deque[str] = deque([INTERNET])
        while q:
            n = q.popleft()
            if dist[n] >= max_hops:
                continue
            for m, k, lab in self.adj.get(n, ()):
                if m not in dist:
                    dist[m] = dist[n] + 1
                    parent[m] = (n, k, lab)
                    q.append(m)
        return dist, parent

    def path_to(self, target: str, max_hops: int) -> list[dict[str, Any]] | None:
        dist, parent = self.bfs(max_hops)
        if target not in dist:
            return None
        hops: list[dict[str, Any]] = []
        n = target
        while n != INTERNET:
            p, k, lab = parent[n]
            hops.append({"from": p, "to": n, "kind": k, "label": lab})
            n = p
        return hops[::-1]


# ---------------------------------------------------------------- firmware gate
def firmware_gate(*, ledger: dict[str, Any] | None, ledger_error: str | None, device: dict[str, Any],
                  sha256: str) -> dict[str, Any]:
    """Install allowed only when the ledger says trusted (FirmwareRegistry.isTrusted: published by an active vendor,
    not revoked) AND the image carries the vendor's signature (published by a vendor address on-chain) AND the
    published model matches the device. Ledger down or unreadable -> 'unverified' (never 'trusted')."""
    reasons: list[str] = []
    if ledger is None:
        return {"decision": "unverified", "install_allowed": False, "trusted": None,
                "reasons": [f"ledger unavailable: {ledger_error or 'no response'}; manual verification required"]}
    trusted = bool(ledger.get("trusted"))
    published = bool(ledger.get("published"))
    signed = published and bool(ledger.get("vendor_address"))
    if not published:
        reasons.append("firmware hash not published on the ledger")
    if ledger.get("revoked"):
        reasons.append(f"revoked: {ledger.get('revoke_reason') or 'no reason given'}")
    if published and not trusted and not ledger.get("revoked"):
        reasons.append("publishing vendor is not active on the ledger")
    if not signed:
        reasons.append("no vendor signature on the ledger record")
    model = ledger.get("model")
    if published and model and device.get("model") and str(model).strip().lower() != str(device["model"]).strip().lower():
        reasons.append(f"model mismatch: ledger {model!r} vs device {device['model']!r}")
    ok = trusted and signed and not reasons
    return {"decision": "allowed" if ok else "blocked", "install_allowed": ok, "trusted": trusted,
            "vendor_signed": signed, "reasons": reasons or ["trusted on ledger and vendor-signed"],
            "ledger_state": ledger.get("state"), "ledger_label": ledger.get("label"), "block": ledger.get("block"),
            "sha256": sha256}
