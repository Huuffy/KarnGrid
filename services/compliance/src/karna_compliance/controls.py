"""Evaluators for the 50 CERT-In controls (catalog__certin_control).

Each evaluator gets an `Ctx` for one scope and returns (status, score 0..1 | None, evidence). Evidence is real:
fleet attributes, live log activity, the hash-chained audit log, NTP samples of this host, connector feed loads,
incident records (via incidents' service API) and attestations. A control whose evidence Karna does not hold is
`not_evaluated` with the reason; it is excluded from the score, never counted as a pass.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable

Result = tuple[str, float | None, dict[str, Any]]


@dataclass
class Ctx:
    scope_type: str
    scope_id: str
    fleet: dict[str, Any]                     # summed fleet__device aggregates for the scope
    live_devices: int | None                  # devices with log events in the active window; None = no live views
    cfg: dict[str, Any]                        # [compliance] thresholds
    now: float
    attestations: dict[str, list[dict[str, Any]]]   # control_id -> valid attestations covering this scope
    ntp: dict[str, Any] | None                # latest host NTP sample summary
    retention: list[dict[str, Any]]           # log stores with retention days and region
    audit: dict[str, Any]                     # audit chain status
    feeds: list[dict[str, Any]]               # connector feed loads
    ciad_latest: str | None                   # latest CERT-In advisory issue date in the lake
    ir: dict[str, Any] | None                 # incidents evidence filtered to the scope, None = service unavailable
    coverage: dict[str, Any] | None           # ATT&CK ICS monitoring coverage summary for the scope
    extra: dict[str, Any] = field(default_factory=dict)


def _pct(ok: float, n: float, c: Ctx, ev: dict[str, Any]) -> Result:
    if not n:
        return "not_evaluated", None, {**ev, "reason": "no applicable devices in scope"}
    s = ok / n
    st = "pass" if s * 100 >= c.cfg["pass_pct"] else "partial" if s * 100 >= c.cfg["partial_pct"] else "fail"
    return st, round(s, 4), {**ev, "numerator": ok, "denominator": n, "pct": round(100 * s, 2)}


def _zero(bad: float, n: float, ev: dict[str, Any]) -> Result:
    if not n:
        return "not_evaluated", None, {**ev, "reason": "no applicable records in scope"}
    return ("pass" if bad == 0 else "fail"), round(1 - bad / n, 4), {**ev, "violations": bad, "population": n}


def _ne(reason: str) -> Result:
    return "not_evaluated", None, {"reason": reason}


def _attest(c: Ctx, cid: str, ev: dict[str, Any] | None = None) -> Result:
    a = c.attestations.get(cid, [])
    if a:
        best = max(a, key=lambda x: x["valid_until"])
        return "pass", 1.0, {**(ev or {}), "attestation": {k: best[k] for k in ("id", "scope_id", "attested_by", "attested_at",
                                                                              "valid_until", "doc_sha256", "statement")}}
    return "fail", 0.0, {**(ev or {}), "reason": "no valid attestation for this scope or a parent scope"}


def _hybrid(c: Ctx, cid: str, auto: Result) -> Result:
    st, sc, ev = auto
    att = c.attestations.get(cid, [])
    ev = {**ev, "attested": bool(att)}
    if st == "not_evaluated":
        return _attest(c, cid, ev)
    if not att:
        return ("partial" if st == "pass" else st), (sc * 0.5 if sc is not None else None), {
            **ev, "reason": "automated part evaluated; manual part needs an attestation"}
    return st, sc, ev


F = Callable[[Ctx], Result]
E: dict[str, F] = {}


def ev(cid: str) -> Callable[[F], F]:
    def deco(fn: F) -> F:
        E[cid] = fn
        return fn
    return deco


# ------------------------------------------------------------------ A. IoT / OT device security
@ev("IOT-01")
def iot01(c: Ctx) -> Result:
    f = c.fleet
    st, sc, e = _pct(f["creds_changed"], f["n"], c, {"source": "fleet__device.default_creds_changed"})
    if f["crit_default_creds"]:
        st = "fail"
        e["critical_devices_with_default_creds"] = f["crit_default_creds"]
    return st, sc, e


@ev("IOT-02")
def iot02(c: Ctx) -> Result:
    return _ne("device identity certificates (device_identity) are not part of the fleet inventory")


@ev("IOT-03")
def iot03(c: Ctx) -> Result:
    f = c.fleet
    st, sc, e = _pct(max(f["zoned"] - f["ot_internet"], 0), f["n"], c,
                     {"source": "fleet__device.network_zone; internet_exposed at Purdue <= 2"})
    if f["ot_internet"]:
        st, e["ot_devices_internet_exposed"] = "fail", f["ot_internet"]
    return st, sc, e


@ev("IOT-04")
def iot04(c: Ctx) -> Result:
    return _pct(c.fleet["proto_secured"], c.fleet["proto_total"], c, {"source": "fleet__device.protocols_secured",
                                                                       "unit": "device-protocol pairs"})


@ev("IOT-05")
def iot05(c: Ctx) -> Result:
    return _ne("no approved port baseline (device_port.in_baseline) in the fleet inventory")


@ev("IOT-06")
def iot06(c: Ctx) -> Result:
    return _zero(c.fleet["ot_internet"], c.fleet["n"], {"source": "fleet__device internet_exposed AND purdue_level <= 2"})


@ev("IOT-07")
def iot07(c: Ctx) -> Result:
    return _attest(c, "IOT-07", {"reason_auto": "firewall rule sets are not ingested; whitelist review is attested"})


@ev("IOT-08")
def iot08(c: Ctx) -> Result:
    return _pct(c.fleet["fw_signed"], c.fleet["n"], c, {"source": "fleet__device.firmware_signed"})


@ev("IOT-09")
def iot09(c: Ctx) -> Result:
    return _ne("Electronic Security Perimeter (esp) assignments are not part of the fleet inventory")


@ev("IOT-10")
def iot10(c: Ctx) -> Result:
    return _ne("NCIIPC submission dates are not recorded in the fleet inventory")


@ev("IOT-11")
def iot11(c: Ctx) -> Result:
    from .evidence import CISA_FIELDS
    return _pct(c.fleet["cisa_fields_present"], c.fleet["n"] * len(CISA_FIELDS), c,
                {"source": "fleet__device", "fields": CISA_FIELDS})


# ------------------------------------------------------------------ B. Continuous monitoring
@ev("MON-01")
def mon01(c: Ctx) -> Result:
    if c.live_devices is None:
        return _ne("no live telemetry/security-event partitions in the current snapshot")
    st, sc, e = _pct(min(c.live_devices, c.fleet["logging"]), c.fleet["logging"], c,
                     {"source": "live__telemetry + live__security_event (distinct devices)",
                      "window_h": c.cfg["log_source_active_h"], "karna_audit_chain_ok": c.audit["ok"]})
    if not c.audit["ok"]:
        st = "fail"
    return st, sc, e


@ev("MON-02")
def mon02(c: Ctx) -> Result:
    bad = [r for r in c.retention if (r["retention_days"] is not None and r["retention_days"] < c.cfg["log_retention_min_days"])
           or r["region"] != c.cfg["log_storage_region"]]
    st, sc, e = _zero(len(bad), len(c.retention), {"stores": c.retention, "min_days": c.cfg["log_retention_min_days"],
                                                   "audit_oldest_age_days": c.audit.get("oldest_age_days")})
    e["non_compliant"] = [r["store"] for r in bad]
    return st, sc, e


@ev("MON-03")
def mon03(c: Ctx) -> Result:
    st, sc, e = _pct(c.fleet["ntp_ok"], c.fleet["n"], c, {"source": "fleet__device.ntp_source in (nic_npl, gps)",
                                                          "devices_without_time_source": c.fleet["ntp_none"]})
    e["karna_host_ntp"] = c.ntp
    if c.ntp and c.ntp.get("offset_ms") is not None and abs(c.ntp["offset_ms"]) > c.cfg["ntp_crit_ms"]:
        st = "fail"
    return st, sc, e


@ev("MON-04")
def mon04(c: Ctx) -> Result:
    if c.coverage is None:
        return _ne("ATT&CK for ICS detection model unavailable")
    cov = c.coverage
    st, sc, e = _pct(cov["covered_full"], cov["techniques_with_detection"], c,
                     {"source": "cyber__attack_ics_detection_strategy/analytic/data_component x fleet collection",
                      "techniques": cov["techniques"], "covered_any": cov["covered_any"], "covered_full": cov["covered_full"],
                      "live_devices": c.fleet["live"]})
    if not c.fleet["live"]:
        st = "fail"
        e["reason"] = "no live (IDS-tapped) devices in scope"
    return st, sc, e


@ev("MON-05")
def mon05(c: Ctx) -> Result:
    return _ne("no firewall devices or firewall log sources in the fleet inventory")


@ev("MON-06")
def mon06(c: Ctx) -> Result:
    max_age = c.cfg["feed_max_age_h"] * 3600
    fresh = [f for f in c.feeds if f["ok"] and c.now - f["last_loaded_at"] <= max_age]
    auto = _pct(len(fresh), len(c.feeds), c, {"feeds": c.feeds, "certin_ciad_latest_issue": c.ciad_latest,
                                               "max_age_h": c.cfg["feed_max_age_h"]}) if c.feeds else \
        ("fail", 0.0, {"reason": "no threat-intel feed loads recorded by the connectors service",
                       "certin_ciad_latest_issue": c.ciad_latest})
    return _hybrid(c, "MON-06", auto)


@ev("MON-08")
def mon08(c: Ctx) -> Result:
    return _attest(c, "MON-08")


@ev("MON-09")
def mon09(c: Ctx) -> Result:
    return _ne("advisory-to-asset action tracking (cyber service cy_vuln_status) is not available")


# ------------------------------------------------------------------ C. Vulnerability management
for _cid, _why in (("VUL-01", "vulnerability assessment dates per device are not recorded"),
                   ("VUL-02", "ESP access-point VA records are not available"),
                   ("VUL-03", "ESP VA findings are not available"),
                   ("VUL-04", "audit findings register is not available")):
    E[_cid] = (lambda why: (lambda c: _ne(why)))(_why)


@ev("VUL-05")
def vul05(c: Ctx) -> Result:
    return _pct(c.fleet["fw_recorded"], c.fleet["n"], c, {"source": "fleet__device firmware_version + firmware_sha256"})


@ev("VUL-06")
def vul06(c: Ctx) -> Result:
    return _zero(c.fleet["patch_late"], c.fleet["with_cves"], {"source": "fleet__device cve_count > 0 AND patch_lag_days > SLA",
                                                               "sla_days": c.cfg["patch_sla_days"]})


@ev("VUL-07")
def vul07(c: Ctx) -> Result:
    if not c.fleet["eol"]:
        return "pass", 1.0, {"eol_devices": 0}
    return _attest(c, "VUL-07", {"eol_devices": c.fleet["eol"], "needs": "board-approved replacement plan"})


@ev("VUL-08")
def vul08(c: Ctx) -> Result:
    if not c.fleet["eol"]:
        return "pass", 1.0, {"eol_devices": 0}
    return _attest(c, "VUL-08", {"eol_devices": c.fleet["eol"], "needs": "compensating controls on legacy devices"})


@ev("VUL-09")
def vul09(c: Ctx) -> Result:
    return _attest(c, "VUL-09")


@ev("VUL-10")
def vul10(c: Ctx) -> Result:
    return _attest(c, "VUL-10")


# ------------------------------------------------------------------ D. Supply chain
@ev("SUP-01")
def sup01(c: Ctx) -> Result:
    return _pct(c.fleet["crit_trusted"], c.fleet["n_crit"], c, {"source": "fleet__device trusted_source (criticality >= 4)"})


@ev("SUP-02")
def sup02(c: Ctx) -> Result:
    return _pct(c.fleet["lab_ok"], c.fleet["lab_req"], c, {"source": "fleet__device lab_certificate in CPRI/ERDA/YMPL",
                                                           "classes": c.cfg["lab_test_classes"]})


@ev("SUP-03")
def sup03(c: Ctx) -> Result:
    return _pct(c.fleet["iec62443"], c.fleet["n"], c, {"source": "fleet__device.iec62443_certified"})


@ev("SUP-04")
def sup04(c: Ctx) -> Result:
    return _attest(c, "SUP-04")


@ev("SUP-05")
def sup05(c: Ctx) -> Result:
    return _pct(c.fleet["sbom"], c.fleet["n"], c, {"source": "fleet__device.sbom_available"})


@ev("SUP-06")
def sup06(c: Ctx) -> Result:
    return _ne("SBOM component field completeness needs sbom_component records (not in the lake)")


@ev("SUP-07")
def sup07(c: Ctx) -> Result:
    return _pct(c.fleet["hbom"], c.fleet["n"], c, {"source": "fleet__device.hbom_available"})


@ev("SUP-08")
def sup08(c: Ctx) -> Result:
    return _ne("VEX status per SBOM component is not in the lake")


@ev("SUP-09")
def sup09(c: Ctx) -> Result:
    return _zero(c.fleet["prior_ref_gap"], c.fleet["prior_ref"],
                 {"source": "fleet__device prior_reference_country without lab test or trusted-source clearance"})


@ev("SUP-10")
def sup10(c: Ctx) -> Result:
    n = c.fleet["vendor_remote"]
    if n == 0:
        return "pass", 1.0, {"devices_with_vendor_remote_access": 0}
    # vendor access exists: due diligence, jump host + MFA + recording must be attested (SC Sec 17)
    return _attest(c, "SUP-10", {"devices_with_vendor_remote_access": n})


@ev("SUP-11")
def sup11(c: Ctx) -> Result:
    return _attest(c, "SUP-11")


# ------------------------------------------------------------------ E. Incident response
@ev("IR-01")
def ir01(c: Ctx) -> Result:
    if c.ir is None:
        return _ne("incidents service unavailable")
    rows = c.ir["incidents"]
    return ("pass", 1.0, {"reportable_incidents": 0}) if not rows else _zero(
        sum(r["certin_late"] for r in rows), len(rows), {"source": "incidents (6 h clock)"})


@ev("IR-02")
def ir02(c: Ctx) -> Result:
    if c.ir is None:
        return _ne("incidents service unavailable")
    rows = [r for r in c.ir["incidents"] if r["sabotage_clock"]]
    return ("pass", 1.0, {"sabotage_incidents": 0}) if not rows else _zero(
        sum(r["sabotage_late"] for r in rows), len(rows), {"source": "incidents (24 h clock)"})


@ev("IR-03")
def ir03(c: Ctx) -> Result:
    if c.ir is None:
        return _ne("incidents service unavailable")
    rows = c.ir["incidents"]
    if not rows:
        return "pass", 1.0, {"reportable_incidents": 0}
    bad = sum(1 for r in rows if r["evidence_items"] == 0 or not r["evidence_retained"])
    return _zero(bad, len(rows), {"source": "incident evidence (sha256, retain_until >= close + 90 d)"})


@ev("IR-04")
def ir04(c: Ctx) -> Result:
    if c.ir is None:
        return _ne("incidents service unavailable")
    closed = [r for r in c.ir["incidents"] if r["closed"]]
    return ("pass", 1.0, {"closed_incidents": 0}) if not closed else _zero(
        sum(1 for r in closed if not r["has_rca"]), len(closed), {"source": "inc_rca"})


@ev("IR-05")
def ir05(c: Ctx) -> Result:
    if c.ir is None:
        return _ne("incidents service unavailable")
    closed = [r for r in c.ir["incidents"] if r["closed"]]
    auto = ("pass", 1.0, {"closed_incidents": 0}) if not closed else _pct(
        sum(1 for r in closed if r["has_lessons"] and r["isac_uploaded"]), len(closed), c, {"source": "inc_lessons"})
    return _hybrid(c, "IR-05", auto)


@ev("IR-06")
def ir06(c: Ctx) -> Result:
    v = (c.ir or {}).get("ccmp_latest")
    e = {"ccmp_latest": v}
    if v and v.get("sectoral_cert_reviewed_at") and v.get("certin_vetted_at") and v.get("board_approved_at") \
            and v["board_approved_at"] > c.now - 365 * 86400:
        e["ccmp_record_complete"] = True
    return _attest(c, "IR-06", e)


@ev("IR-07")
def ir07(c: Ctx) -> Result:
    if c.ir is None:
        return _ne("incidents service unavailable")
    held = [d for d in c.ir["drills"] if d["status"] in ("held", "closed")
            and d["held_on"] >= c.now - c.cfg["drill_max_age_days"] * 86400]
    overdue = c.ir["overdue_drill_findings"]
    if not held:
        return "fail", 0.0, {"reason": "no drill held in the last 12 months", "overdue_findings": overdue}
    return ("pass" if overdue == 0 else "fail"), (1.0 if overdue == 0 else 0.5), {"drills_held": len(held), "overdue_findings": overdue}


@ev("IR-08")
def ir08(c: Ctx) -> Result:
    if c.ir is None:
        return _ne("incidents service unavailable")
    pb = c.ir["playbooks"]
    missing = sorted(set(pb["ot_categories"]) - set(pb["categories_with_playbook"]))
    return _zero(len(missing), len(pb["ot_categories"]), {"ot_categories": pb["ot_categories"], "missing": missing,
                                                          "playbooks": pb["count"]})


@ev("IR-09")
def ir09(c: Ctx) -> Result:
    return _attest(c, "IR-09", {"contacts_updated": (c.ir or {}).get("contacts")})


@ev("IR-10")
def ir10(c: Ctx) -> Result:
    contacts = (c.ir or {}).get("contacts") or {}
    return _attest(c, "IR-10", {"certin_poc_recorded": "certin_poc" in contacts})


def evaluate(cid: str, check_type: str, c: Ctx) -> Result:
    fn = E.get(cid)
    if fn is None:
        return _ne(f"no evaluator for {cid}")
    return fn(c)
