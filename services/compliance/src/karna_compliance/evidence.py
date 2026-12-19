"""Evidence gathered from the lake for control evaluation: fleet device attributes aggregated per control area,
live log-source activity, the ATT&CK for ICS detection/monitoring model, and reference catalogues.

All reads go through LakeReader (scoped fleet__device / live__* with the national service scope inside the
service; public cyber__/catalog__/ops__/ref__ views). Results are per (region, sldc_code) so every scope's score is
an exact sum, which keeps the NLDC -> RLDC -> SLDC rollup consistent."""
from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import yaml

from karna_common.lake import LakeReader
from karna_contracts import Scope

NATIONAL = Scope(level="national", code="IN")
COLLECTION = yaml.safe_load((Path(__file__).parent / "collection_map.yaml").read_text(encoding="utf-8"))
_SAFE = re.compile(r"^[a-z0-9_]+$")

# CISA OT asset inventory (Aug 2025) high-priority attributes present in the Karna fleet model (IOT-11).
CISA_FIELDS = ["device_id", "name", "class", "vendor", "model", "firmware_version", "protocols", "open_ports",
               "network_zone", "purdue_level", "criticality", "lon", "ntp_source", "logging_capable"]


class EvidenceError(Exception):
    pass


def _ds_col(name: str) -> str:
    return "ds_" + re.sub(r"[^a-z0-9]+", "_", name.lower()).strip("_")


def _in(classes: list[str]) -> str:
    for c in classes:
        if not _SAFE.match(c):
            raise ValueError(f"bad class {c!r}")
    return "(" + ",".join(f"'{c}'" for c in classes) + ")"


def fleet_select(cfg: dict[str, Any]) -> str:
    lab = _in(cfg["lab_test_classes"])
    completeness = " + ".join(f'(CASE WHEN "{f}" IS NOT NULL THEN 1 ELSE 0 END)' for f in CISA_FIELDS)
    cols = [
        "region", "sldc_code", "count(*) AS n",
        "count(*) FILTER (WHERE criticality >= 4) AS n_crit",
        "count(*) FILTER (WHERE default_creds_changed) AS creds_changed",
        "count(*) FILTER (WHERE criticality >= 4 AND NOT default_creds_changed) AS crit_default_creds",
        "count(*) FILTER (WHERE network_zone IS NOT NULL) AS zoned",
        "count(*) FILTER (WHERE internet_exposed AND purdue_level <= 2) AS ot_internet",
        "count(*) FILTER (WHERE firmware_signed) AS fw_signed",
        "count(*) FILTER (WHERE logging_capable) AS logging",
        "count(*) FILTER (WHERE ntp_source IN ('nic_npl','gps')) AS ntp_ok",
        "count(*) FILTER (WHERE ntp_source = 'none') AS ntp_none",
        "count(*) FILTER (WHERE criticality >= 4 AND trusted_source) AS crit_trusted",
        f"count(*) FILTER (WHERE class IN {lab}) AS lab_req",
        f"count(*) FILTER (WHERE class IN {lab} AND lab_certificate IN ('CPRI','ERDA','YMPL')) AS lab_ok",
        "count(*) FILTER (WHERE iec62443_certified) AS iec62443",
        "count(*) FILTER (WHERE sbom_available) AS sbom",
        "count(*) FILTER (WHERE hbom_available) AS hbom",
        "count(*) FILTER (WHERE firmware_version IS NOT NULL AND firmware_sha256 IS NOT NULL) AS fw_recorded",
        "count(*) FILTER (WHERE eol) AS eol",
        "count(*) FILTER (WHERE cve_count > 0 AND patch_lag_days > ?) AS patch_late",
        "count(*) FILTER (WHERE cve_count > 0) AS with_cves",
        "count(*) FILTER (WHERE prior_reference_country) AS prior_ref",
        "count(*) FILTER (WHERE prior_reference_country AND (lab_certificate = 'none' OR NOT trusted_source)) AS prior_ref_gap",
        "count(*) FILTER (WHERE vendor_remote_access) AS vendor_remote",
        "count(*) FILTER (WHERE live) AS live",
        "sum(len(string_split(coalesce(protocols_secured, ''), ','))) FILTER (WHERE protocols_secured <> '') AS proto_total",
        "sum(len(regexp_extract_all(coalesce(protocols_secured, ''), ':1'))) AS proto_secured",
        f"sum({completeness}) AS cisa_fields_present",
    ]
    for name, rule in COLLECTION["sources"].items():
        col = _ds_col(name)
        if rule["rule"] == "live":
            cols.append(f"count(*) FILTER (WHERE live) AS {col}")
        elif rule["rule"] == "firmware_hash":
            cols.append(f"count(*) FILTER (WHERE firmware_sha256 IS NOT NULL) AS {col}")
        elif rule["rule"] == "inventory":
            cols.append(f"count(*) AS {col}")
        elif rule["rule"] == "logging":
            cls = rule.get("classes")
            cols.append(f"count(*) FILTER (WHERE logging_capable{' AND class IN ' + _in(cls) if cls else ''}) AS {col}")
    return ", ".join(cols)


def fleet_by_area(lake: LakeReader, cfg: dict[str, Any]) -> list[dict[str, Any]]:
    try:
        return lake.sql_scoped("fleet__device", NATIONAL, fleet_select(cfg), [cfg["patch_sla_days"]],
                               tail="GROUP BY region, sldc_code")
    except Exception as e:
        raise EvidenceError(f"fleet__device unavailable: {type(e).__name__}: {str(e)[:200]}") from e


def live_sources_by_area(lake: LakeReader, since_utc: Any) -> dict[tuple[Any, Any], int] | None:
    """Distinct devices that sent telemetry or security events since `since_utc`; None if no live views."""
    out: dict[tuple[Any, Any], int] = {}
    found = False
    for view in ("live__telemetry", "live__security_event"):
        try:
            rows = lake.sql_scoped(view, NATIONAL, "region, sldc_code, count(DISTINCT device_id) AS n", [since_utc],
                                   tail="AND ts >= ? GROUP BY region, sldc_code")
        except Exception:
            continue
        found = True
        for r in rows:
            k = (r["region"], r["sldc_code"])
            out[k] = max(out.get(k, 0), r["n"])
    return out if found else None


def sum_rows(rows: list[dict[str, Any]]) -> dict[str, Any]:
    t: dict[str, Any] = {}
    for r in rows:
        for k, v in r.items():
            if k in ("region", "sldc_code"):
                continue
            t[k] = t.get(k, 0) + (v or 0)
    return t


# ------------------------------------------------------------------ ATT&CK ICS detection model (public reference)
def detection_model(lake: LakeReader) -> dict[str, Any]:
    tech = lake.sql_public("SELECT technique_id, name, tactics FROM cyber__attack_ics_technique "
                           "WHERE NOT revoked AND NOT deprecated ORDER BY technique_id")
    det = lake.sql_public("SELECT src_id AS strategy, dst_id AS technique FROM cyber__attack_ics_relationship "
                          "WHERE relationship_type = 'detects'")
    strat = {r["detection_strategy_id"]: r for r in lake.sql_public(
        "SELECT detection_strategy_id, name, analytics FROM cyber__attack_ics_detection_strategy")}
    an = {r["analytic_id"]: list(r["data_components"] or []) for r in lake.sql_public(
        "SELECT analytic_id, data_components FROM cyber__attack_ics_analytic")}
    dcs = {r["data_component_id"]: r["name"] for r in lake.sql_public(
        "SELECT data_component_id, name FROM cyber__attack_ics_data_component")}
    sources = [r["name"] for r in lake.sql_public("SELECT name FROM cyber__attack_ics_data_source ORDER BY name")]
    override = COLLECTION["component_source"]

    def source_of(dc: str) -> str | None:
        if dc in override:
            return override[dc]
        name = dcs.get(dc, "")
        best = max((s for s in sources if name.startswith(s)), key=len, default=None)
        return best

    by_tech: dict[str, list[str]] = {}
    for r in det:
        by_tech.setdefault(r["technique"], []).append(r["strategy"])
    rows = []
    for t in tech:
        sids = sorted(by_tech.get(t["technique_id"], []))
        comps = sorted({dc for s in sids for a in (strat.get(s, {}).get("analytics") or []) for dc in an.get(a, [])})
        rows.append({"technique_id": t["technique_id"], "name": t["name"], "tactics": list(t["tactics"] or []),
                     "detection_strategies": [{"id": s, "name": strat.get(s, {}).get("name")} for s in sids],
                     "data_components": [{"id": dc, "name": dcs.get(dc), "data_source": source_of(dc)} for dc in comps]})
    return {"techniques": rows, "data_sources": sources}
