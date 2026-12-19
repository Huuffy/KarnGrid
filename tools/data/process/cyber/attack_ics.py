"""MITRE ATT&CK for ICS (STIX 2.1) -> normalised tables in data/processed/cyber/attack_ics_*.

Usage: .venv\\Scripts\\python -I -X utf8 tools/data/process/cyber/attack_ics.py
Source: data/raw/mitre_ics/ics-attack.json (byte-identical copy in data/raw/devsecops/attack_ics/).
"""
from __future__ import annotations

import filecmp
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import pyarrow as pa  # noqa: E402

from _lake import RAW, connect, write_dataset  # noqa: E402

sys.stdout.reconfigure(encoding="utf-8")
T = "cyber/attack_ics.py v1"
SRC = RAW / "mitre_ics" / "ics-attack.json"
DUP = RAW / "devsecops" / "attack_ics" / "ics-attack.json"
LIC = "MITRE ATT&CK Terms of Use (royalty-free, attribution required)"


def ext_id(o):
    """Current ATT&CK id; falls back to the legacy 'mitre-ics-attack' id used by some deprecated objects."""
    if o is None:
        return None
    refs = o.get("external_references", [])
    for src in ("mitre-attack", "mitre-ics-attack"):
        for r in refs:
            if r.get("source_name") == src and r.get("external_id"):
                return r["external_id"]
    return None


def url(o):
    for r in o.get("external_references", []):
        if r.get("source_name") == "mitre-attack":
            return r.get("url")
    return None


def status(o):
    return "revoked" if o.get("revoked") else "deprecated" if o.get("x_mitre_deprecated") else "active"


def main() -> None:
    bundle = json.load(open(SRC, encoding="utf-8"))
    objs = bundle["objects"]
    coll = next(o for o in objs if o["type"] == "x-mitre-collection")
    version = coll.get("x_mitre_version")
    by = {o["id"]: o for o in objs}
    dup_same = DUP.exists() and filecmp.cmp(SRC, DUP, shallow=False)
    sources = [{"path": "data/raw/mitre_ics/ics-attack.json", "refetchable": True,
                "refetch": f"curl -L -o data/raw/mitre_ics/ics-attack.json https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/ics-attack/ics-attack-{version}.json"}]
    cit = f"MITRE ATT&CK for ICS v{version} (STIX 2.1, attack-stix-data)"
    con = connect()
    res = []

    def put(name, rows, pk, sort, cols, checks=None, desc=""):
        con.register(f"a_{name}", pa.Table.from_pylist(rows))
        res.append(write_dataset(con, "cyber", f"attack_ics_{name}", f"SELECT * FROM a_{name}", sort_by=sort, pk=pk,
                                 columns=cols, sources=sources, rows_in=len(rows), transform=T, licence=LIC,
                                 citation=cit, checks=checks, description=desc))

    common = {"stix_id": "STIX id", "name": "name", "description": "description (markdown)", "status": "active / deprecated / revoked",
              "version": "x_mitre_version", "created": "created", "modified": "modified", "url": "attack.mitre.org URL",
              "domains": "x_mitre_domains"}

    def base(o):
        return {"stix_id": o["id"], "name": o.get("name"), "description": o.get("description"), "status": status(o),
                "version": o.get("x_mitre_version"), "created": o.get("created"), "modified": o.get("modified"),
                "url": url(o), "domains": o.get("x_mitre_domains") or []}

    # ---- generic object table (everything except relationships)
    allrows = [{"stix_id": o["id"], "type": o["type"], "external_id": ext_id(o), "name": o.get("name"), "status": status(o),
                "modified": o.get("modified"), "raw_json": json.dumps(o, ensure_ascii=False)}
               for o in objs if o["type"] != "relationship"]
    put("object", allrows, ["stix_id"], ["type", "external_id", "stix_id"],
        {"stix_id": "STIX id", "type": "STIX type", "external_id": "ATT&CK id", "name": "name", "status": "status",
         "modified": "modified", "raw_json": "full STIX object JSON"},
        checks=[{"name": "by_type", "sql": "SELECT string_agg(type||'='||n, ', ') FROM (SELECT type, count(*) n FROM t GROUP BY 1 ORDER BY 1)", "info": True},
                {"name": "duplicate_raw_copy_identical", "sql": f"SELECT {str(dup_same).lower()}", "op": "==", "value": True}],
        desc="Every non-relationship STIX object with its raw JSON.")

    # ---- tactics
    matrix = next(o for o in objs if o["type"] == "x-mitre-matrix")
    order = {r: i for i, r in enumerate(matrix.get("tactic_refs", []))}
    tac = [{"tactic_id": ext_id(o), **base(o), "shortname": o.get("x_mitre_shortname"), "matrix_order": order.get(o["id"])}
           for o in objs if o["type"] == "x-mitre-tactic"]
    short2tac = {t["shortname"]: t["tactic_id"] for t in tac}
    put("tactic", tac, ["tactic_id"], ["matrix_order", "tactic_id"],
        {"tactic_id": "TA id", **common, "shortname": "kill-chain phase name", "matrix_order": "column order in ICS matrix"},
        checks=[{"name": "tactics==12", "sql": "SELECT count(*) FROM t", "op": "==", "value": 12}], desc="ICS tactics.")

    # ---- techniques
    parent = {}
    for r in objs:
        if r["type"] == "relationship" and r["relationship_type"] == "subtechnique-of":
            parent[r["source_ref"]] = ext_id(by[r["target_ref"]])
    tech = []
    for o in objs:
        if o["type"] != "attack-pattern":
            continue
        phases = [k["phase_name"] for k in o.get("kill_chain_phases", []) if k.get("kill_chain_name") == "mitre-ics-attack"]
        tech.append({"technique_id": ext_id(o), **base(o), "tactics": [short2tac.get(p, p) for p in phases],
                     "tactic_shortnames": phases, "platforms": o.get("x_mitre_platforms") or [],
                     "is_subtechnique": bool(o.get("x_mitre_is_subtechnique")), "parent_id": parent.get(o["id"]),
                     "revoked": bool(o.get("revoked")), "deprecated": bool(o.get("x_mitre_deprecated")),
                     "detection": o.get("x_mitre_detection"), "data_sources": o.get("x_mitre_data_sources") or []})
    put("technique", tech, ["technique_id"], ["technique_id"],
        {"technique_id": "T id", **common, "tactics": "TA ids", "tactic_shortnames": "kill-chain phase names",
         "platforms": "x_mitre_platforms", "is_subtechnique": "sub-technique flag", "parent_id": "parent T id",
         "revoked": "revoked flag (see attack_ics_revoked_map)", "deprecated": "x_mitre_deprecated flag",
         "detection": "legacy detection text", "data_sources": "legacy data sources"},
        checks=[{"name": "active_techniques==104", "sql": "SELECT count(*) FROM t WHERE status='active'", "op": "==", "value": 104},
                {"name": "deprecated", "sql": "SELECT count(*) FROM t WHERE status='deprecated'", "info": True},
                {"name": "revoked", "sql": "SELECT count(*) FROM t WHERE status='revoked'", "info": True},
                {"name": "active_without_tactic", "sql": "SELECT count(*) FROM t WHERE status='active' AND len(tactics)=0", "op": "==", "value": 0}],
        desc="ICS techniques and sub-techniques incl. revoked/deprecated.")

    # ---- mitigations
    mit = [{"mitigation_id": ext_id(o), **base(o), "labels": o.get("labels") or []} for o in objs if o["type"] == "course-of-action"]
    put("mitigation", mit, ["mitigation_id"], ["mitigation_id"],
        {"mitigation_id": "M id", **common, "labels": "framework labels (IEC 62443 / NIST 800-53 refs)"},
        checks=[{"name": "with_labels", "sql": "SELECT count(*) FROM t WHERE len(labels)>0", "info": True}], desc="ICS mitigations.")

    # ---- assets
    ast = [{"asset_id": ext_id(o), **base(o), "sectors": o.get("x_mitre_sectors") or [], "platforms": o.get("x_mitre_platforms") or [],
            "related_assets": json.dumps(o.get("x_mitre_related_assets") or [], ensure_ascii=False)}
           for o in objs if o["type"] == "x-mitre-asset"]
    put("asset", ast, ["asset_id"], ["asset_id"],
        {"asset_id": "A id", **common, "sectors": "sectors", "platforms": "platforms", "related_assets": "related assets JSON"},
        desc="ICS asset types targeted by techniques.")

    # ---- groups / software / campaigns
    grp = [{"group_id": ext_id(o), **base(o), "aliases": o.get("aliases") or []} for o in objs if o["type"] == "intrusion-set"]
    put("group", grp, ["group_id"], ["group_id"], {"group_id": "G id", **common, "aliases": "aliases"}, desc="Threat groups.")
    sw = [{"software_id": ext_id(o), "software_type": o["type"], **base(o), "aliases": o.get("x_mitre_aliases") or [],
           "platforms": o.get("x_mitre_platforms") or []} for o in objs if o["type"] in ("malware", "tool")]
    put("software", sw, ["software_id"], ["software_id"],
        {"software_id": "S id", "software_type": "malware / tool", **common, "aliases": "aliases", "platforms": "platforms"},
        desc="Malware and tools.")
    camp = [{"campaign_id": ext_id(o), **base(o), "aliases": o.get("aliases") or [], "first_seen": o.get("first_seen"),
             "last_seen": o.get("last_seen")} for o in objs if o["type"] == "campaign"]
    put("campaign", camp, ["campaign_id"], ["campaign_id"],
        {"campaign_id": "C id", **common, "aliases": "aliases", "first_seen": "first seen", "last_seen": "last seen"},
        desc="Campaigns (e.g. Ukraine power grid attacks, FrostyGoop).")

    # ---- detection: data components, detection strategies, analytics, (deprecated) data sources
    dc = [{"data_component_id": ext_id(o), **base(o),
           "log_sources": json.dumps(o.get("x_mitre_log_sources") or [], ensure_ascii=False),
           "data_source_ref": o.get("x_mitre_data_source_ref")} for o in objs if o["type"] == "x-mitre-data-component"]
    put("data_component", dc, ["data_component_id"], ["data_component_id"],
        {"data_component_id": "DC id", **common, "log_sources": "x_mitre_log_sources JSON", "data_source_ref": "legacy data source STIX ref"},
        desc="Data components.")
    an = []
    for o in objs:
        if o["type"] != "x-mitre-analytic":
            continue
        refs = o.get("x_mitre_log_source_references") or []
        an.append({"analytic_id": ext_id(o), **base(o), "platforms": o.get("x_mitre_platforms") or [],
                   "data_components": sorted({ext_id(by[r["x_mitre_data_component_ref"]]) for r in refs if r.get("x_mitre_data_component_ref") in by}),
                   "log_source_refs": json.dumps(refs, ensure_ascii=False),
                   "mutable_elements": json.dumps(o.get("x_mitre_mutable_elements") or [], ensure_ascii=False)})
    put("analytic", an, ["analytic_id"], ["analytic_id"],
        {"analytic_id": "AN id", **common, "platforms": "platforms", "data_components": "DC ids used",
         "log_source_refs": "log source refs JSON", "mutable_elements": "tunable elements JSON"}, desc="Detection analytics.")
    det = [{"detection_strategy_id": ext_id(o), **base(o),
            "analytics": [ext_id(by[a]) for a in o.get("x_mitre_analytic_refs", []) if a in by]}
           for o in objs if o["type"] == "x-mitre-detection-strategy"]
    put("detection_strategy", det, ["detection_strategy_id"], ["detection_strategy_id"],
        {"detection_strategy_id": "DET id", **common, "analytics": "AN ids"}, desc="Detection strategies (detect techniques).")
    ds = [{"data_source_id": ext_id(o), **base(o), "platforms": o.get("x_mitre_platforms") or [],
           "collection_layers": o.get("x_mitre_collection_layers") or []} for o in objs if o["type"] == "x-mitre-data-source"]
    put("data_source", ds, ["data_source_id"], ["data_source_id"],
        {"data_source_id": "DS id", **common, "platforms": "platforms", "collection_layers": "collection layers"},
        desc="Legacy data sources (all deprecated in this release).")

    # ---- relationships
    rel = []
    for r in objs:
        if r["type"] != "relationship":
            continue
        s, d = by.get(r["source_ref"]), by.get(r["target_ref"])
        rel.append({"rel_stix_id": r["id"], "relationship_type": r["relationship_type"],
                    "src_stix_id": r["source_ref"], "src_type": r["source_ref"].split("--")[0], "src_id": ext_id(s) if s else None,
                    "src_status": status(s) if s else None,
                    "dst_stix_id": r["target_ref"], "dst_type": r["target_ref"].split("--")[0], "dst_id": ext_id(d) if d else None,
                    "dst_status": status(d) if d else None,
                    "description": r.get("description"), "status": status(r), "modified": r.get("modified")})
    put("relationship", rel, ["rel_stix_id"], ["relationship_type", "src_id", "dst_id", "rel_stix_id"],
        {"rel_stix_id": "STIX relationship id", "relationship_type": "uses / mitigates / targets / detects / subtechnique-of / revoked-by / attributed-to",
         "src_stix_id": "source STIX id", "src_type": "source STIX type", "src_id": "source ATT&CK id", "src_status": "source object status",
         "dst_stix_id": "target STIX id", "dst_type": "target STIX type", "dst_id": "target ATT&CK id", "dst_status": "target object status",
         "description": "relationship description", "status": "relationship status", "modified": "modified"},
        checks=[{"name": "dangling_refs", "sql": "SELECT count(*) FROM t WHERE src_id IS NULL OR dst_id IS NULL", "op": "==", "value": 0},
                {"name": "by_type", "sql": "SELECT string_agg(relationship_type||'='||n, ', ') FROM (SELECT relationship_type, count(*) n FROM t GROUP BY 1 ORDER BY 2 DESC)", "info": True},
                {"name": "mitigates_to_non_active_technique", "sql": "SELECT count(*) FROM t WHERE relationship_type='mitigates' AND dst_status<>'active'", "info": True}],
        desc="All STIX relationships with resolved ATT&CK ids.")

    # ---- revoked -> current map (+ deprecated with no replacement)
    rb = {r["source_ref"]: r["target_ref"] for r in objs if r["type"] == "relationship" and r["relationship_type"] == "revoked-by"}
    rmap = []
    for o in objs:
        if o["type"] in ("relationship", "x-mitre-collection", "marking-definition", "identity"):
            continue
        if o.get("revoked"):
            chain, cur = [], o["id"]
            while cur in rb and cur not in chain:
                chain.append(cur)
                cur = rb[cur]
            tgt = by.get(cur)
            rmap.append({"old_id": ext_id(o), "old_name": o.get("name"), "object_type": o["type"], "change": "revoked",
                         "new_id": ext_id(tgt) if tgt and cur != o["id"] else None, "new_name": tgt.get("name") if tgt and cur != o["id"] else None,
                         "new_status": status(tgt) if tgt and cur != o["id"] else None, "hops": len(chain), "modified": o.get("modified")})
        elif o.get("x_mitre_deprecated") and o["type"] in ("attack-pattern", "course-of-action", "intrusion-set", "malware", "tool", "campaign", "x-mitre-data-source"):
            rmap.append({"old_id": ext_id(o), "old_name": o.get("name"), "object_type": o["type"], "change": "deprecated",
                         "new_id": None, "new_name": None, "new_status": None, "hops": 0, "modified": o.get("modified")})
    put("revoked_map", rmap, ["old_id"], ["object_type", "old_id"],
        {"old_id": "revoked or deprecated ATT&CK id", "old_name": "its name", "object_type": "STIX type",
         "change": "revoked (has replacement) / deprecated (no replacement)", "new_id": "current replacement id (revoked-by chain resolved)",
         "new_name": "replacement name", "new_status": "replacement status", "hops": "revoked-by chain length", "modified": "modified"},
        checks=[{"name": "T0855->T1692.001", "sql": "SELECT new_id FROM t WHERE old_id='T0855'", "op": "==", "value": "T1692.001"},
                {"name": "revoked_without_target", "sql": "SELECT count(*) FROM t WHERE change='revoked' AND new_id IS NULL", "op": "==", "value": 0},
                {"name": "revoked_target_not_active", "sql": "SELECT count(*) FROM t WHERE change='revoked' AND new_status<>'active'", "op": "==", "value": 0},
                {"name": "deprecated_techniques", "sql": "SELECT string_agg(old_id, ',' ORDER BY old_id) FROM t WHERE change='deprecated' AND object_type='attack-pattern'", "info": True}],
        desc="Revoked ATT&CK ids -> current ids, plus deprecated ids with no replacement.")
    print("attack_ics.py done:", "ALL PASS" if all(r["pass"] for r in res) else "SOME FAILED")


if __name__ == "__main__":
    main()
