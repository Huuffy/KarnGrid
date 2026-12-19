"""Reference seeds (data/seed) -> data/processed/ref/{nldc,rldc,sldc,discom,sldc_discom,powergrid_region,hierarchy_node}
plus a hierarchy integrity check (ref/_hierarchy_integrity.json).

Usage: .venv\\Scripts\\python -I -X utf8 tools/data/process/cyber/ref_seeds.py
The seeds are curated inputs and are never deleted. Hierarchy logic is data-driven: island UTs are detected
as SLDCs whose `rldc` is null in the seed, not by hard-coded state codes.
"""
from __future__ import annotations

import csv
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import pyarrow as pa  # noqa: E402

from _lake import PROC, SEED, connect, write_dataset, write_json  # noqa: E402

sys.stdout.reconfigure(encoding="utf-8")
T = "cyber/ref_seeds.py v1"
H = SEED / "karna_hierarchy_seed.json"
SL = SEED / "sldcs.csv"
DI = SEED / "discoms_pfc14.csv"
SRC = [{"path": "data/seed/karna_hierarchy_seed.json", "refetchable": False, "refetch": None, "note": "curated seed - never delete"},
       {"path": "data/seed/sldcs.csv", "refetchable": False, "refetch": None, "note": "curated seed - never delete"},
       {"path": "data/seed/discoms_pfc14.csv", "refetchable": False, "refetch": None, "note": "curated seed - never delete"}]
LIC = "Karna curated seed (public sources listed in source_notes)"
BBOX = "lon BETWEEN 68 AND 98 AND lat BETWEEN 6 AND 37.6"


def main():
    h = json.load(open(H, encoding="utf-8"))
    sl_csv = {r["code"]: r for r in csv.DictReader(open(SL, encoding="utf-8"))}
    di_csv = list(csv.DictReader(open(DI, encoding="utf-8")))
    con = connect()
    res = []
    cit = "data/seed/karna_hierarchy_seed.json; " + "; ".join(f"{k}: {v}" for k, v in h["source_notes"].items())

    def put(name, rows, pk, sort, cols, checks=None, desc=""):
        con.register(f"r_{name}", pa.Table.from_pylist(rows))
        res.append(write_dataset(con, "ref", name, f"SELECT * FROM r_{name}", sort_by=sort, pk=pk, columns=cols, sources=SRC,
                                 rows_in=len(rows), transform=T, licence=LIC, citation=cit, checks=checks, description=desc))

    geo = {"lat": ("latitude (city-level approximation)", "deg"), "lon": ("longitude (city-level approximation)", "deg")}
    n = h["nldc"]
    put("nldc", [n], ["id"], ["id"], {"id": "NLDC", "name": "name", "org": "operator", "city": "city", "address": "address", **geo,
                                       "website": "website", "website_http_ok": "HTTP check 2026-10-31"},
        checks=[{"name": "exactly_1", "sql": "SELECT count(*) FROM t", "op": "==", "value": 1},
                {"name": "in_india_bbox", "sql": f"SELECT count(*) FROM t WHERE NOT ({BBOX})", "op": "==", "value": 0}], desc="National Load Despatch Centre.")
    rl = [{**r, "parent_id": n["id"]} for r in h["rldcs"]]
    put("rldc", rl, ["id"], ["id"], {"id": "RLDC id", "region": "grid region code", "name": "name", "city": "city", "address": "address", **geo,
                                      "website": "website", "website_http_ok": "HTTP check", "parent_id": "NLDC"},
        checks=[{"name": "exactly_5", "sql": "SELECT count(*) FROM t", "op": "==", "value": 5},
                {"name": "regions", "sql": "SELECT string_agg(region, ',' ORDER BY region) FROM t", "op": "==", "value": "ER,NER,NR,SR,WR"},
                {"name": "in_india_bbox", "sql": f"SELECT count(*) FROM t WHERE NOT ({BBOX})", "op": "==", "value": 0}], desc="Regional Load Despatch Centres.")
    sld, bridge, csv_mismatch = [], [], []
    for s in h["sldcs"]:
        c = sl_csv.get(s["code"])
        if c is None:
            csv_mismatch.append(f"{s['code']} missing in sldcs.csv")
        else:
            for k in ("state_ut", "rldc", "sldc_operator", "stu"):
                if (c.get(k) or None) != (s.get(k) or None) and not (k == "rldc" and not c.get(k) and s.get(k) is None):
                    csv_mismatch.append(f"{s['code']}.{k}: json={s.get(k)!r} csv={c.get(k)!r}")
        sld.append({"code": s["code"], "state_ut": s["state_ut"], "rldc": s["rldc"], "is_island": s["rldc"] is None,
                    "sldc_operator": s["sldc_operator"], "sldc_city": s["sldc_city"], "lat": s["lat"], "lon": s["lon"],
                    "coord_precision": s.get("coord_precision"), "website": s["website"], "website_http_ok": s["website_http_ok"],
                    "stu": s["stu"], "discoms": s["discoms"], "n_discoms": len(s["discoms"])})
        for d in s["discoms"]:
            bridge.append({"sldc_code": s["code"], "discom_name": d})
    for code in sl_csv:
        if code not in {s["code"] for s in h["sldcs"]}:
            csv_mismatch.append(f"{code} only in sldcs.csv")
    con.register("rl_ids", pa.Table.from_pylist(rl))
    put("sldc", sld, ["code"], ["rldc", "code"],
        {"code": "state/UT control-area code", "state_ut": "state / UT", "rldc": "parent RLDC (null = island UT, no synchronous RLDC)",
         "is_island": "derived: rldc is null", "sldc_operator": "SLDC operator", "sldc_city": "SLDC city", **geo,
         "coord_precision": "coordinate precision note", "website": "website", "website_http_ok": "HTTP check", "stu": "state transmission utility",
         "discoms": "DISCOM names served", "n_discoms": "count"},
        checks=[{"name": "rows==37", "sql": "SELECT count(*) FROM t", "op": "==", "value": 37},
                {"name": "rldc_fk", "sql": "SELECT count(*) FROM t WHERE rldc IS NOT NULL AND rldc NOT IN (SELECT id FROM rl_ids)", "op": "==", "value": 0},
                {"name": "islands_without_rldc", "sql": "SELECT string_agg(code, ',' ORDER BY code) FROM t WHERE rldc IS NULL", "op": "==", "value": "AN,LD"},
                {"name": "json_vs_csv_mismatches", "sql": f"SELECT {len(csv_mismatch)}", "op": "==", "value": 0},
                {"name": "in_india_bbox", "sql": f"SELECT count(*) FROM t WHERE NOT ({BBOX})", "op": "==", "value": 0},
                {"name": "per_rldc", "sql": "SELECT string_agg(coalesce(rldc,'island')||'='||n, ', ') FROM (SELECT rldc, count(*) n FROM t GROUP BY 1 ORDER BY 1)", "info": True}],
        desc="State / UT load despatch centres (control areas).")
    sl_by = {s["code"]: s for s in sld}
    dis = []
    for d in di_csv:
        s = sl_by.get(d["state_code"])
        dis.append({"name": d["name"], "state_code": d["state_code"], "sldc_code": d["state_code"] if s else None,
                    "rldc": s["rldc"] if s else None, "ownership": d["ownership"], "pfc_14th_grade": d["pfc_14th_grade"],
                    "rated": d["pfc_14th_grade"] != "not rated", "listed_under_sldc": bool(s and d["name"] in s["discoms"])})
    con.register("sl_ids", pa.Table.from_pylist(sld))
    put("discom", dis, ["name"], ["state_code", "name"],
        {"name": "DISCOM / utility name (as in PFC 14th rating)", "state_code": "state code", "sldc_code": "parent SLDC (same as state_code when it exists)",
         "rldc": "RLDC via SLDC", "ownership": "State / Private / Power Dept", "pfc_14th_grade": "PFC 14th Integrated Rating grade",
         "rated": "has a PFC grade", "listed_under_sldc": "name also appears in the SLDC's discoms list"},
        checks=[{"name": "rows==72", "sql": "SELECT count(*) FROM t", "op": "==", "value": 72},
                {"name": "rated==65", "sql": "SELECT count(*) FROM t WHERE rated", "op": "==", "value": 65},
                {"name": "state_fk", "sql": "SELECT count(*) FROM t WHERE sldc_code IS NULL", "op": "==", "value": 0},
                {"name": "not_listed_under_sldc", "sql": "SELECT count(*) FROM t WHERE NOT listed_under_sldc", "op": "==", "value": 0}],
        desc="Distribution utilities (PFC 14th rating, FY2024-25).")
    con.register("dis_ids", pa.Table.from_pylist(dis))
    put("sldc_discom", bridge, ["sldc_code", "discom_name"], ["sldc_code", "discom_name"],
        {"sldc_code": "SLDC code", "discom_name": "DISCOM name"},
        checks=[{"name": "orphan_discom_names", "sql": "SELECT count(*) FROM t WHERE discom_name NOT IN (SELECT name FROM dis_ids)", "op": "==", "value": 0},
                {"name": "discoms_without_sldc", "sql": "SELECT count(*) FROM dis_ids WHERE name NOT IN (SELECT discom_name FROM t)", "op": "==", "value": 0}],
        desc="SLDC -> DISCOM bridge.")
    put("powergrid_region", h["powergrid_regions"], ["region"], ["grid_region", "region"],
        {"region": "POWERGRID (PGCIL) transmission region", "hq_city": "HQ city", "grid_region": "grid region (NR/WR/SR/ER/NER)"},
        checks=[{"name": "grid_region_fk", "sql": "SELECT count(*) FROM t WHERE grid_region NOT IN (SELECT region FROM rl_ids)", "op": "==", "value": 0}],
        desc="PGCIL regional transmission organisations.")
    nodes = [{"node_id": "NLDC", "level": "nldc", "parent_id": None, "name": n["name"], "lat": n["lat"], "lon": n["lon"]}]
    nodes += [{"node_id": r["id"], "level": "rldc", "parent_id": "NLDC", "name": r["name"], "lat": r["lat"], "lon": r["lon"]} for r in rl]
    nodes += [{"node_id": f"SLDC:{s['code']}", "level": "sldc", "parent_id": s["rldc"] or "NLDC", "name": f"{s['state_ut']} SLDC",
               "lat": s["lat"], "lon": s["lon"]} for s in sld]
    nodes += [{"node_id": f"DISCOM:{d['name']}", "level": "discom", "parent_id": f"SLDC:{d['state_code']}", "name": d["name"],
               "lat": None, "lon": None} for d in dis]
    put("hierarchy_node", nodes, ["node_id"], ["level", "node_id"],
        {"node_id": "node id", "level": "nldc / rldc / sldc / discom", "parent_id": "parent node (islands hang directly off NLDC)",
         "name": "name", **geo},
        checks=[{"name": "parent_fk", "sql": "SELECT count(*) FROM t WHERE parent_id IS NOT NULL AND parent_id NOT IN (SELECT node_id FROM t)", "op": "==", "value": 0},
                {"name": "levels", "sql": "SELECT string_agg(level||'='||n, ', ') FROM (SELECT level, count(*) n FROM t GROUP BY 1 ORDER BY 1)", "op": "==",
                 "value": "discom=72, nldc=1, rldc=5, sldc=37"}],
        desc="Flattened NLDC -> RLDC -> SLDC -> DISCOM tree for roll-ups.")
    integ = {"nldc": 1, "rldc": len(rl), "sldc": len(sld), "islands": [s["code"] for s in sld if s["is_island"]],
             "discoms": len(dis), "json_vs_csv_mismatches": csv_mismatch,
             "sldcs_without_discoms": [s["code"] for s in sld if not s["discoms"]],
             "checks_pass": all(r["pass"] for r in res)}
    write_json(PROC / "ref" / "_hierarchy_integrity.json", integ)
    print(json.dumps(integ))
    print("ref_seeds.py done:", "ALL PASS" if integ["checks_pass"] else "SOME FAILED")


if __name__ == "__main__":
    main()
