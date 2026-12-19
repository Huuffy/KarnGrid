"""Build the risk model inputs from the lake (fleet + topology + vulnerabilities + essential sites)."""
from __future__ import annotations

import math
from collections import defaultdict
from typing import Any

import numpy as np

from karna_common.lake import LakeReader
from karna_common.settings import load_toml
from karna_contracts import Scope, ScopeLevel

from .model import Fleet, Graph

NAT = Scope(level=ScopeLevel.national, code="IN")


def kv_class(kv: float | None) -> str:
    if not kv:
        return "33"
    for k in (765, 400, 220, 132, 110, 66, 33):
        if kv >= k * 0.9:
            return str(k)
    return "11"


def load(lake: LakeReader) -> tuple[Fleet, Graph, dict[str, Any]]:
    cfg = load_toml("risk")
    rows = lake.sql_scoped("fleet__device", NAT,
                           "device_id, class, criticality, region, sldc_code, site_id, site_type, internet_exposed, cve_count, "
                           "default_creds_changed, insecure_protocol_count, vendor_remote_access, eol, logging_capable, "
                           "coalesce(consumers_aggregated, 0) AS consumers", tail="ORDER BY device_id")
    ids = [r["device_id"] for r in rows]
    idx = {d: i for i, d in enumerate(ids)}
    n = len(ids)
    kev_set = {r["cve"] for r in lake.sql_public("SELECT cve FROM cyber__kev")}
    epss = {r["cve"]: r["epss"] for r in lake.sql_public("SELECT cve, epss FROM cyber__epss")}
    kev = np.zeros(n, bool)
    ep = np.zeros(n)
    dev_cves: dict[str, list[str]] = defaultdict(list)
    for r in lake.sql_scoped("fleet__device_vulnerability", NAT, "device_id, cve"):
        i = idx.get(r["device_id"])
        if i is None:
            continue
        dev_cves[r["device_id"]].append(r["cve"])
        if r["cve"] in kev_set:
            kev[i] = True
        ep[i] = max(ep[i], epss.get(r["cve"], 0.0) or 0.0)

    # ---------- impact inputs ----------
    sub_kv = {r["id"]: r["voltage_kv"] for r in lake.sql_scoped("grid__substations", NAT, "id, voltage_kv, sldc_code, region")}
    mw_by_kv = cfg["impact"]["mw_by_kv"]
    sub_mw = {s: mw_by_kv.get(kv_class(kv), 3) for s, kv in sub_kv.items()}
    sldc_mw, region_mw = defaultdict(float), defaultdict(float)
    for r in lake.sql_scoped("grid__substations", NAT, "id, sldc_code, region"):
        if (sub_kv.get(r["id"]) or 0) >= 220:
            sldc_mw[r["sldc_code"]] += sub_mw[r["id"]]
            region_mw[r["region"]] += sub_mw[r["id"]]
    sw, horizon = cfg["impact"]["sector_weight"], cfg["impact"]["horizon_h"]
    site_ess: dict[str, float] = defaultdict(float)
    sub_ess: dict[str, float] = defaultdict(float)
    for r in lake.sql_scoped("grid__essential_sites", NAT, "id, sector, feeder_substation_id, coalesce(backup_hours, 0) AS bh"):
        w = sw.get(r["sector"], 0.3) * math.exp(-r["bh"] / horizon)
        site_ess[r["id"]] = w
        if r["feeder_substation_id"]:
            sub_ess[r["feeder_substation_id"]] += w
    sub_cons: dict[str, float] = defaultdict(float)
    feeder_sub = {r["feeder_id"]: r["substation_id"] for r in lake.sql_scoped("fleet__feeder", NAT, "feeder_id, substation_id")}
    for r in rows:
        if r["class"] == "feeder_meter_agg" and r["site_id"] in feeder_sub:
            sub_cons[feeder_sub[r["site_id"]]] += r["consumers"]
    degree: dict[str, int] = defaultdict(int)
    for r in lake.sql_scoped("grid__lines", NAT, "from_substation_id AS a, to_substation_id AS b",
                             tail="AND from_substation_id IS NOT NULL AND to_substation_id IS NOT NULL"):
        degree[r["a"]] += 1
        degree[r["b"]] += 1
    mw, cons, ess, n1 = np.zeros(n), np.zeros(n), np.zeros(n), np.zeros(n)
    for i, r in enumerate(rows):
        site, st, c = r["site_id"], r["site_type"], r["class"]
        if st == "substation":
            mw[i] = sub_mw.get(site, 0)
            cons[i] = sub_cons.get(site, 0)
            ess[i] = sub_ess.get(site, 0) / 10
            d = degree.get(site, 0)
            n1[i] = 1.0 if d <= 1 else 0.5 if d == 2 else 0.0
        elif st == "essential_site":
            ess[i] = site_ess.get(site, 0)
        elif st == "control_centre":
            key = site.split(":", 1)
            mw[i] = (sum(region_mw.values()) if key[0] == "NLDC" else region_mw.get(key[1], 0) if key[0] == "RLDC"
                     else sldc_mw.get(key[1], 0))
        elif c == "feeder_meter_agg":
            cons[i] = r["consumers"]
    area_cons: dict[str, float] = defaultdict(float)
    for r in rows:
        if r["class"] == "feeder_meter_agg":
            area_cons[r["sldc_code"]] += r["consumers"]
    for i, r in enumerate(rows):
        if r["class"] == "ami_hes":
            cons[i] = area_cons.get(r["sldc_code"], 0)
    get = lambda k: np.array([r[k] for r in rows])  # noqa: E731
    fleet = Fleet(ids, idx, get("class"), get("criticality").astype(float), get("region"), get("sldc_code"), get("site_id"),
                  get("internet_exposed").astype(bool), kev, ep, get("cve_count").astype(float),
                  (~get("default_creds_changed").astype(bool)).astype(float), get("insecure_protocol_count").astype(float),
                  get("vendor_remote_access").astype(bool), get("eol").astype(float), get("logging_capable").astype(float),
                  {"mw": mw, "consumers": cons, "essential": ess, "n1": n1})

    # ---------- attack graph ----------
    e = cfg["edge"]
    src, dst, p, kind, vpn = [], [], [], [], []

    def target_p(j: int, base: float) -> float:
        q = base + e["lateral_insecure_bonus"] * fleet.insecure[j] + e["lateral_default_creds_bonus"] * fleet.default_creds[j] \
            + e["lateral_kev_bonus"] * fleet.kev[j]
        return min(e["max_p"], q)

    for r in lake.sql_scoped("fleet__topology_edge", NAT, "kind, src, dst",
                             tail="AND kind IN ('network','control','remote_access','exposure')"):
        k = r["kind"]
        a, b = idx.get(r["src"]), idx.get(r["dst"])
        if k == "exposure":
            if b is not None:
                src.append(-1); dst.append(b); p.append(min(e["max_p"], e["internet_to_exposed"] + 0.2 * fleet.kev[b])); kind.append(k); vpn.append(-1)
        elif k == "remote_access":
            if a is not None and b is not None:
                src.append(a); dst.append(b); p.append(e["vendor_vpn"]); kind.append(k); vpn.append(a)
        elif a is not None and b is not None:
            base = e["control_link"] if k == "control" else e["lateral_base"]
            src.append(a); dst.append(b); p.append(target_p(b, base)); kind.append(k); vpn.append(-1)
            src.append(b); dst.append(a); p.append(target_p(a, base)); kind.append(k); vpn.append(-1)
    graph = Graph(np.array(src), np.array(dst), np.array(p, dtype=float), np.array(kind), np.array(vpn))
    meta = {"dev_cves": dev_cves, "sub_mw": sub_mw, "sub_ess": sub_ess, "feeder_sub": feeder_sub, "rows": None}
    return fleet, graph, meta
