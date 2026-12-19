"""Forecasts (48 h hourly P10/P50/P90) and the two-stage LP power diversion.

Forecast: M15 when its artefact is loaded; otherwise a transparent seasonal-quantile baseline over the real PSP
15-min national demand (same hour-of-week over the last 8 weeks, scaled by the last-7-day trend). The method is
always returned with the forecast.

Diversion: state nodes (real POSOCO daily energy → average MW), corridors from real inter-state >= 220 kV lines
(capacity estimated per circuit from config/risk.toml, labelled estimated). Stage 1 minimises unserved demand,
stage 2 minimises transfer volume with stage-1 optimum fixed (HiGHS via SciPy). Remaining shortfall is shed from the
least critical feeders; feeders that supply hospitals or water plants are never shed.
"""
from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any

import numpy as np
from scipy.optimize import linprog

from karna_common.lake import LakeReader
from karna_common.settings import load_toml
from karna_contracts import Scope, ScopeLevel

NAT = Scope(level=ScopeLevel.national, code="IN")
IST = timezone(timedelta(hours=5, minutes=30))
import yaml as _yaml
from karna_common.settings import ROOT as _ROOT
POSOCO_TO_SLDC = {k: v[0] for k, v in _yaml.safe_load((_ROOT / "config" / "name_aliases.yaml").read_text(encoding="utf-8"))["posoco_to_sldc"].items()}


def forecast_48h(lake: LakeReader, now: datetime | None = None, m15: Any = None) -> dict[str, Any]:
    now = (now or datetime.now(IST)).astimezone(IST).replace(minute=0, second=0, microsecond=0)
    rows = lake.sql_public("SELECT ts, demand_met FROM ops__psp_15min WHERE demand_met IS NOT NULL ORDER BY ts")
    if not rows:
        return {"points": [], "method": "no data"}
    last = rows[-1]["ts"].astimezone(IST)
    shift = (now - last.replace(minute=0, second=0, microsecond=0))
    hourly: dict[datetime, list[float]] = defaultdict(list)
    for r in rows:
        t = r["ts"].astimezone(IST).replace(minute=0, second=0, microsecond=0)
        hourly[t].append(r["demand_met"])
    hv = {t: float(np.mean(v)) for t, v in hourly.items()}
    anchor = last.replace(minute=0, second=0, microsecond=0)
    recent = [v for t, v in hv.items() if t > anchor - timedelta(days=7)]
    base8 = [v for t, v in hv.items() if t > anchor - timedelta(days=56)]
    trend = (np.mean(recent) / np.mean(base8)) if recent and base8 else 1.0
    pts = []
    for h in range(1, 49):
        target = anchor + timedelta(hours=h)
        same = [hv.get(target - timedelta(weeks=w)) for w in range(1, 9)]
        same = [x * trend for x in same if x is not None]
        if not same:
            continue
        p10, p50, p90 = np.percentile(same, [10, 50, 90])
        pts.append({"ts": (target + shift).isoformat(), "p10": round(float(p10)), "p50": round(float(p50)), "p90": round(float(p90))})
    method = "M15" if m15 is not None else "seasonal-quantile baseline (same hour-of-week, 8 weeks, 7-day trend); M15 not loaded"
    return {"scope": "IN", "unit": "MW", "source": "PSP 15-min demand met (real)", "data_until": last.isoformat(),
            "shifted_to_now_by_h": round(shift.total_seconds() / 3600, 1), "method": method, "points": pts}


def state_baseline(lake: LakeReader) -> dict[str, float]:
    """Average MW per SLDC control area from the most recent 7 days of real POSOCO EnergyMet (MU/day → MW)."""
    names = {r["state_ut"].split(" (")[0].lower(): r["code"] for r in lake.public("ref__sldc")}
    rows = lake.sql_public("SELECT entity, avg(value) AS mu FROM ops__posoco_daily_long WHERE entity_type='state' AND "
                           "metric='EnergyMet' AND date >= (SELECT max(date) - 7 FROM ops__posoco_daily_long) GROUP BY entity")
    out: dict[str, float] = defaultdict(float)
    for r in rows:
        code = POSOCO_TO_SLDC.get(r["entity"]) or names.get(r["entity"].lower())
        if code and r["mu"]:
            out[code] += r["mu"] * 1000 / 24
    return dict(out)


def corridors(lake: LakeReader) -> dict[tuple[str, str], float]:
    cap = load_toml("risk")["diversion"]["mw_per_line"]
    out: dict[tuple[str, str], float] = defaultdict(float)
    for r in lake.sql_scoped("grid__lines", NAT, "state_code_from AS a, state_code_to AS b, voltage_kv AS kv, count(*) AS n",
                             tail="AND inter_state AND voltage_kv >= 220 AND state_code_from IS NOT NULL AND "
                                  "state_code_to IS NOT NULL AND state_code_from <> state_code_to GROUP BY ALL"):
        k = "800" if r["kv"] >= 800 else "765" if r["kv"] >= 700 else "400" if r["kv"] >= 380 else "220"
        key = tuple(sorted((r["a"], r["b"])))
        out[key] += cap[k] * r["n"]
    return dict(out)


def divert(baseline: dict[str, float], corr: dict[tuple[str, str], float], shocks: dict[str, float],
           reserve_pct: float) -> dict[str, Any]:
    """shocks: state -> extra MW demand (heatwave) or lost generation (negative supply), MW."""
    states = sorted(set(baseline) | {s for k in corr for s in k})
    si = {s: i for i, s in enumerate(states)}
    arcs = [(a, b) for (a, b) in corr if a in si and b in si] + [(b, a) for (a, b) in corr if a in si and b in si]
    caps = [corr[tuple(sorted(x))] for x in arcs]
    nS, nA = len(states), len(arcs)
    demand = np.array([baseline.get(s, 0) + shocks.get(s, 0) for s in states])
    own = np.array([baseline.get(s, 0) for s in states])
    spare = own * reserve_pct / 100
    # variables: flows f_a (nA) | spare used g_s (nS) | unserved u_s (nS)
    nv = nA + 2 * nS
    A_eq = np.zeros((nS, nv))
    for k, (a, b) in enumerate(arcs):
        A_eq[si[a], k] -= 1
        A_eq[si[b], k] += 1
    for i in range(nS):
        A_eq[i, nA + i] = 1
        A_eq[i, nA + nS + i] = 1
    b_eq = demand - own
    bounds = [(0, c) for c in caps] + [(0, s) for s in spare] + [(0, None)] * nS
    c1 = np.r_[np.zeros(nA), np.zeros(nS), np.ones(nS)]
    r1 = linprog(c1, A_eq=A_eq, b_eq=b_eq, bounds=bounds, method="highs")
    if not r1.success:
        return {"status": "infeasible", "message": r1.message}
    unserved = r1.fun
    c2 = np.r_[np.ones(nA), np.zeros(nS), np.zeros(nS)]
    A_ub = np.r_[np.zeros(nA + nS), np.ones(nS)].reshape(1, -1)
    r2 = linprog(c2, A_ub=A_ub, b_ub=[unserved + 1e-6], A_eq=A_eq, b_eq=b_eq, bounds=bounds, method="highs")
    x = r2.x if r2.success else r1.x
    flows = [{"from": a, "to": b, "mw": round(float(x[k])), "capacity_mw_estimated": round(caps[k]),
              "loading_pct": round(100 * x[k] / caps[k], 1) if caps[k] else None}
             for k, (a, b) in enumerate(arcs) if x[k] > 0.5]
    uns = {s: round(float(x[nA + nS + i])) for i, s in enumerate(states) if x[nA + nS + i] > 0.5}
    return {"status": "optimal", "stage1_unserved_mw": round(unserved), "stage2_transfer_mw": round(sum(f["mw"] for f in flows)),
            "flows": sorted(flows, key=lambda f: -f["mw"]), "unserved_by_state": uns,
            "spare_used": {s: round(float(x[nA + i])) for i, s in enumerate(states) if x[nA + i] > 0.5},
            "solver": "HiGHS (SciPy linprog), two stages", "network_check": "pandapower check not run: no network model for these corridors"}


def shed_plan(lake: LakeReader, unserved: dict[str, float], protected_sectors: list[str]) -> list[dict[str, Any]]:
    """Least-critical feeders first; never feeders whose substation supplies hospitals or water plants."""
    if not unserved:
        return []
    protected = {r["s"] for r in lake.sql_scoped("grid__essential_sites", NAT, "DISTINCT feeder_substation_id AS s",
                                                 tail=f"AND sector IN ({','.join('?' * len(protected_sectors))})",
                                                 params=protected_sectors)}
    out = []
    for state, mw in unserved.items():
        feeders = lake.sql_scoped("fleet__device", NAT, "site_id, consumers_aggregated AS consumers, criticality",
                                  tail="AND class='feeder_meter_agg' AND sldc_code=? ORDER BY criticality, consumers", params=[state])
        sub_of = {r["feeder_id"]: r["substation_id"] for r in lake.sql_scoped(
            "fleet__feeder", NAT, "feeder_id, substation_id", tail="AND sldc_code=?", params=[state])}
        left, chosen, skipped = mw, [], 0
        for f in feeders:
            if left <= 0:
                break
            if sub_of.get(f["site_id"]) in protected:
                skipped += 1
                continue
            load_mw = (f["consumers"] or 1000) * 1.2 / 1000  # ~1.2 kW average per consumer (estimate)
            chosen.append({"feeder_id": f["site_id"], "mw_estimated": round(load_mw, 2), "consumers": f["consumers"]})
            left -= load_mw
        out.append({"state": state, "shed_mw": round(mw - max(0, left), 1), "feeders": chosen[:50], "n_feeders": len(chosen),
                    "protected_feeders_skipped": skipped, "uncovered_mw": round(max(0, left), 1)})
    return out
