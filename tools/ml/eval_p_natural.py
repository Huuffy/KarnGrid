"""Evaluate M34's natural-or-cyber head (gate p_natural.auroc_vs_injected) on cyber-caused trips.

Natural disturbances cluster with storms, lightning, heat and fault-prone equipment. A cyber-caused trip (D2 RTU
takeover, D5 relay commands) happens where and when the attacker chooses. This tool builds those injected trips with
the simulator scenarios' attacker model and gives them the same real context the training data has:

  where  substations >= 220 kV that host protection relays (the D2 / D5 target selection), from the real grid map
  when   uniform over the M34 test window (Jul 2025 - Sep 2026): the attacker does not wait for weather
  what   2 or 3 elements at one substation trip together, no cause stated (D5 picks 2 relays, D2 picks 3)
  context real weather at that state and hour (weather__hourly), real grid frequency that day, and the substation's real
          trip history before that moment, computed exactly as for the training events

Then M34.evaluate_p_natural() scores them against the real natural test events and records the AUROC and the gate in
the registry. Seeded and reproducible. Run (system process, unscoped lake read):
    .venv\\Scripts\\python tools/ml/eval_p_natural.py [--n 300] [--seed 7]
"""
from __future__ import annotations

import argparse
import json

import numpy as np
import pandas as pd

from karna_ml import lake
from karna_ml.grid_events import features as F
from karna_ml.grid_events import link as Lk
from karna_ml.models import m34_grid_events as M

TEST_START, TEST_END = pd.Timestamp("2025-07-01", tz="Asia/Kolkata"), pd.Timestamp("2026-09-30 23:00", tz="Asia/Kolkata")


def candidates() -> pd.DataFrame:
    """Real substations >= 220 kV with protection relays on the simulated fleet (D2/D5 target selection)."""
    return lake.q("""SELECT s.id, s.name, s.region, s.state, s.voltage_kv
                     FROM grid__substations s
                     WHERE s.voltage_kv >= 220 AND s.name IS NOT NULL AND s.state IS NOT NULL
                       AND s.id IN (SELECT DISTINCT site_id FROM fleet__device WHERE class = 'ied')""")


def injected_trips(n: int, seed: int) -> pd.DataFrame:
    rng = np.random.default_rng(seed)
    subs = candidates()
    pick = subs.iloc[rng.integers(len(subs), size=n)].reset_index(drop=True)
    span = (TEST_END - TEST_START).total_seconds()
    starts = [TEST_START + pd.Timedelta(seconds=float(s)) for s in rng.uniform(0, span, size=n)]
    rows = []
    for i, (s, t) in enumerate(zip(pick.itertuples(), starts)):
        kv = int(s.voltage_kv)
        k = int(rng.integers(2, 4))                      # 2 (D5) or 3 (D2) breakers together
        elems = [f"{kv}kV {s.name} ICT-{j + 1}" if j < 2 else f"{kv}kV Bus-1 at {s.name}" for j in range(k)]
        rows.append({"event_id": f"inj{i:04d}", "start_ts": t.tz_convert("UTC"), "region": s.region, "state": s.state,
                     "elements_tripped": " ".join(f"{j + 1}. {e}" for j, e in enumerate(elems)), "details": "", "sub_id": s.id})
    return pd.DataFrame(rows)


def build_features(inj: pd.DataFrame) -> pd.DataFrame:
    """Same parsing, linking, history and context joins as the training table (grid_event_features.py / live_frame)."""
    subs = lake.q("SELECT id, name, cea_match_name, region, state, voltage_kv FROM grid__substations")
    lines = lake.q("SELECT id, from_substation_id, to_substation_id, voltage_kv FROM grid__lines")
    ev = inj.rename(columns={"state": "area"})[["event_id", "region", "area", "details", "elements_tripped"]]
    pl = F.parse_and_link(ev, Lk.SubstationIndex(subs), Lk.LineIndex(lines))
    df = inj.merge(pl.drop(columns=[c for c in ("region", "area", "details", "elements_tripped") if c in pl]), on="event_id")
    # history before each trip, exactly as live_frame: past real events + this probe
    hist_ev = lake.q(f"SELECT event_id, start_ts, escalated, mw_lost, element_keys, area_key FROM {M.VIEW}")
    probe = pd.DataFrame({"event_id": df["event_id"], "start_ts": df["start_ts"], "escalated": False, "mw_lost": 0.0,
                          "element_keys": df["element_keys"], "area_key": df["state"]})
    h = F.history_features(pd.concat([hist_ev, probe], ignore_index=True))
    df = df.merge(h[h.event_id.isin(df.event_id)], on="event_id", how="left")
    ist = df["start_ts"].dt.tz_convert("Asia/Kolkata")
    df["hour_ist"], df["weekday"], df["month"] = ist.dt.hour, ist.dt.day_of_week, ist.dt.month
    df["monsoon"] = df["month"].between(6, 9)
    df["date_ist"] = ist.dt.strftime("%Y-%m-%d")
    # weather and frequency context (same SQL shape as the training features)
    con = lake.connect()
    con.register("ctx", df[["event_id", "start_ts", "state", "region", "date_ist"]])
    wx = con.execute("""
        WITH e AS (SELECT event_id, date_trunc('hour', start_ts - INTERVAL 30 MINUTE) + INTERVAL 30 MINUTE AS h, state FROM ctx),
        now_ AS (SELECT e.event_id, avg(w.temperature_2m) t, avg(w.relative_humidity_2m) rh, avg(w.precipitation) pr,
                        avg(w.wind_speed_10m) ws FROM e JOIN weather__hourly w ON w.state = e.state AND w.ts = e.h GROUP BY 1),
        d24 AS (SELECT e.event_id, sum(w.precipitation) pr24, max(w.wind_speed_10m) ws24 FROM e JOIN weather__hourly w
                  ON w.state = e.state AND w.ts > e.h - INTERVAL 24 HOUR AND w.ts <= e.h GROUP BY 1)
        SELECT now_.event_id, t AS wx_temp_c, rh AS wx_rh_pct, pr AS wx_precip_mm, ws AS wx_wind_kmh,
               pr24 AS wx_precip_24h_mm, ws24 AS wx_wind_24h_max_kmh FROM now_ LEFT JOIN d24 USING (event_id)""").df()
    fq = con.execute("""SELECT c.event_id, f.fvi AS freq_fvi, f.pct_49p90_to_50p05 AS freq_pct_in_band, f.sd_hz AS freq_sd_hz
                        FROM ctx c JOIN ops__frequency_daily f ON f.date::VARCHAR = c.date_ist""").df()
    df = df.merge(wx, on="event_id", how="left").merge(fq, on="event_id", how="left")
    df["sim_truth"] = True
    return df


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=300)
    ap.add_argument("--seed", type=int, default=7)
    a = ap.parse_args()
    inj = build_features(injected_trips(a.n, a.seed))
    cov = {c: round(float(inj[c].notna().mean()), 3) for c in ("wx_temp_c", "wx_precip_24h_mm", "hist_el_n365", "first_kv")}
    print("injected trips:", len(inj), "feature coverage:", json.dumps(cov))
    res = M.evaluate_p_natural(inj)
    print(json.dumps(res))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
