"""M34 feature build: ops/grid_events -> data/processed/ml/grid_events.

Usage: .venv/Scripts/python -I tools/data/process/grid/grid_event_features.py
Steps: element parsing, asset linking (grid/substations, grid/lines), cause taxonomy (weak labels), context join
(weather/hourly, ops/frequency_daily, ops/psp_15min, IST calendar), leakage-free history features, time split.
Parsing/linking code lives in ml/src/karna_ml/grid_events so live scoring uses the identical logic.
"""
from __future__ import annotations

import hashlib
import json
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parents[3] / "ml" / "src"))
import _lake as L  # noqa: E402

import numpy as np  # noqa: E402
import pandas as pd  # noqa: E402

from karna_ml.grid_events import features as F  # noqa: E402
from karna_ml.grid_events import link as Lk  # noqa: E402
from karna_ml.grid_events import parse as P  # noqa: E402

VERSION = "1.0.0"
SCRIPT = "tools/data/process/grid/grid_event_features.py"
HANDCHECK = L.ROOT / "ml" / "features" / "m34_cause_handcheck.json"


def main() -> None:
    t0 = time.time()
    con = L.connect(memory="2GB", threads=4)
    lake = lambda d: f"read_parquet('{(L.PROCESSED / d).as_posix()}/**/*.parquet')"  # noqa: E731
    ev = con.execute(f"SELECT * FROM {lake('ops/grid_events')}").df()
    subs = con.execute(f"SELECT id, name, cea_match_name, region, state, voltage_kv FROM {lake('grid/substations')}").df()
    lines = con.execute(f"SELECT id, from_substation_id, to_substation_id, voltage_kv FROM {lake('grid/lines')}").df()
    n_in = len(ev)
    sidx, lidx = Lk.SubstationIndex(subs), Lk.LineIndex(lines)
    pl = F.parse_and_link(ev, sidx, lidx)
    df = ev.merge(pl, on="event_id", how="left")

    # ---- state / area
    wx_states = [r[0] for r in con.execute(f"SELECT DISTINCT state FROM {lake('weather/hourly')}").fetchall()]
    sub_state = subs.set_index("id")["state"].to_dict()
    st, st_src = [], []
    for r in df.itertuples(index=False):
        s, src = F.resolve_state(r.area, r.details, [sub_state[i] for i in r.substation_ids if isinstance(sub_state.get(i), str)], wx_states)
        st.append(s)
        st_src.append(src)
    df["state"], df["state_source"] = st, st_src
    df["area_key"] = [s if s else (f"region:{g}" if isinstance(g, str) else None) for s, g in zip(df.state, df.region)]

    # ---- outcome fields (targets, never features)
    df["escalated"] = df["category"].fillna("").str.startswith("GD")
    df["mw_lost"] = df["load_loss_mw"].fillna(0).clip(lower=0) + df["gen_loss_mw"].fillna(0).clip(lower=0)
    df["restore_min"] = (df["restore_ts"] - df["start_ts"]).dt.total_seconds() / 60
    df.loc[(df.restore_min < 0) | (df.restore_min > 60 * 24 * 30), "restore_min"] = np.nan

    # ---- calendar (IST)
    ist = df["start_ts"].dt.tz_convert("Asia/Kolkata")
    df["hour_ist"] = ist.dt.hour
    df["weekday"] = ist.dt.day_of_week
    df["month"] = ist.dt.month
    df["monsoon"] = df["month"].between(6, 9)
    df["date_ist"] = ist.dt.strftime("%Y-%m-%d")
    df["split_m34"] = [F.split_of(t) for t in df["start_ts"]]

    # ---- context join (DuckDB): weather at the start hour (state anchor, else region mean), frequency daily, PSP slot
    ctx = df[["event_id", "start_ts", "state", "region", "date_ist"]].copy()
    con.register("ctx", ctx)
    wx = con.execute(f"""
        WITH w AS (SELECT state, rldc, ts, temperature_2m, relative_humidity_2m, precipitation, wind_speed_10m, shortwave_radiation
                   FROM {lake('weather/hourly')}),
        e AS (SELECT event_id, date_trunc('hour', start_ts - INTERVAL 30 MINUTE) + INTERVAL 30 MINUTE AS h, state, region || 'LDC' AS rldc FROM ctx WHERE start_ts IS NOT NULL),
        by_state AS (SELECT e.event_id, avg(temperature_2m) t, avg(relative_humidity_2m) rh, avg(precipitation) pr,
                            avg(wind_speed_10m) ws, avg(shortwave_radiation) sw, 'state' AS src
                     FROM e JOIN w ON w.state = e.state AND w.ts = e.h GROUP BY 1),
        by_reg AS (SELECT e.event_id, avg(temperature_2m) t, avg(relative_humidity_2m) rh, avg(precipitation) pr,
                          avg(wind_speed_10m) ws, avg(shortwave_radiation) sw, 'region_mean' AS src
                   FROM e JOIN w ON w.rldc = e.rldc AND w.ts = e.h WHERE e.event_id NOT IN (SELECT event_id FROM by_state) GROUP BY 1),
        prcp24 AS (SELECT e.event_id, sum(precipitation) / greatest(count(DISTINCT w.state), 1) AS pr24, max(wind_speed_10m) AS ws24max
                   FROM e JOIN w ON (w.state = e.state OR (e.state IS NULL AND w.rldc = e.rldc))
                    AND w.ts > e.h - INTERVAL 24 HOUR AND w.ts <= e.h GROUP BY 1)
        SELECT u.event_id, u.t AS wx_temp_c, u.rh AS wx_rh_pct, u.pr AS wx_precip_mm, u.ws AS wx_wind_kmh, u.sw AS wx_rad_wm2,
               u.src AS wx_source, p.pr24 AS wx_precip_24h_mm, p.ws24max AS wx_wind_24h_max_kmh
        FROM (SELECT * FROM by_state UNION ALL SELECT * FROM by_reg) u LEFT JOIN prcp24 p USING (event_id)""").df()
    fq = con.execute(f"""SELECT c.event_id, f.fvi AS freq_fvi, f.pct_49p90_to_50p05 AS freq_pct_in_band, f.sd_hz AS freq_sd_hz,
                                f.min_inst_hz AS freq_min_hz, f.max_inst_hz AS freq_max_hz, f.hours_outside_49_9_50_05 AS freq_hours_outside
                         FROM ctx c JOIN {lake('ops/frequency_daily')} f ON f.date = c.date_ist""").df()
    psp = con.execute(f"""SELECT c.event_id, p.demand_met AS psp_demand_mw, p.frequency_hz AS psp_freq_hz,
                                 p.demand_met / avg(p.demand_met) OVER () AS psp_demand_ratio
                          FROM ctx c JOIN {lake('ops/psp_15min')} p
                            ON p.ts = time_bucket(INTERVAL 15 MINUTE, c.start_ts)""").df()
    df = df.merge(wx, on="event_id", how="left").merge(fq, on="event_id", how="left").merge(psp, on="event_id", how="left")

    # ---- leakage-free history (events with a start time only)
    has_t = df["start_ts"].notna()
    hist = F.history_features(df.loc[has_t, ["event_id", "start_ts", "escalated", "mw_lost", "element_keys", "area_key"]].copy())
    df = df.merge(hist, on="event_id", how="left")

    # ---- lake conventions: label, label_raw, split, row_hash
    df["label_raw"] = df["category"]
    df["label"] = np.where(df["escalated"], "gd_escalated", "gi_no_load_loss")
    df.loc[df["category"].isna(), "label"] = None
    df["split"] = df["split_m34"].map({"train": "train", "val": "train", "test": "test"})
    df["row_hash"] = [hashlib.sha256(f"{e}|{s}".encode()).hexdigest()[:32] for e, s in zip(df.event_id, df.start_ts.astype(str))]
    df["text"] = (df["elements_tripped"].fillna("") + " || " + df["details"].fillna("")).str.slice(0, 4000)
    df["elements_json"] = [json.dumps([{k: e[k] for k in ("raw", "kind", "kv", "ends", "circuit", "substation_ids", "line_ids")} for e in els])
                           for els in df["elements"]]
    keep = ["event_id", "start_ts", "restore_ts", "date_ist", "split", "split_m34", "region", "state", "state_source", "area_key",
            "owner_agency", "category", "label_raw", "label", "escalated", "mw_lost", "load_loss_mw", "gen_loss_mw", "restore_min",
            "antecedent_load_mw", "antecedent_gen_mw", "layout", "elements_source", "n_elements", "n_circuits", "first_kind", "first_kv",
            "kv_max", "kv_min"] + [f"n_{k}" for k in F.KINDS] + [
            "substation_ids", "line_ids", "match_score", "match_method", "inferred", "n_names", "n_names_linked",
            "cause", "cause_hits", "radial_antecedent", "prior_outage", "pmu_fault_seen", "auto_reclose_fail", "element_keys",
            "hour_ist", "weekday", "month", "monsoon", "wx_temp_c", "wx_rh_pct", "wx_precip_mm", "wx_wind_kmh", "wx_rad_wm2", "wx_source",
            "wx_precip_24h_mm", "wx_wind_24h_max_kmh", "freq_fvi", "freq_pct_in_band", "freq_sd_hz", "freq_min_hz", "freq_max_hz",
            "freq_hours_outside", "psp_demand_mw", "psp_freq_hz", "psp_demand_ratio"] + [c for c in hist.columns if c != "event_id"] + [
            "text", "elements_json", "row_hash"]
    out = df.loc[has_t, keep].copy()
    for c in ("first_kv", "kv_max", "kv_min", "match_score"):
        out[c] = pd.to_numeric(out[c], errors="coerce")
    d = L.dataset_dir("ml", "grid_events")
    con.register("o", out)
    n = L.write_sorted(con, "SELECT * FROM o", d, "start_ts, event_id")

    # ---- validation
    q = lambda s: con.execute(s.replace("FROM T", f"FROM read_parquet('{d.as_posix()}/*.parquet')")).fetchall()  # noqa: E731
    ch = L.Checks()
    link_rate = float(out["inferred"].mean())
    ch.add("M34_link_rate_ge_60pct_events_with_substation", link_rate >= 0.60, rate=round(link_rate, 4))
    line_rate = float((out["line_ids"].map(len) > 0).mean())
    name_rate = float(out["n_names_linked"].sum() / max(out["n_names"].sum(), 1))
    parsed = float((out["n_elements"] > 0).mean())
    ch.add("element_parse_ge_95pct", parsed >= 0.95, rate=round(parsed, 4))
    cov = float((out["cause"] != "unknown").mean())
    ch.add("cause_rule_coverage_ge_80pct", cov >= 0.80, coverage=round(cov, 4))
    ch.add("row_hash_unique", out["row_hash"].is_unique)
    ov = q("SELECT count(*) FROM (SELECT row_hash FROM T WHERE split='train' INTERSECT SELECT row_hash FROM T WHERE split='test')")[0][0]
    ch.add("no_row_hash_overlap_train_test", ov == 0, overlap=ov)
    mx_train = out.loc[out.split_m34 == "train", "start_ts"].max()
    mn_val = out.loc[out.split_m34 == "val", "start_ts"].min()
    mn_test = out.loc[out.split_m34 == "test", "start_ts"].min()
    ch.add("time_split_ordered", mx_train < mn_val < mn_test, train_max=mx_train, val_min=mn_val, test_min=mn_test)
    # leakage: recompute one history feature naively for a sample and compare; history must ignore same/later events
    samp = out.sample(300, random_state=7)
    bad = 0
    area_ts = out.groupby("area_key")["start_ts"].apply(list).to_dict()
    for r in samp.itertuples():
        n365 = sum(1 for t in area_ts.get(r.area_key, []) if r.start_ts - pd.Timedelta(days=365) < t < r.start_ts)
        bad += int(n365 != r.hist_area_n365)
    ch.add("history_uses_only_past_events", bad == 0, sample=300, mismatches=bad)
    in_wx = out["start_ts"] >= pd.Timestamp("2021-09-01", tz="UTC")
    wx_rate = float(out.loc[in_wx, "wx_temp_c"].notna().mean())
    ch.add("weather_join_ge_90pct_within_weather_window", wx_rate >= 0.9, rate=round(wx_rate, 4), overall=round(float(out["wx_temp_c"].notna().mean()), 4),
           note="weather/hourly starts 2021-09; earlier events have no weather (NaN, handled natively by LightGBM)")
    hc = {}
    if HANDCHECK.exists():
        h = json.loads(HANDCHECK.read_text(encoding="utf-8"))
        lab = {x["event_id"]: x["cause"] for x in h["labels"]}
        sub = out[out.event_id.isin(lab)]
        agree = float((sub["cause"] == sub["event_id"].map(lab)).mean()) if len(sub) else None
        hc = {"n": int(len(sub)), "agreement_primary": agree, "rules_version": P.CAUSE_RULES_VERSION, "method": h.get("method"),
              "confusion": pd.crosstab(sub["event_id"].map(lab), sub["cause"]).to_dict(),
              "agreement_any_hit": float(np.mean([lab[e] in hits or lab[e] == c for e, c, hits in zip(sub.event_id, sub.cause, sub.cause_hits)])) if len(sub) else None}
        ch.add("cause_handcheck_200_recorded", len(sub) >= 200, n=len(sub), agreement=agree)
    metrics = {
        "rows_in": n_in, "rows_out": n, "dropped_no_start_time": int((~has_t).sum()),
        "link_rate_events_with_substation": link_rate, "link_rate_events_with_line": line_rate, "link_rate_names": name_rate,
        "link_methods": out["match_method"].value_counts().to_dict(),
        "link_rate_by_region": out.groupby("region")["inferred"].mean().round(4).to_dict(),
        "element_parse_rate": parsed, "element_kinds_first": out["first_kind"].value_counts().to_dict(),
        "cause_rule_coverage": cov, "cause_distribution": out["cause"].value_counts().to_dict(),
        "cause_by_split": pd.crosstab(out["cause"], out["split_m34"]).to_dict(),
        "cause_handcheck": hc, "split_counts": out["split_m34"].value_counts().to_dict(),
        "label_by_split": pd.crosstab(out["label"].fillna("(null)"), out["split_m34"]).to_dict(),
        "state_source": out["state_source"].value_counts().to_dict(),
        "context_coverage": {c: round(float(out[c].notna().mean()), 4) for c in ("wx_temp_c", "freq_fvi", "psp_demand_mw", "antecedent_load_mw")},
        "versions": {"parser": P.PARSER_VERSION, "cause_rules": P.CAUSE_RULES_VERSION, "linker": Lk.LINKER_VERSION, "features": F.FEATURES_VERSION},
        "null_pct": L.null_pct(con, d)}
    ok = ch.write(d, metrics)
    meta = {"split": (None, "lake split: train (train+val) | test"), "split_m34": (None, "M34 time split: train <2024-07 | val 2024-07..2025-06 | test 2025-07.."),
            "label": (None, "gd_escalated (GD-*) | gi_no_load_loss (GI-*, NEAR-MISS)"), "label_raw": (None, "Grid-India category"),
            "escalated": (None, "target of the escalation head (never a feature)"), "mw_lost": ("MW", "load + generation lost (target)"),
            "restore_min": ("min", "restoration time"), "substation_ids": (None, "linked grid/substations ids (RapidFuzz within region)"),
            "line_ids": (None, "grid/lines between two linked end substations"), "match_score": ("0-100", "best link score"),
            "match_method": (None, "exact | exact_any_region | fuzzy | unlinked"), "inferred": (None, "true if >=1 substation linked"),
            "cause": (None, f"primary cause (rules v{P.CAUSE_RULES_VERSION}, weak label)"), "cause_hits": (None, "all matching cause rules"),
            "radial_antecedent": (None, "antecedent text: area fed through a single path"), "prior_outage": (None, "antecedent element outage"),
            "hour_ist": ("h", "IST hour"), "monsoon": (None, "Jun-Sep"), "wx_temp_c": ("degC", "weather/hourly at start hour (state anchor or region mean)"),
            "wx_precip_mm": ("mm", ""), "wx_wind_kmh": ("km/h", ""), "wx_precip_24h_mm": ("mm", "24 h before start"),
            "freq_fvi": (None, "NLDC daily FVI"), "freq_pct_in_band": ("%", "% time 49.90-50.05 Hz that day"),
            "psp_demand_mw": ("MW", "PSP 15-min demand at the slot (available 2025-10 onward only)"),
            "text": (None, "elements_tripped || details (precedent retrieval)")}
    for c in hist.columns:
        if c != "event_id":
            meta[c] = (None, "history using only events strictly before start_ts")
    L.write_schema(con, d, meta, {"primary_key": ["event_id"], "sort_key": ["start_ts", "event_id"]})
    srcs = [{"path": f"data/processed/{p}", "bytes": L.dir_bytes(L.PROCESSED / p), "sha256": None, "is_raw": False,
             "refetchable": True, "refetch_command": f".venv/Scripts/python -I {SCRIPT}",
             "licence": (json.loads((L.PROCESSED / p / "_manifest.json").read_text()).get("licence") or [None]),
             "citation": (json.loads((L.PROCESSED / p / "_manifest.json").read_text()).get("citation") or [None])}
            for p in ("ops/grid_events", "grid/substations", "grid/lines", "weather/hourly", "ops/frequency_daily", "ops/psp_15min")]
    for s in srcs:
        s["licence"] = "; ".join(x for x in s["licence"] if x) or None
        s["citation"] = "; ".join(x for x in s["citation"] if x) or None
    L.write_manifest(d, srcs, n_in, n, SCRIPT, VERSION,
                     notes="Derived ML dataset for M34. Weak cause labels from versioned keyword rules; asset links inferred by RapidFuzz.",
                     provenance="historical")
    print(L.summary_line(d, n), "pass" if ok else "FAIL", f"link={link_rate:.3f} line={line_rate:.3f} cause_cov={cov:.3f}",
          f"{time.time() - t0:.0f}s peak={L.peak_rss_mb()}MB")


if __name__ == "__main__":
    main()
