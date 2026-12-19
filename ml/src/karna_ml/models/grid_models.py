"""Grid, forecasting and vulnerability models: M11 frequency anomaly, M12 transformer RUL/fault/HI, M15 load forecast,
M16 exploit likelihood, M18 smart-meter theft, M29 junction congestion, M33 asset failure (30 d)."""
from __future__ import annotations

from pathlib import Path

import joblib
import numpy as np
import pandas as pd

from .. import artefacts as A
from .. import core as C
from .. import lake

G = C.Gate
M = "karna_ml.models.grid_models"


def _lgb_reg(Xtr, ytr, Xva, yva, obj="regression", alpha=None, rounds=3000, params=None):
    import lightgbm as lgb
    p = {"objective": obj, "learning_rate": 0.03, "num_leaves": 31, "min_data_in_leaf": 20, "feature_fraction": 0.85,
         "bagging_fraction": 0.85, "bagging_freq": 1, "verbose": -1, "seed": C.SEED, "num_threads": 4, **(params or {})}
    if alpha is not None:
        p["alpha"] = alpha
    return lgb.train(p, lgb.Dataset(Xtr, ytr), rounds, valid_sets=[lgb.Dataset(Xva, yva)],
                     callbacks=[lgb.early_stopping(100, verbose=False)])


def mape(y, p):
    y, p = np.asarray(y, float), np.asarray(p, float)
    m = np.abs(y) > 1e-9
    return float(np.mean(np.abs((y[m] - p[m]) / y[m])) * 100)


class BoosterBundle:
    """Generic predictor for models saved as a dict of LightGBM boosters + features.json."""

    def __init__(self, d: Path):
        import lightgbm as lgb
        self.dir = Path(d)
        self.meta = A.read_json(self.dir / "features.json")
        self.b = {k: lgb.Booster(model_file=str(self.dir / f"{k}.txt")) for k in self.meta["boosters"]}

    def predict(self, df: pd.DataFrame, head: str | None = None) -> np.ndarray:
        h = head or self.meta["boosters"][0]
        return self.b[h].predict(C.to_numeric_frame(df, self.meta["features"][h]))

    def predict_proba(self, df: pd.DataFrame, head: str | None = None) -> np.ndarray:
        p = self.predict(df, head)
        return np.column_stack([1 - p, p]) if p.ndim == 1 else p

    def explain(self, df: pd.DataFrame, head: str | None = None, top: int = 5):
        h = head or self.meta["boosters"][0]
        X = C.to_numeric_frame(df, self.meta["features"][h])
        c = self.b[h].predict(X, pred_contrib=True)
        F = X.shape[1]
        c = c[:, :F] if c.shape[1] == F + 1 else c.reshape(len(X), -1, F + 1)[:, -1, :F]
        return [[{"feature": X.columns[j], "value": None if pd.isna(X.iat[i, j]) else float(X.iat[i, j]), "shap": float(c[i, j])}
                 for j in np.argsort(-np.abs(c[i]))[:top]] for i in range(len(X))]


PREDICTOR = BoosterBundle


def _save_boosters(spec, d, boosters: dict, features: dict, metrics: dict, shap: dict, extra_meta: dict | None = None, **kw):
    for k, b in boosters.items():
        b.save_model(str(d / f"{k}.txt"), num_iteration=b.best_iteration or None)
    A.write_json(d / "features.json", {"version": spec.version, "boosters": list(boosters), "features": features, **(extra_meta or {})})
    A.write_json(d / "shap_summary.json", shap)
    return C.finish(spec, metrics, d, **kw)


# ------------------------------------------------------------------------------------------------ M11
def freq_windows(df: pd.DataFrame, step_s: float) -> pd.DataFrame:
    """1-minute window features from a frequency trace (10 s NLDC or 1 s PMU)."""
    s = df.set_index("ts")["hz"].astype(float)
    rocof = s.diff() / step_s
    g = pd.DataFrame({"hz": s, "rocof": rocof}).resample("1min")
    w = pd.DataFrame({"mean": g["hz"].mean(), "std": g["hz"].std(), "min": g["hz"].min(), "max": g["hz"].max(),
                      "rocof_absmax": g["rocof"].apply(lambda x: x.abs().max()), "rocof_std": g["rocof"].std(),
                      "n": g["hz"].count()})
    w = w[w.n >= max(2, int(30 / step_s))]
    w["dev_absmax"] = np.maximum((w["max"] - 50).abs(), (w["min"] - 50).abs())
    w["out_band_low"] = (w["min"] < 49.90).astype(float)
    w["out_band_high"] = (w["max"] > 50.05).astype(float)
    return w


M11_FEATS = ["mean", "std", "min", "max", "rocof_absmax", "rocof_std", "dev_absmax", "out_band_low", "out_band_high"]


def train_m11(spec):
    from sklearn.ensemble import IsolationForest
    f10 = lake.q("SELECT ts, hz FROM ops__frequency_10s ORDER BY ts")
    W = freq_windows(f10, 10.0)
    cut = W.index.max() - pd.Timedelta(days=92)
    tr, te = W[W.index < cut], W[W.index >= cut]
    ifo = IsolationForest(n_estimators=300, max_samples=4096, random_state=C.SEED, n_jobs=4, contamination="auto").fit(tr[M11_FEATS])
    if_thr = float(np.quantile(-ifo.score_samples(tr[M11_FEATS]), 0.999))
    # ROCOF threshold from real 1 s PMU (99.99th pct of |df/dt|), the rule layer's GPS-spoof / event indicator
    pmu = lake.q("SELECT ts, hz FROM ops__pmu_freq_1s WHERE month IN ('2022-10', '2022-11') ORDER BY ts")
    pr = (pmu["hz"].astype(float).diff().abs()).dropna()
    rocof_thr_1s = float(pr.quantile(0.9999))
    w10 = (tr["rocof_absmax"]).dropna()
    rocof_thr_10s = float(w10.quantile(0.9999))
    exc = 0.2
    # The printed NLDC extremes are instantaneous (1 s or faster) while the trace is 10 s, so a 0.2 Hz printed
    # excursion can appear smaller in the trace. Calibrate the trace threshold on the TRAIN days: the largest
    # threshold that still sees every printed > 0.2 Hz excursion day of the training period (capped at 0.2 Hz).
    dtr = lake.q("SELECT date, max_inst_hz, min_inst_hz FROM ops__frequency_daily WHERE date < ?", [str(cut.tz_convert('Asia/Kolkata').date())])
    dtr = dtr.dropna(subset=["max_inst_hz", "min_inst_hz"])
    tr_day = pd.Series(tr["dev_absmax"].to_numpy(), index=tr.index.tz_convert("Asia/Kolkata").strftime("%Y-%m-%d")).groupby(level=0).max()
    exc_tr = dtr[(dtr.max_inst_hz > 50 + exc) | (dtr.min_inst_hz < 50 - exc)]
    seen = tr_day.reindex(exc_tr.date).dropna()
    trace_exc = float(min(exc, np.quantile(seen, 0.0))) if len(seen) else exc
    non_exc_tr = tr_day[~tr_day.index.isin(exc_tr.date)]

    def flags(Wx):
        rule = (Wx["dev_absmax"] > trace_exc) | (Wx["rocof_absmax"] > rocof_thr_10s)
        iso = -ifo.score_samples(Wx[M11_FEATS]) > if_thr
        return rule | iso, rule, iso
    fl, rule, iso = flags(te)
    daily = lake.q("SELECT date, max_inst_hz, min_inst_hz FROM ops__frequency_daily WHERE date >= ?", [str(cut.tz_convert('Asia/Kolkata').date())])
    daily = daily.dropna(subset=["max_inst_hz", "min_inst_hz"])
    exc_days = daily[(daily.max_inst_hz > 50 + exc) | (daily.min_inst_hz < 50 - exc)]
    te_day = te.index.tz_convert("Asia/Kolkata").strftime("%Y-%m-%d")
    flagged_days = set(te_day[fl.to_numpy()])
    cov = [d in flagged_days for d in exc_days.date]
    metrics = {"test": {"window_days": 92, "excursion_days_printed": int(len(exc_days)), "excursion_days_flagged": int(sum(cov)),
                        "share_printed_excursions_flagged": float(np.mean(cov)) if len(cov) else None,
                        "missed_days": [d for d, c in zip(exc_days.date, cov) if not c][:20],
                        "non_excursion_days_flagged": float(np.mean([d not in set(exc_days.date) for d in flagged_days])) if flagged_days else None,
                        "flagged_minutes_share": float(fl.mean()), "rule_minutes_share": float(rule.mean()), "iforest_minutes_share": float(iso.mean())},
               "calibration_train_days": {"printed_excursion_days": int(len(exc_tr)), "with_trace": int(len(seen)),
                                          "trace_threshold_hz": trace_exc,
                                          "non_excursion_train_days_flagged_by_rule": float((non_exc_tr > trace_exc).mean()) if len(non_exc_tr) else None},
               "thresholds": {"excursion_hz": exc, "trace_excursion_hz": trace_exc, "rocof_10s_hz_per_s": rocof_thr_10s, "rocof_1s_pmu_hz_per_s": rocof_thr_1s,
                              "iforest_score_p999": if_thr},
               "note": "printed NLDC daily extremes are instantaneous; the 10 s trace can only see excursions that last >= one sample"}
    d = A.model_dir(spec.name, spec.version)
    joblib.dump({"kind": "iforest", "features": M11_FEATS, "scaler": None, "model": ifo, "threshold": if_thr,
                 "rocof_thr_10s": rocof_thr_10s, "rocof_thr_1s": rocof_thr_1s, "excursion_hz": trace_exc}, d / "model.joblib", compress=3)
    A.write_json(d / "features.json", {"version": spec.version, "kind": "iforest", "features": M11_FEATS, "threshold": if_thr,
                                       "window": "1 min over the 10 s trace (karna_ml.models.grid_models:freq_windows)"})
    A.write_json(d / "shap_summary.json", {"method": "rule + IsolationForest; see thresholds"})
    return C.finish(spec, metrics, d)


# ------------------------------------------------------------------------------------------------ M12
def train_m12(spec):
    from sklearn.metrics import f1_score, mean_absolute_error, r2_score
    lab = lake.q("SELECT * FROM ml__transformer_rul__labels")
    slopes = lake.q("""SELECT transformer_id, regr_slope(h2, step) h2_slope, regr_slope(co, step) co_slope, regr_slope(c2h4, step) c2h4_slope,
                              regr_slope(c2h2, step) c2h2_slope, stddev(h2) h2_std, stddev(c2h2) c2h2_std, count(*) n_steps
                       FROM ml__transformer_rul__dga_series GROUP BY 1""")
    df = lab.merge(slopes, on="transformer_id", how="left")
    # IEEE C57.104 / Duval-style ratio features (rule layer as inputs)
    eps = 1e-6
    df["r_c2h2_c2h4"] = df["c2h2_last"] / (df["c2h4_last"] + eps)
    df["r_co_h2"] = df["co_last"] / (df["h2_last"] + eps)
    df["tdcg_last"] = df[["h2_last", "co_last", "c2h4_last", "c2h2_last"]].sum(1)
    feats = [c for c in df.columns if c.endswith(("_last", "_mean", "_max", "_slope", "_std")) or c.startswith("r_") or c in ("tdcg_last", "n_steps")]
    tr, te = df[df.split == "train"], df[df.split == "test"]
    hm = C.holdout_mask(len(tr))
    rul = _lgb_reg(tr.loc[~hm, feats], tr.loc[~hm, "rul_days"], tr.loc[hm, feats], tr.loc[hm, "rul_days"], obj="regression_l1")
    p = rul.predict(te[feats], num_iteration=rul.best_iteration)
    med = float(te.rul_days.median())
    mae = float(mean_absolute_error(te.rul_days, p))
    classes = sorted(tr.label.unique())
    clf = C.lgbm_classifier(tr[feats], tr.label.to_numpy(), classes, weight_power=0.5, params={"num_leaves": 15, "learning_rate": 0.05})
    pc = C.lgbm_proba(clf, te[feats])
    cm = C.multiclass_metrics(te.label.to_numpy(), pc, classes, normal="normal")
    hi = lake.q("SELECT * FROM ml__transformer_hi__health_index")
    hfe = [c for c in C.numeric_columns("ml__transformer_hi__health_index") if c != "health_index"]
    htr, hte = hi[hi.split == "train"], hi[hi.split == "test"]
    hm2 = C.holdout_mask(len(htr))
    hib = _lgb_reg(htr.loc[~hm2, hfe], htr.loc[~hm2, "health_index"], htr.loc[hm2, hfe], htr.loc[hm2, "health_index"],
                   params={"num_leaves": 7, "min_data_in_leaf": 10})
    ph = hib.predict(hte[hfe], num_iteration=hib.best_iteration)
    # weather thermal stress (IEEE C57.91 ageing acceleration at ambient + 65 K hot-spot rise), per state, last 30 days
    wx = lake.q("""SELECT state, avg(temperature_2m) t_mean, max(temperature_2m) t_max FROM weather__hourly
                   WHERE ts >= (SELECT max(ts) FROM weather__hourly) - INTERVAL 30 DAY GROUP BY 1""")
    hs = wx["t_mean"] + 65.0
    wx["ageing_factor"] = np.exp(15000 / 383 - 15000 / (hs + 273))
    metrics = {"rul": {"mae": mae, "median_rul": med, "mae_pct_of_median": 100 * mae / med, "unit": "sample points (relative RUL)"},
               "fault": {**cm, "macro_f1_faults_only": float(f1_score(te.label, np.array(classes)[pc.argmax(1)],
                                                                         labels=[c for c in classes if c != "normal"], average="macro", zero_division=0))},
               "health_index": {"mae": float(mean_absolute_error(hte.health_index, ph)), "r2": float(r2_score(hte.health_index, ph)), "n_test": int(len(hte))},
               "thermal_stress_by_state": wx.set_index("state")["ageing_factor"].round(3).to_dict()}
    d = A.model_dir(spec.name, spec.version)
    return _save_boosters(spec, d, {"rul": rul, "fault": clf, "health_index": hib}, {"rul": feats, "fault": feats, "health_index": hfe},
                          metrics, {"rul": C.lgbm_shap(rul, te[feats], ["rul", "rul"]), "fault": C.lgbm_shap(clf, te[feats], classes)},
                          {"fault_classes": classes, "thermal_stress": "IEEE C57.91 F_AA at ambient+65K (metrics.thermal_stress_by_state)"})


# ------------------------------------------------------------------------------------------------ M15
def national_hourly() -> pd.DataFrame:
    a = lake.q("""SELECT date_trunc('hour', ts) ts, avg(mean) demand FROM ops__nldc_scada_1min WHERE tag = 'NLDC_DEMAND' GROUP BY 1""")
    b = lake.q("SELECT date_trunc('hour', ts::TIMESTAMPTZ) ts, avg(demand_mw) demand FROM ops__nldc_hourly_2024_2025 GROUP BY 1")
    c = lake.q("SELECT date_trunc('hour', ts) ts, avg(demand_met) demand FROM ops__psp_15min WHERE demand_met > 0 GROUP BY 1")
    s = pd.concat([a.assign(src="nldc_scada_1min"), b.assign(src="nldc_hourly"), c.assign(src="psp_15min")])
    s = s.sort_values("ts").drop_duplicates("ts", keep="last").set_index("ts")
    s = s[(s.demand > 50000) & (s.demand < 300000)]
    full = pd.date_range(s.index.min(), s.index.max(), freq="h")
    return s.reindex(full)


def calendar_feats(idx: pd.DatetimeIndex) -> pd.DataFrame:
    ist = idx.tz_convert("Asia/Kolkata")
    return pd.DataFrame({"hour": ist.hour, "dow": ist.dayofweek, "month": ist.month, "doy": ist.dayofyear,
                         "weekend": (ist.dayofweek >= 5).astype(int)}, index=idx)


def train_m15(spec):
    s = national_hourly()
    temp = lake.q("SELECT date_trunc('hour', ts) ts, avg(temperature_2m) t, avg(relative_humidity_2m) rh FROM weather__hourly GROUP BY 1").set_index("ts")
    temp.index = temp.index.floor("h")
    temp = temp.groupby(level=0).mean()
    df = pd.DataFrame({"y": s["demand"]})
    # relative target: demand / mean of the week ending 48 h before (removes level differences between the three
    # source systems and the secular growth trend; every input is known at forecast time t-48 h)
    df["base"] = df["y"].shift(48).rolling(168, min_periods=100).mean()
    for L in (48, 72, 96, 168, 336, 504, 8760):
        df[f"lag{L}"] = df["y"].shift(L) / df["base"]
    df = df.join(calendar_feats(df.index)).join(temp, how="left")
    df["t_lag24_diff"] = df["t"] - df["t"].shift(24)
    df["t_week_anom"] = df["t"] - df["t"].shift(48).rolling(168, min_periods=100).mean()
    df["r"] = df["y"] / df["base"]
    df = df.dropna(subset=["y", "r", "lag48", "lag168"])
    feats = [c for c in df.columns if c not in ("y", "r", "base")]
    test_start = df.index.max() - pd.Timedelta(days=90)
    val_start = test_start - pd.Timedelta(days=60)
    tr, va, te = df[df.index < val_start], df[(df.index >= val_start) & (df.index < test_start)], df[df.index >= test_start]
    models = {f"q{int(a * 100)}": _lgb_reg(tr[feats], tr.r, va[feats], va.r, obj="quantile", alpha=a) for a in (0.1, 0.5, 0.9)}
    pr = lambda X: {k: m.predict(X[feats], num_iteration=m.best_iteration) for k, m in models.items()}  # noqa: E731
    # split-conformal widening of the P10-P90 band on the validation window (target 80% central coverage)
    pv = pr(va)
    lo_r, hi_r = pv["q50"] - pv["q10"], pv["q90"] - pv["q50"]
    widen = 1.0
    for f in np.linspace(0.5, 4.0, 71):
        if (((va.r >= pv["q50"] - f * lo_r) & (va.r <= pv["q50"] + f * hi_r)).mean()) >= 0.80:
            widen = float(f)
            break
    pt = pr(te)
    p = {"q50": pt["q50"] * te.base, "q10": (pt["q50"] - widen * (pt["q50"] - pt["q10"])) * te.base,
         "q90": (pt["q50"] + widen * (pt["q90"] - pt["q50"])) * te.base}
    te = te.assign(lag48=te.lag48 * te.base, lag168=te.lag168 * te.base)
    cover = float(((te.y >= p["q10"]) & (te.y <= p["q90"])).mean())
    nat = {"mape_day_ahead_p50": mape(te.y, p["q50"]), "mape_seasonal_naive_168h": mape(te.y, te.lag168),
           "mape_naive_48h": mape(te.y, te.lag48), "p10_p90_coverage": cover, "n_test_hours": int(len(te)),
           "test_window": [str(te.index.min()), str(te.index.max())],
           "sources": "NLDC SCADA 1-min (2021-09..2023-12) + NLDC hourly (2024-01..2025-06) + PSP 15-min (2025-10..2026-10)"}
    nat["beats_seasonal_naive"] = nat["mape_day_ahead_p50"] < nat["mape_seasonal_naive_168h"]
    # state daily day-ahead (POSOCO daily EnergyMet)
    st = lake.q("SELECT date, entity AS state, value FROM ops__posoco_daily_long WHERE entity_type='state' AND metric='EnergyMet' AND value > 0")
    st["date"] = pd.to_datetime(st["date"])
    st = st.sort_values(["state", "date"])
    g = st.groupby("state")["value"]
    for L in (1, 2, 7, 14, 364):
        st[f"lag{L}"] = g.shift(L)
    st["roll7"] = g.shift(1).rolling(7, min_periods=5).mean().reset_index(level=0, drop=True)
    st["dow"], st["month"], st["doy"] = st.date.dt.dayofweek, st.date.dt.month, st.date.dt.dayofyear
    st["state_code"] = st.state.astype("category").cat.codes
    st["y_rel"] = st["value"] / st["lag7"]
    sfe = ["lag1", "lag2", "lag7", "lag14", "lag364", "roll7", "dow", "month", "doy", "state_code"]
    for c in ("lag1", "lag2", "lag14", "lag364", "roll7"):
        st[c + "_rel"] = st[c] / st["lag7"]
    sfe_rel = [c + "_rel" for c in ("lag1", "lag2", "lag14", "lag364", "roll7")] + ["dow", "month", "doy", "state_code"]
    st = st.dropna(subset=["lag1", "lag7", "y_rel"])
    st = st[np.isfinite(st.y_rel)]
    t_end = st.date.max()
    ts_te = t_end - pd.Timedelta(days=365)
    ts_va = ts_te - pd.Timedelta(days=180)
    s_tr, s_va, s_te = st[st.date < ts_va], st[(st.date >= ts_va) & (st.date < ts_te)], st[st.date >= ts_te]
    sm = _lgb_reg(s_tr[sfe_rel], s_tr.y_rel, s_va[sfe_rel], s_va.y_rel, obj="regression_l1")
    ps = sm.predict(s_te[sfe_rel], num_iteration=sm.best_iteration) * s_te["lag7"]
    per_state = s_te.assign(p=ps).groupby("state").apply(lambda x: mape(x.value, x.p))
    big = s_te.groupby("state").value.mean().sort_values(ascending=False).index[:20]
    state = {"mape_day_ahead_median_state": float(per_state.median()), "mape_day_ahead_mean_state": float(per_state.mean()),
             "mape_day_ahead_top20_states_median": float(per_state[per_state.index.isin(big)].median()),
             "mape_naive_lag7_median": float(s_te.groupby("state").apply(lambda x: mape(x.value, x.lag7)).median()),
             "per_state": per_state.round(2).to_dict(), "n_states": int(per_state.size), "test_window_days": 365}
    metrics = {"national_hourly": nat, "state_daily": state,
               "note": "holiday calendar not in the lake; weekday/day-of-year used instead. Gap 2025-07..2025-10 between sources is left as missing."}
    d = A.model_dir(spec.name, spec.version)
    boosters = {**models, "state_daily": sm}
    return _save_boosters(spec, d, boosters, {**{k: feats for k in models}, "state_daily": sfe_rel}, metrics,
                          {"national_q50": C.lgbm_shap(models["q50"], va[feats], ["y", "y"])},
                          {"targets": {"q10/q50/q90": "national demand / mean(week ending t-48h); multiply by that base for MW",
                                       "state_daily": "EnergyMet / lag7 ratio"}, "conformal_widen": widen})


class M15Predictor(BoosterBundle):
    """Load forecast. forecast_national(hours=48) -> DataFrame[ts, p10, p50, p90] (MW) from the latest lake data;
    forecast_states(days=1) -> DataFrame[state, date, energy_mu]."""

    def forecast_national(self, hours: int = 48) -> pd.DataFrame:
        s = national_hourly()["demand"].dropna()
        last = s.index.max()
        idx = pd.date_range(last + pd.Timedelta(hours=1), periods=min(hours, 48), freq="h")
        y = s.reindex(s.index.union(idx))
        temp = lake.q("SELECT date_trunc('hour', ts) ts, avg(temperature_2m) t, avg(relative_humidity_2m) rh FROM weather__hourly GROUP BY 1").set_index("ts")
        temp.index = temp.index.floor("h")
        temp = temp.groupby(level=0).mean()
        df = pd.DataFrame({"y": y})
        df["base"] = df["y"].shift(48).rolling(168, min_periods=100).mean()
        for L in (48, 72, 96, 168, 336, 504, 8760):
            df[f"lag{L}"] = df["y"].shift(L) / df["base"]
        df = df.join(calendar_feats(df.index)).join(temp, how="left")
        df["t_lag24_diff"] = df["t"] - df["t"].shift(24)
        df["t_week_anom"] = df["t"] - df["t"].shift(48).rolling(168, min_periods=100).mean()
        X = df.loc[idx]
        p = {k: self.predict(X, k) for k in ("q10", "q50", "q90")}
        w = self.meta.get("conformal_widen", 1.0)
        out = pd.DataFrame({"ts": idx, "p50": p["q50"] * X.base.to_numpy()})
        out["p10"] = (p["q50"] - w * (p["q50"] - p["q10"])) * X.base.to_numpy()
        out["p90"] = (p["q50"] + w * (p["q90"] - p["q50"])) * X.base.to_numpy()
        out.attrs["as_of"] = str(last)
        return out[["ts", "p10", "p50", "p90"]]


# ------------------------------------------------------------------------------------------------ M16
def cve_frame() -> pd.DataFrame:
    return lake.q("""SELECT cve, cve_year, cvss, cvss_v2, cvss_v3, nvd_cvss3, epss, epss_percentile, kev, kev_date_added,
                            len(csaf_advisories) n_csaf, len(csaf_vendors) n_csaf_vendors, cwes, len(certin_ciad) n_ciad,
                            has_csaf_remediation::INT has_rem, has_csaf_vendor_fix::INT has_fix, in_csaf::INT in_csaf
                     FROM cyber__cve""")


def train_m16(spec):
    from sklearn.metrics import average_precision_score, roc_auc_score
    df = cve_frame()
    cw = df["cwes"].explode().value_counts()
    top = [c for c in cw.index[:40] if isinstance(c, str)]
    for c in top:
        df[f"cwe_{c}"] = df["cwes"].map(lambda x, c=c: c in (x if x is not None else [])).astype(float)
    df["n_cwes"] = df["cwes"].map(lambda x: 0 if x is None else len(x))
    df["y"] = df["kev"].fillna(False).astype(int)
    base = ["cvss", "cvss_v2", "cvss_v3", "n_csaf", "n_csaf_vendors", "n_ciad", "has_rem", "has_fix", "in_csaf", "n_cwes"] + [f"cwe_{c}" for c in top]
    tr = df[df.cve_year.between(2002, 2020)]
    va = df[df.cve_year == 2021]
    te = df[df.cve_year.between(2022, 2024)]
    res = {}
    import lightgbm as lgb
    boosters = {}
    for name, feats in (("no_epss", base), ("with_epss", base + ["epss", "epss_percentile"])):
        b = C.lgbm_classifier(tr[feats], tr.y.to_numpy(), [0, 1], weight_power=0, valid=(va[feats], va.y.to_numpy()),
                              params={"num_leaves": 31, "learning_rate": 0.05, "min_data_in_leaf": 50, "scale_pos_weight": 20})
        p = b.predict(te[feats], num_iteration=b.best_iteration)
        res[name] = {"auroc": float(roc_auc_score(te.y, p)), "pr_auc": float(average_precision_score(te.y, p)), "prevalence": float(te.y.mean())}
        boosters[name] = (b, feats)
    from sklearn.isotonic import IsotonicRegression
    b, feats = boosters["no_epss"]
    iso = IsotonicRegression(out_of_bounds="clip").fit(b.predict(va[feats], num_iteration=b.best_iteration), va.y)
    pt = iso.predict(b.predict(te[feats], num_iteration=b.best_iteration))
    metrics = {"test": {**res["no_epss"], **{k: v for k, v in C.binary_metrics(te.y.to_numpy(), pt).items() if k in ("brier", "ece")},
                        "n_test": int(len(te)), "n_kev": int(te.y.sum())},
               "variant_with_current_epss": {**res["with_epss"], "note": "EPSS is today's score, computed after many of these CVEs were exploited: look-ahead, reported for reference only"},
               "epss_alone_auroc": float(roc_auc_score(te.y, te.epss.fillna(0))),
               "split": "time by CVE year: train 2002-2020, val 2021 (early stop + isotonic), test 2022-2024",
               "label": "in CISA KEV (any date)"}
    d = A.model_dir(spec.name, spec.version)
    joblib.dump(iso, d / "isotonic.joblib")
    return _save_boosters(spec, d, {"exploit": b}, {"exploit": feats}, metrics, {"exploit": C.lgbm_shap(b, te[feats], [0, 1])},
                          {"calibration": "isotonic.joblib", "cwe_top": top})


# ------------------------------------------------------------------------------------------------ M18
SGCC_SQL = """WITH d AS (SELECT consumer_idx, date, kwh, split, dayofweek(date) dow, date_trunc('month', date) mon FROM ml__ami_theft_sgcc__daily_kwh),
c AS (SELECT consumer_idx, any_value(split) split, avg(kwh) mean, stddev(kwh) std, median(kwh) med, max(kwh) mx,
             quantile_cont(kwh, 0.1) q10, quantile_cont(kwh, 0.9) q90, avg((kwh = 0)::INT) zero_share,
             avg((kwh IS NULL)::INT) null_share, avg(CASE WHEN dow IN (0, 6) THEN kwh END) / greatest(avg(CASE WHEN dow NOT IN (0, 6) THEN kwh END), 1e-3) we_ratio,
             regr_slope(kwh, epoch(date) / 86400) slope, count(*) n_days, skewness(kwh) skew, kurtosis(kwh) kurt
      FROM d GROUP BY 1),
m AS (SELECT consumer_idx, stddev(mk) / greatest(avg(mk), 1e-3) month_cv, min(mk) / greatest(max(mk), 1e-3) month_min_max,
             max(mk - lag_mk) / greatest(avg(mk), 1e-3) max_month_rise, min(mk - lag_mk) / greatest(avg(mk), 1e-3) max_month_drop
      FROM (SELECT consumer_idx, mon, mk, lag(mk) OVER (PARTITION BY consumer_idx ORDER BY mon) lag_mk
            FROM (SELECT consumer_idx, mon, avg(kwh) mk FROM d GROUP BY 1, 2)) GROUP BY 1),
z AS (SELECT consumer_idx, max(run) max_zero_run FROM (SELECT consumer_idx, count(*) run FROM
        (SELECT consumer_idx, date, kwh, date - (row_number() OVER (PARTITION BY consumer_idx ORDER BY date))::INT AS grp FROM d WHERE kwh = 0)
      GROUP BY consumer_idx, grp) GROUP BY 1),
mm AS (SELECT consumer_idx, datediff('month', DATE '2014-01-01', mon) AS mi,
              mk / greatest(avg(mk) OVER (PARTITION BY consumer_idx), 1e-3) AS rel
       FROM (SELECT consumer_idx, mon, avg(kwh) mk FROM d GROUP BY 1, 2)),
piv AS (SELECT consumer_idx, """ + ", ".join(f"avg(CASE WHEN mi = {i} THEN rel END) AS mon_{i:02d}" for i in range(35)) + """ FROM mm GROUP BY 1),
w AS (SELECT consumer_idx, max(prev / greatest(cur, 1e-3)) max_30d_drop_ratio, min(cur / greatest(prev, 1e-3)) min_30d_ratio
      FROM (SELECT consumer_idx, avg(kwh) OVER w30 cur, avg(kwh) OVER wp prev FROM d
            WINDOW w30 AS (PARTITION BY consumer_idx ORDER BY date ROWS BETWEEN 29 PRECEDING AND CURRENT ROW),
                   wp AS (PARTITION BY consumer_idx ORDER BY date ROWS BETWEEN 59 PRECEDING AND 30 PRECEDING)) GROUP BY 1)
SELECT k.label, k.row_hash, c.*, m.* EXCLUDE (consumer_idx), coalesce(z.max_zero_run, 0) max_zero_run,
       c.std / greatest(c.mean, 1e-3) cv, c.q10 / greatest(c.q90, 1e-3) q10_q90, piv.* EXCLUDE (consumer_idx),
       w.* EXCLUDE (consumer_idx)
FROM c JOIN ml__ami_theft_sgcc__consumers k USING (consumer_idx) LEFT JOIN m USING (consumer_idx) LEFT JOIN z USING (consumer_idx)
LEFT JOIN piv USING (consumer_idx) LEFT JOIN w USING (consumer_idx)"""


def train_m18(spec):
    from ..tabular import Source, train_source
    d = A.model_dir(spec.name, spec.version)
    metrics = {"sources": {}}
    shap = {}
    srcs = [Source("sgcc", "tmp_sgcc", setup_sql=SGCC_SQL, target="label", canonical=None, normal="normal",
                   exclude=["consumer_idx", "n_days"], cap_train=None, cap_test=None, weight_power=0.5,
                   params={"num_leaves": 31, "learning_rate": 0.03}, fixed_canonical={"normal": "normal", "tamper_fdi": "tamper_fdi"},
                   surface="ami_meter"),
            Source("lcl_patterns", "ml__m18_theft__lcl_synthetic", target="label_raw", canonical=None, normal="none",
                   exclude=["daily_kwh_true"], cap_train=250_000, cap_test=None,
                   fixed_canonical={"none": "normal", "*": "tamper_fdi"}, surface="ami_meter")]
    for s in srcs:
        m = train_source(s, d)
        shap[s.key] = m.pop("shap")
        m.pop("_test_proba_sample", None)
        metrics["sources"][s.key] = m
    # CEEW UP 15-min households (unlabelled): share of household-days the LCL pattern model flags
    try:
        from ..tabular import TabularPredictor
        A.write_json(d / "features.json", {"version": spec.version, "sources": [s.key for s in srcs], "kind": "tabular"})
        ce = lake.q("""SELECT * FROM (SELECT meter, date_trunc('day', ts) day, list(kwh ORDER BY ts) v FROM meters__smart_meter_15min
                       WHERE ts >= (SELECT max(ts) FROM meters__smart_meter_15min) - INTERVAL 30 DAY GROUP BY 1, 2) WHERE len(v) = 96 LIMIT 3000""")
        if len(ce):
            hh = np.array([np.asarray(v, float).reshape(48, 2).sum(1) for v in ce.v])
            X = pd.DataFrame(hh, columns=[f"hh_{i:02d}" for i in range(48)])
            X["daily_kwh"] = hh.sum(1)
            p = TabularPredictor(d).canonical_proba(X, "lcl_patterns")
            metrics["ceew_up_unlabelled"] = {"household_days": int(len(X)), "flagged_share_p_gt_0.5": float((p["tamper_fdi"] > 0.5).mean())}
    except Exception as e:  # CEEW column names differ: record, do not fail the model
        metrics["ceew_up_unlabelled"] = {"error": str(e)[:200]}
    metrics["sgcc_auroc"] = metrics["sources"]["sgcc"]["fine"].get("binary_attack_auroc")
    A.write_json(d / "shap_summary.json", shap)
    A.write_json(d / "features.json", {"version": spec.version, "sources": [s.key for s in srcs], "kind": "tabular", "surface": "ami_meter"})
    return C.finish(spec, metrics, d)


# ------------------------------------------------------------------------------------------------ M29
def train_m29(spec):
    df = lake.q("SELECT ts, junction, vehicles FROM its__traffic_prediction ORDER BY junction, ts")
    df = df.set_index("ts")
    out = []
    for j, g in df.groupby("junction"):
        g = g.asfreq("h")
        g["junction"] = j
        for L in (1, 2, 3, 24, 168):
            g[f"lag{L}"] = g["vehicles"].shift(L)
        g["roll24"] = g["vehicles"].shift(1).rolling(24, min_periods=12).mean()
        out.append(g)
    df = pd.concat(out)
    # cross-junction context at t-1 (city-wide traffic level) and short-term dynamics
    tot = df.groupby(level=0)["vehicles"].sum().shift(1)
    df["city_lag1"] = tot.reindex(df.index).to_numpy()
    df["d1"] = df["lag1"] - df["lag2"]
    df["lag1_vs_lag25"] = df["lag1"] / df.groupby("junction")["vehicles"].shift(25).clip(lower=1)
    df["lag167"] = df.groupby("junction")["vehicles"].shift(167)
    df["lag169"] = df.groupby("junction")["vehicles"].shift(169)
    df = df.dropna(subset=["vehicles", "lag1", "lag24", "lag168"])
    df = df.join(calendar_feats(df.index).drop(columns="doy"))
    feats = ["junction", "lag1", "lag2", "lag3", "lag24", "lag168", "lag167", "lag169", "roll24", "city_lag1", "d1", "lag1_vs_lag25",
             "hour", "dow", "month", "weekend"]
    t_te = df.index.max() - (df.index.max() - df.index.min()) * 0.2
    t_va = t_te - pd.Timedelta(days=30)
    tr, va, te = df[df.index < t_va], df[(df.index >= t_va) & (df.index < t_te)], df[df.index >= t_te]
    b = _lgb_reg(tr[feats], np.log1p(tr.vehicles), va[feats], np.log1p(va.vehicles), obj="regression_l1")
    p = np.expm1(b.predict(te[feats], num_iteration=b.best_iteration))
    per_j = {int(j): mape(te.vehicles[te.junction == j], p[(te.junction == j).to_numpy()]) for j in sorted(te.junction.unique())}
    metrics = {"test": {"mape_next_hour": mape(te.vehicles, p), "mape_seasonal_naive_24h": mape(te.vehicles, te.lag24),
                        "mape_seasonal_naive_168h": mape(te.vehicles, te.lag168), "mape_persistence_1h": mape(te.vehicles, te.lag1),
                        "per_junction": per_j, "n_test": int(len(te))}, "licence_note": "its/traffic_prediction is demo-licensed"}
    metrics["test"]["beats_seasonal_naive"] = metrics["test"]["mape_next_hour"] < metrics["test"]["mape_seasonal_naive_24h"]
    d = A.model_dir(spec.name, spec.version)
    return _save_boosters(spec, d, {"next_hour": b}, {"next_hour": feats}, metrics, {"next_hour": C.lgbm_shap(b, te[feats], ["y", "y"])},
                          {"target": "log1p(vehicles) next hour"})


# ------------------------------------------------------------------------------------------------ M33
def train_m33(spec):
    """Asset failure within 30 days at substation level, from real grid-event history: label = a transformer (ICT)
    or bus/equipment-failure trip linked to the substation in the next 30 days. XGBoost, isotonic-calibrated."""
    import xgboost as xgb
    from sklearn.isotonic import IsotonicRegression
    from sklearn.metrics import average_precision_score, roc_auc_score
    from .m34_grid_events import load_events, regions
    ev = load_events()
    ev = ev[ev.start_ts.notna()]
    ev["is_equip"] = ev["first_kind"].isin(["ict", "bus", "reactor"]) | (ev["cause"].isin(["breaker_ct_pt_failure", "fire"]))
    subs = lake.q("SELECT id, region, state, voltage_kv FROM grid__substations WHERE region IS NOT NULL AND coalesce(voltage_kv,0) >= 66 ORDER BY id")
    sid = {s: i for i, s in enumerate(subs.id)}
    rows = ev[["start_ts", "substation_ids", "is_equip", "cause"]].explode("substation_ids").dropna(subset=["substation_ids"])
    rows = rows[rows.substation_ids.isin(sid)]
    r_t = rows.start_ts.dt.tz_convert("UTC").dt.tz_localize(None).to_numpy().astype("datetime64[ns]")
    r_s = rows.substation_ids.map(sid).to_numpy()
    r_eq = rows.is_equip.to_numpy()
    r_w = rows.cause.eq("lightning_weather").to_numpy()
    wx = lake.q("""SELECT state, strftime(date_trunc('month', ts AT TIME ZONE 'Asia/Kolkata'), '%Y-%m-%d') m,
                          max(temperature_2m) tmax, avg((temperature_2m > 40)::INT) * 24 * 30 hot_hours, sum(precipitation) precip
                   FROM weather__hourly GROUP BY ALL""")
    n = len(subs)
    panels = []
    D = np.timedelta64(1, "D")
    for w0 in pd.date_range("2018-01-01", "2026-09-01", freq="MS", tz="Asia/Kolkata"):
        w0n = np.datetime64(w0.tz_convert("UTC").tz_localize(None))
        bef = r_t < w0n
        f = {}
        for nd in (90, 365, 1095):
            m = bef & (r_t >= w0n - nd * D)
            f[f"equip_n{nd}"] = np.bincount(r_s[m & r_eq], minlength=n)
            f[f"all_n{nd}"] = np.bincount(r_s[m], minlength=n)
        f["weather_trips_n365"] = np.bincount(r_s[bef & r_w & (r_t >= w0n - 365 * D)], minlength=n)
        y = np.zeros(n, np.int8)
        y[np.unique(r_s[(r_t >= w0n) & (r_t < w0n + 30 * D) & r_eq])] = 1
        blk = pd.DataFrame(f)
        blk["y"], blk["month"], blk["ws"], blk["sub"] = y, w0.month, w0, np.arange(n)
        blk["m"] = w0.strftime("%Y-%m-%d")
        panels.append(blk)
    P = pd.concat(panels, ignore_index=True)
    P = P.join(subs[["state", "voltage_kv"]], on="sub")
    P["region_code"] = P["sub"].map(dict(enumerate(subs.region.map({r: i for i, r in enumerate(regions())}))))
    P = P.merge(wx, on=["state", "m"], how="left")
    feats = [c for c in P.columns if c.startswith(("equip_", "all_", "weather_"))] + ["month", "voltage_kv", "region_code", "tmax", "hot_hours", "precip"]
    trm = P.ws < pd.Timestamp("2024-07-01", tz="Asia/Kolkata")
    vam = (~trm) & (P.ws < pd.Timestamp("2025-07-01", tz="Asia/Kolkata"))
    tem = (P.ws >= pd.Timestamp("2025-07-01", tz="Asia/Kolkata")) & (P.ws <= pd.Timestamp("2026-08-01", tz="Asia/Kolkata"))
    rng = np.random.default_rng(C.SEED)
    samp = trm & ((P.y == 1) | (rng.random(len(P)) < 0.05))
    w = np.where(P.y[samp] == 1, 1.0, 20.0)
    dtr = xgb.DMatrix(P.loc[samp, feats].astype("float32"), P.y[samp], weight=w)
    vs = vam & ((P.y == 1) | (rng.random(len(P)) < 0.2))
    dva = xgb.DMatrix(P.loc[vs, feats].astype("float32"), P.y[vs])
    b = xgb.train({"objective": "binary:logistic", "eta": 0.05, "max_depth": 5, "subsample": 0.8, "colsample_bytree": 0.8,
                   "min_child_weight": 20, "eval_metric": "auc", "nthread": 4, "seed": C.SEED}, dtr, 1500, evals=[(dva, "val")],
                  early_stopping_rounds=80, verbose_eval=False)
    pv = b.predict(xgb.DMatrix(P.loc[vam, feats].astype("float32")), iteration_range=(0, b.best_iteration + 1))
    iso = IsotonicRegression(out_of_bounds="clip").fit(pv, P.y[vam])
    pt = iso.predict(b.predict(xgb.DMatrix(P.loc[tem, feats].astype("float32")), iteration_range=(0, b.best_iteration + 1)))
    yt = P.y[tem].to_numpy()
    o = np.argsort(-pt)
    metrics = {"test": {"auroc": float(roc_auc_score(yt, pt)), "pr_auc": float(average_precision_score(yt, pt)), "prevalence": float(yt.mean()),
                        "top_decile_lift": float(yt[o[: len(o) // 10]].mean() / yt.mean()), "n": int(len(yt)),
                        "work_orders_at_0.5": int((pt >= 0.5).sum()), "precision_at_0.5": float(yt[pt >= 0.5].mean()) if (pt >= 0.5).any() else None},
               "label": "equipment-type trip (ICT/bus/reactor, or CT/PT/breaker failure / fire cause) linked to the substation within 30 d",
               "stacking": "M12 RUL / M13 DT probability enter at device level via the simulator wear model (pending; disclosed)"}
    d = A.model_dir(spec.name, spec.version)
    b.save_model(str(d / "model.json"))
    joblib.dump(iso, d / "isotonic.joblib")
    # latest window (most recent month start) -> predictive work-order candidates for risk-ml / maintenance
    last = P.ws.max()
    L = P[P.ws == last].copy()
    L["p_fail_30d"] = iso.predict(b.predict(xgb.DMatrix(L[feats].astype("float32")), iteration_range=(0, b.best_iteration + 1)))
    L["substation_id"] = subs["id"].to_numpy()[L["sub"].to_numpy()]
    L["region"] = subs["region"].to_numpy()[L["sub"].to_numpy()]
    L[["substation_id", "region", "state", "voltage_kv", "p_fail_30d", "equip_n365", "all_n365", "tmax", "ws"]].to_parquet(d / "latest.parquet", index=False)
    A.write_json(d / "features.json", {"version": spec.version, "features": feats, "kind": "xgb"})
    c = b.predict(xgb.DMatrix(P.loc[tem, feats].astype("float32").sample(3000, random_state=1)), pred_contribs=True)[:, :-1]
    imp = np.abs(c).mean(0)
    A.write_json(d / "shap_summary.json", {"method": "TreeSHAP (xgboost)", "mean_abs": dict(zip(feats, imp.round(5).tolist())),
                                           "top": [feats[i] for i in np.argsort(-imp)[:10]]})
    return C.finish(spec, metrics, d)


class M33Predictor:
    def __init__(self, d: Path):
        import xgboost as xgb
        self.b = xgb.Booster()
        self.dir = Path(d)
        self.b.load_model(str(Path(d) / "model.json"))
        self.iso = joblib.load(Path(d) / "isotonic.joblib")
        self.feats = A.read_json(Path(d) / "features.json")["features"]

    def predict_proba(self, df):
        import xgboost as xgb
        p = self.iso.predict(self.b.predict(xgb.DMatrix(C.to_numeric_frame(df, self.feats))))
        return np.column_stack([1 - p, p])

    def latest(self, top: int = 50, scope: str | None = None, threshold: float | None = None) -> pd.DataFrame:
        """Substations ranked by P(equipment failure within 30 d) for the latest month; `threshold` keeps only
        work-order candidates (config default 0.5)."""
        L = pd.read_parquet(self.dir / "latest.parquet")
        if scope:
            L = L[(L.region == scope) | (L.state == scope)]
        if threshold is not None:
            L = L[L.p_fail_30d >= threshold]
        return L.sort_values("p_fail_30d", ascending=False).head(top)

    def explain(self, df, top: int = 5):
        import xgboost as xgb
        X = C.to_numeric_frame(df, self.feats)
        c = self.b.predict(xgb.DMatrix(X), pred_contribs=True)[:, :-1]
        return [[{"feature": self.feats[j], "value": None if pd.isna(X.iat[i, j]) else float(X.iat[i, j]), "shap": float(c[i, j])}
                 for j in np.argsort(-np.abs(c[i]))[:top]] for i in range(len(X))]


SPECS = [
    C.ModelSpec("M11", "Frequency anomaly / ROCOF", M, ["ops__frequency_10s", "ops__pmu_freq_1s", "ops__frequency_daily", "ops__frequency_15min"],
                [G("test.share_printed_excursions_flagged", ">=", 1.0, "flags 100% of printed excursions > 0.2 Hz on test days")],
                provenance="real", algorithm="rule (excursion, ROCOF) + IsolationForest on 1-min windows", extra={"train": train_m11},
                split_note="last 92 days of the 10 s trace are test"),
    C.ModelSpec("M12", "Transformer RUL, fault and health index", M, ["ml__transformer_rul__labels", "ml__transformer_rul__dga_series",
                                                                      "ml__transformer_hi__health_index", "weather__hourly"],
                [G("rul.mae_pct_of_median", "<=", 15.0, "RUL MAE <= 15% of median"), G("fault.macro_f1", ">=", 0.85, "fault F1")],
                provenance="real", extra={"train": train_m12}),
    C.ModelSpec("M15", "Load forecast (national 48 h quantiles + state daily)", M,
                ["ops__nldc_scada_1min", "ops__nldc_hourly_2024_2025", "ops__psp_15min", "ops__posoco_daily_long", "ops__posoco_daily_wide",
                 "ops__frequency_15min", "weather__hourly"],
                [G("national_hourly.mape_day_ahead_p50", "<=", 4.0), G("state_daily.mape_day_ahead_median_state", "<=", 7.0),
                 G("national_hourly.p10_p90_coverage", ">=", 0.75), G("national_hourly.p10_p90_coverage", "<=", 0.85)],
                provenance="real", algorithm="LightGBM quantile (direct, lags >= 48 h) + LightGBM state daily", extra={"train": train_m15},
                split_note="time: last 90 days (national) / 365 days (state) are test"),
    C.ModelSpec("M16", "Exploit likelihood", M, ["cyber__cve", "cyber__epss", "cyber__kev", "cyber__csaf_vulnerability"],
                [G("test.auroc", ">=", 0.85)], provenance="real", algorithm="LightGBM + isotonic", extra={"train": train_m16},
                split_note="time split by CVE year"),
    C.ModelSpec("M18", "Smart-meter theft / tamper", M, ["ml__ami_theft_sgcc__consumers", "ml__ami_theft_sgcc__daily_kwh",
                                                       "ml__m18_theft__lcl_synthetic", "ami__london_lcl_halfhourly", "meters__smart_meter_15min"],
                [G("sgcc_auroc", ">=", 0.80)], provenance="real", surface="ami_meter", extra={"train": train_m18},
                split_note="SGCC provided consumer split; LCL synthetic split by source household"),
    C.ModelSpec("M29", "Junction congestion forecast", M, ["its__traffic_prediction"],
                [G("test.mape_next_hour", "<=", 15.0)], provenance="real", extra={"train": train_m29}, split_note="time: last 20% test"),
    C.ModelSpec("M33", "Asset failure within 30 days", M, ["ml__grid_events", "ops__grid_events", "grid__substations", "weather__hourly",
                                                          "ml__dt_failure__cauca_dt", "ml__transformer_hi__health_index"],
                [G("test.auroc", ">=", 0.78)], provenance="historical", algorithm="XGBoost + isotonic", extra={"train": train_m33},
                split_note="time split as M34"),
]
_PRED = {"M33": M33Predictor, "M11": None, "M15": M15Predictor}


def train(spec):
    return spec.extra["train"](spec)


def predictor_for(name):
    if name == "M18":
        from ..tabular import TabularPredictor
        return TabularPredictor
    if name == "M11":
        from .anomaly import AnomalyPredictor
        return AnomalyPredictor
    return _PRED.get(name) or BoosterBundle
