"""M34 grid-event precedent and recurrence.

Heads
  (a) precedent retrieval  hybrid cosine = w * text(LSA over char n-gram TF-IDF) + (1-w) * structured; w tuned on val
  (b) escalation           LightGBM (monotone on history) + isotonic calibration; MW lost P50/P90 (quantile LightGBM)
  (c) recurrence hazard    LightGBM on substation x window panels (30 d monthly, 7 d weekly), negative-sampled train
  (d) p_natural            Isolation Forest over the structured context of natural events -> conformal p-value

Split by time only: train < 2024-07, val 2024-07..2025-06, test 2025-07..2026-09.
"""
from __future__ import annotations

import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

from .. import artefacts as A
from .. import core as C
from .. import lake

VIEW = "ml__grid_events"
TRIGGER_EXCLUDE = {"islanding_radial", "generation_loss"}      # mechanisms/outcomes, not first-trip triggers
CAUSES = ["earth_fault", "phase_fault", "lightning_weather", "fog_pollution", "overload", "protection_maloperation",
          "breaker_ct_pt_failure", "islanding_radial", "generation_loss", "hvdc", "fire", "unknown"]
TRIGGERS = [c for c in CAUSES if c not in TRIGGER_EXCLUDE and c != "unknown"] + ["unspecified"]
KINDS = ["line", "ict", "generator", "bus", "hvdc", "reactor", "station", "other", "none"]
_REGIONS: list[str] | None = None


def regions() -> list[str]:
    """Region codes in M34's encoding order. A trained model's order is read from its features.json (region_order) so
    inference always matches training; with no trained model (training) the codes come from the lake (ref__rldc).
    Never a literal list (plan 20 defect #5)."""
    global _REGIONS
    if _REGIONS is None:
        try:
            ver = A.load_registry()["models"]["M34"]["version"]
            _REGIONS = list(A.read_json(A.model_dir("M34", str(ver)) / "features.json")["region_order"])
        except Exception:
            _REGIONS = [r for r in lake.q("SELECT DISTINCT region FROM ref__rldc WHERE region IS NOT NULL ORDER BY id")["region"]]
    return _REGIONS

ESC_NUM = ["first_kv", "first_n_circuits", "antecedent_load_mw", "hour_ist", "weekday", "month", "wx_temp_c", "wx_rh_pct",
           "wx_precip_mm", "wx_wind_kmh", "wx_precip_24h_mm", "wx_wind_24h_max_kmh", "freq_fvi", "freq_pct_in_band", "freq_sd_hz",
           "hist_el_n30", "hist_el_n90", "hist_el_n365", "hist_el_n_all", "hist_el_days_since", "hist_el_gd_share", "hist_el_mw_med",
           "hist_area_n30", "hist_area_n90", "hist_area_n365", "hist_area_n_all", "hist_area_days_since", "hist_area_gd_share",
           "hist_area_mw_med", "linked", "match_score"]
ESC_FLAGS = ["radial_antecedent", "prior_outage", "pmu_fault_seen", "monsoon"]
ESC_CATS = ["region", "first_kind", "trigger_cause", "state"]
MONO_POS = {"hist_el_gd_share", "hist_area_gd_share"}

NAT_NUM = ["hour_sin", "hour_cos", "month_sin", "month_cos", "weekday", "first_kv", "n_elements", "n_circuits",
           "wx_temp_c", "wx_precip_mm", "wx_wind_kmh", "wx_precip_24h_mm", "wx_wind_24h_max_kmh",
           "hist_el_n365", "hist_el_days_since", "hist_area_n30", "hist_area_n365", "kind_line", "kind_ict", "kind_bus",
           "kind_generator"]

SPEC = C.ModelSpec(
    name="M34", title="Grid-event precedent and recurrence", module="karna_ml.models.m34_grid_events",
    datasets=["ml__grid_events", "ops__grid_events", "grid__substations", "grid__lines", "weather__hourly",
              "ops__frequency_daily", "ops__psp_15min"],
    gates=[C.Gate("precedent.p_at_5_cause", ">=", 0.6, "top-5 precedents share the cause class"),
           C.Gate("escalation.auroc", ">=", 0.80, "P(escalation to GD) AUROC on test"),
           C.Gate("recurrence_30d.pr_auc", ">=", "metric:recurrence_30d.prevalence", "PR-AUC >= 2x prevalence", scale=2.0),
           C.Gate("recurrence_30d.top_decile_lift", ">=", 3.0, "top-decile lift >= 3"),
           C.Gate("p_natural.auroc_vs_injected", ">=", 0.85, "natural vs cyber-induced (simulator injections; pending)")],
    provenance="historical", algorithm="LSA+structured cosine; LightGBM (monotone, isotonic, quantile); panel LightGBM; IsolationForest",
    split_note="time split: train < 2024-07-01 IST, val 2024-07..2025-06, test 2025-07..2026-09")


# ------------------------------------------------------------------------------------------------ data
def load_events() -> pd.DataFrame:
    df = lake.q(f"SELECT * FROM {VIEW} ORDER BY start_ts, event_id")
    return add_derived(df)


def add_derived(df: pd.DataFrame) -> pd.DataFrame:
    df = df.copy()
    hits = df["cause_hits"] if "cause_hits" in df else pd.Series([[]] * len(df))
    df["trigger_cause"] = [next((h for h in (hs if hs is not None else []) if h not in TRIGGER_EXCLUDE), "unspecified") for hs in hits]
    first_nc = []
    for ej in df.get("elements_json", pd.Series(["[]"] * len(df))):
        try:
            els = json.loads(ej) if isinstance(ej, str) else []
        except Exception:
            els = []
        first_nc.append(2 if els and "d/c" in str(els[0].get("raw", "")).lower() else 1)
    df["first_n_circuits"] = first_nc
    df["linked"] = df.get("inferred", False).astype(float) if "inferred" in df else 0.0
    h = df["hour_ist"].astype(float)
    m = df["month"].astype(float)
    df["hour_sin"], df["hour_cos"] = np.sin(2 * np.pi * h / 24), np.cos(2 * np.pi * h / 24)
    df["month_sin"], df["month_cos"] = np.sin(2 * np.pi * m / 12), np.cos(2 * np.pi * m / 12)
    for k in ("line", "ict", "bus", "generator"):
        df[f"kind_{k}"] = (df["first_kind"] == k).astype(float)
    return df


def esc_matrix(df: pd.DataFrame, vocab: dict | None = None) -> tuple[pd.DataFrame, dict]:
    X = C.to_numeric_frame(df, ESC_NUM + ESC_FLAGS)
    if vocab is None:
        vocab = {"region": regions(), "first_kind": KINDS, "trigger_cause": TRIGGERS,
                 "state": sorted(df["state"].dropna().astype(str).unique().tolist())}
    Xc, _ = C.encode_categoricals(df, vocab)
    return pd.concat([X, Xc], axis=1), vocab


# ------------------------------------------------------------------------------------------------ (a) precedents
class PrecedentIndex:
    """Hybrid text + structured similarity over past events."""
    CAUSE_W = 1.5      # weight of the cause one-hot in the structured vector (0 for the "no cause known" ablation)

    def __init__(self, tfidf, svd, struct_cols: list[str], struct_mu: np.ndarray, struct_sd: np.ndarray, w_text: float):
        self.tfidf, self.svd, self.struct_cols = tfidf, svd, struct_cols
        self.mu, self.sd, self.w = struct_mu, struct_sd, w_text

    @staticmethod
    def struct_frame(df: pd.DataFrame) -> pd.DataFrame:
        S = pd.DataFrame(index=df.index)
        for r in regions():
            S[f"reg_{r}"] = (df["region"] == r).astype(float)
        for k in KINDS[:-1]:
            S[f"kind_{k}"] = (df["first_kind"] == k).astype(float)
        for c in CAUSES:
            S[f"cause_{c}"] = (df["cause"] == c).astype(float) * PrecedentIndex.CAUSE_W
        kv = pd.to_numeric(df["first_kv"], errors="coerce")
        for lo, hi, nm in ((0, 100, "lt100"), (100, 200, "100_200"), (200, 300, "200_300"), (300, 600, "300_600"), (600, 2000, "ge600")):
            S[f"kv_{nm}"] = ((kv >= lo) & (kv < hi)).astype(float)
        h = df["hour_ist"].astype(float).fillna(12)
        m = df["month"].astype(float).fillna(6)
        S["h_sin"], S["h_cos"] = np.sin(2 * np.pi * h / 24) * .5, np.cos(2 * np.pi * h / 24) * .5
        S["m_sin"], S["m_cos"] = np.sin(2 * np.pi * m / 12) * .5, np.cos(2 * np.pi * m / 12) * .5
        for c in ("wx_temp_c", "wx_precip_24h_mm", "wx_wind_24h_max_kmh", "n_elements", "radial_antecedent"):
            S[c] = pd.to_numeric(df[c], errors="coerce").astype(float) if c in df else 0.0
        return S

    def text_vec(self, texts: list[str]) -> np.ndarray:
        V = self.svd.transform(self.tfidf.transform(texts))
        return (V / np.maximum(np.linalg.norm(V, axis=1, keepdims=True), 1e-9)).astype("float32")

    def struct_vec(self, df: pd.DataFrame) -> np.ndarray:
        S = self.struct_frame(df)[self.struct_cols].to_numpy(float)
        cont = [i for i, c in enumerate(self.struct_cols) if c in ("wx_temp_c", "wx_precip_24h_mm", "wx_wind_24h_max_kmh", "n_elements")]
        S[:, cont] = (S[:, cont] - self.mu) / self.sd
        S = np.nan_to_num(S, nan=0.0)
        return (S / np.maximum(np.linalg.norm(S, axis=1, keepdims=True), 1e-9)).astype("float32")


def fit_precedent_index(train: pd.DataFrame, w_text: float = 0.6, n_comp: int = 192) -> PrecedentIndex:
    from sklearn.decomposition import TruncatedSVD
    from sklearn.feature_extraction.text import TfidfVectorizer
    tf = TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), min_df=3, max_features=40000, sublinear_tf=True, lowercase=True)
    Xt = tf.fit_transform(train["text"].fillna(""))
    svd = TruncatedSVD(n_components=n_comp, random_state=C.SEED).fit(Xt)
    S = PrecedentIndex.struct_frame(train)
    cont = ["wx_temp_c", "wx_precip_24h_mm", "wx_wind_24h_max_kmh", "n_elements"]
    mu = np.nanmean(S[cont].to_numpy(float), 0)
    sd = np.nanstd(S[cont].to_numpy(float), 0) + 1e-6
    return PrecedentIndex(tf, svd, list(S.columns), mu, sd, w_text)


def precedent_eval(idx: PrecedentIndex, corpus: pd.DataFrame, queries: pd.DataFrame, k: int = 5,
                   w: float | None = None) -> dict:
    """Each query retrieves only from corpus events that started strictly before it (no look-ahead)."""
    w = idx.w if w is None else w
    allv = pd.concat([corpus, queries]).drop_duplicates("event_id").sort_values("start_ts").reset_index(drop=True)
    T = idx.text_vec(allv["text"].fillna("").tolist())
    S = idx.struct_vec(allv)
    pos = {e: i for i, e in enumerate(allv["event_id"])}
    ts = allv["start_ts"].to_numpy()
    cause = allv["cause"].to_numpy()
    esc = allv["escalated"].to_numpy()
    p_c, p_e, p_c_known = [], [], []
    for e in queries["event_id"]:
        i = pos[e]
        cand = np.where(ts < ts[i])[0]
        if len(cand) < k:
            continue
        sim = w * (T[cand] @ T[i]) + (1 - w) * (S[cand] @ S[i])
        top = cand[np.argsort(-sim)[:k]]
        pc = float((cause[top] == cause[i]).mean())
        p_c.append(pc)
        p_e.append(float((esc[top] == esc[i]).mean()))
        if cause[i] != "unknown":
            p_c_known.append(pc)
    return {"p_at_5_cause": float(np.mean(p_c)), "p_at_5_cause_known_only": float(np.mean(p_c_known)),
            "p_at_5_escalation_agreement": float(np.mean(p_e)), "n_queries": len(p_c), "w_text": w}


def _no_cause_eval(idx, corpus, queries) -> dict:
    """Ablation: query cause unknown (live alert with no narrative) -> cause one-hot removed from the structured vector."""
    old = PrecedentIndex.CAUSE_W
    PrecedentIndex.CAUSE_W = 0.0
    try:
        return {str(w): precedent_eval(idx, corpus, queries, w=w)["p_at_5_cause"] for w in (0.3, 0.6, 1.0)}
    finally:
        PrecedentIndex.CAUSE_W = old


# ------------------------------------------------------------------------------------------------ (c) recurrence panel
def build_panel(ev: pd.DataFrame, subs: pd.DataFrame, freq: str, horizon_days: int, wx: pd.DataFrame) -> pd.DataFrame:
    """Substation x window panel. Features use only events before the window start; label = linked trip in window."""
    starts = pd.date_range("2018-01-01", "2026-09-30", freq=freq, tz="Asia/Kolkata")
    ev = ev[ev["start_ts"].notna()].copy()
    ev["t"] = ev["start_ts"].dt.tz_convert("Asia/Kolkata")
    rows = ev[["t", "substation_ids", "escalated", "state"]].explode("substation_ids").dropna(subset=["substation_ids"])
    rows = rows.rename(columns={"substation_ids": "sid"})
    sid_index = {s: i for i, s in enumerate(subs["id"])}
    rows = rows[rows["sid"].isin(sid_index)]
    r_t = rows["t"].to_numpy()
    r_s = rows["sid"].map(sid_index).to_numpy()
    r_e = rows["escalated"].to_numpy()
    n_sub = len(subs)
    st_codes = {s: i for i, s in enumerate(sorted(subs["state"].dropna().unique()))}
    sub_state = subs["state"].map(st_codes).fillna(-1).astype(int).to_numpy()
    ev_state = ev["state"].map(st_codes).fillna(-1).astype(int).to_numpy()
    ev_t = ev["t"].to_numpy()
    out = []
    D = np.timedelta64(1, "D")
    for w0 in starts:
        w0n = np.datetime64(w0.tz_convert("UTC").tz_localize(None))
        w1n = w0n + horizon_days * D
        rt = r_t.astype("datetime64[ns]") if r_t.dtype != "datetime64[ns]" else r_t
        before = rt < w0n
        y = np.zeros(n_sub, dtype=np.int8)
        inwin = (rt >= w0n) & (rt < w1n)
        y[np.unique(r_s[inwin])] = 1
        feats = {}
        for nd in (30, 90, 365, 3650):
            m = before & (rt >= w0n - nd * D)
            feats[f"sub_n{nd}"] = np.bincount(r_s[m], minlength=n_sub).astype("float32")
        mb = before
        last = np.full(n_sub, np.nan)
        if mb.any():
            dfb = pd.DataFrame({"s": r_s[mb], "t": rt[mb], "e": r_e[mb]})
            g = dfb.groupby("s")
            lt = g["t"].max()
            last[lt.index.to_numpy()] = (w0n - lt.to_numpy()) / D
            gd = np.full(n_sub, np.nan)
            gs = g["e"].mean()
            gd[gs.index.to_numpy()] = gs.to_numpy()
        else:
            gd = np.full(n_sub, np.nan)
        feats["sub_days_since"] = last.astype("float32")
        feats["sub_gd_share"] = gd.astype("float32")
        et = ev_t.astype("datetime64[ns]")
        for nd in (30, 90, 365):
            m = (et < w0n) & (et >= w0n - nd * D) & (ev_state >= 0)
            cnt = np.bincount(ev_state[m], minlength=len(st_codes)).astype("float32")
            feats[f"state_n{nd}"] = np.where(sub_state >= 0, cnt[np.clip(sub_state, 0, None)], np.nan).astype("float32")
        block = pd.DataFrame(feats)
        block["sub_idx"] = np.arange(n_sub, dtype=np.int32)
        block["window_start"] = w0
        block["month"] = w0.month
        block["y"] = y
        out.append(block)
    P = pd.concat(out, ignore_index=True)
    P["monsoon"] = P["month"].between(6, 9).astype("float32")
    sub_attr = subs[["voltage_kv", "degree", "region_code", "state"]].reset_index(drop=True)
    P = P.join(sub_attr, on="sub_idx")
    # realised weather of the state over the window, a stand-in for the forecast the live system uses (disclosed)
    if wx is not None and len(wx):
        wx = wx.copy()
        key = "month_start" if freq.startswith("MS") else "week_start"
        P[key] = P["window_start"].dt.strftime("%Y-%m-%d")
        P = P.merge(wx, left_on=["state", key], right_on=["state", key], how="left").drop(columns=[key])
    return P


REC_FEATS = ["sub_n30", "sub_n90", "sub_n365", "sub_n3650", "sub_days_since", "sub_gd_share", "state_n30", "state_n90",
             "state_n365", "month", "monsoon", "voltage_kv", "degree", "region_code", "wx_tmax", "wx_tmean", "wx_precip", "wx_wind_max"]
REC_MONO = {"sub_n30": 1, "sub_n90": 1, "sub_n365": 1, "sub_n3650": 1}


def rec_metrics(y: np.ndarray, p: np.ndarray) -> dict:
    from sklearn.metrics import average_precision_score, roc_auc_score
    order = np.argsort(-p)
    top = order[: max(1, len(p) // 10)]
    prev = float(y.mean())
    return {"n": int(len(y)), "positives": int(y.sum()), "prevalence": prev, "pr_auc": float(average_precision_score(y, p)),
            "auroc": float(roc_auc_score(y, p)), "top_decile_lift": float(y[top].mean() / prev) if prev > 0 else None,
            "top_100_precision": float(y[order[:100]].mean()), "pr_auc_over_prevalence": float(average_precision_score(y, p) / prev)}


# ------------------------------------------------------------------------------------------------ predictor
class M34Predictor:
    """Loaded by karna_ml.serve.load('M34'). See ml/README.md for the API."""

    def __init__(self, d: Path):
        self.dir = Path(d)
        self.meta = A.read_json(self.dir / "features.json")
        import lightgbm as lgb
        self.esc = lgb.Booster(model_file=str(self.dir / "escalation.txt"))
        self.q50 = lgb.Booster(model_file=str(self.dir / "mw_q50.txt"))
        self.q90 = lgb.Booster(model_file=str(self.dir / "mw_q90.txt"))
        self.iso = joblib.load(self.dir / "escalation_isotonic.joblib")
        self.rec = {h: lgb.Booster(model_file=str(self.dir / f"recurrence_{h}.txt")) for h in ("30d", "7d")}
        self.pidx: PrecedentIndex = joblib.load(self.dir / "precedent_index.joblib")
        lib = np.load(self.dir / "precedent_vectors.npz", allow_pickle=True)
        self.lib_T, self.lib_S = lib["text"], lib["struct"]
        self.lib = pd.read_parquet(self.dir / "precedent_library.parquet")
        self.nat = joblib.load(self.dir / "p_natural_iforest.joblib")
        self.nat_ref = np.load(self.dir / "p_natural_ref_scores.npy")
        self.vocab = self.meta["escalation"]["vocab"]
        self.esc_cols = self.meta["escalation"]["features"]

    # -- escalation
    def _esc_X(self, df: pd.DataFrame) -> pd.DataFrame:
        X, _ = esc_matrix(add_derived(df), self.vocab)
        return X[self.esc_cols]

    def predict_proba(self, df: pd.DataFrame) -> np.ndarray:
        """P(escalation to GD) calibrated, shape (n, 2) [no, yes]."""
        raw = self.esc.predict(self._esc_X(df))
        p = self.iso.predict(raw)
        return np.column_stack([1 - p, p])

    def mw_quantiles(self, df: pd.DataFrame) -> pd.DataFrame:
        X = self._esc_X(df)
        return pd.DataFrame({"mw_p50": np.expm1(self.q50.predict(X)).clip(0), "mw_p90": np.expm1(self.q90.predict(X)).clip(0)})

    def explain(self, df: pd.DataFrame, top: int = 5) -> list[list[dict]]:
        X = self._esc_X(df)
        c = self.esc.predict(X, pred_contrib=True)[:, :-1]
        out = []
        for i in range(len(X)):
            o = np.argsort(-np.abs(c[i]))[:top]
            out.append([{"feature": X.columns[j], "value": None if pd.isna(X.iat[i, j]) else float(X.iat[i, j]),
                         "shap": float(c[i, j])} for j in o])
        return out

    # -- p_natural
    def p_natural(self, df: pd.DataFrame) -> np.ndarray:
        X = C.to_numeric_frame(add_derived(df), NAT_NUM).fillna(pd.Series(self.meta["p_natural"]["fill"])).to_numpy()
        s = self.nat.score_samples(X)
        # conformal p-value: share of natural reference events at least as atypical
        return (np.searchsorted(np.sort(self.nat_ref), s, side="right") + 1) / (len(self.nat_ref) + 1)

    # -- precedents
    def precedents(self, df: pd.DataFrame, k: int = 5, before: pd.Timestamp | None = None) -> list[list[dict]]:
        d = add_derived(df)
        T = self.pidx.text_vec(d["text"].fillna("").tolist())
        S = self.pidx.struct_vec(d)
        res = []
        ts = self.lib["start_ts"]
        for i in range(len(d)):
            lim = before if before is not None else d["start_ts"].iloc[i] if "start_ts" in d and pd.notna(d["start_ts"].iloc[i]) else None
            mask = np.ones(len(self.lib), bool) if lim is None else (ts < lim).to_numpy().copy()
            if "event_id" in d:
                mask &= (self.lib["event_id"] != d["event_id"].iloc[i]).to_numpy()
            idx = np.where(mask)[0]
            sim = self.pidx.w * (self.lib_T[idx] @ T[i]) + (1 - self.pidx.w) * (self.lib_S[idx] @ S[i])
            top = idx[np.argsort(-sim)[:k]]
            res.append([{**{c: _js(self.lib.iloc[j][c]) for c in ("event_id", "start_ts", "region", "state", "category", "cause",
                                                                  "first_kind", "first_kv", "mw_lost", "restore_min", "escalated")},
                         "element": self.lib.iloc[j]["first_element"], "what_happened": self.lib.iloc[j]["summary"],
                         "similarity": float(sim[np.where(idx == j)[0][0]])} for j in top])
        return res

    def match(self, trip: dict, k: int = 5) -> dict:
        """A live trip / alert -> top-k precedents, P(escalation), MW P50/P90, p_natural (POST /risk/precedents/match)."""
        df = live_frame(trip)
        p = float(self.predict_proba(df)[0, 1])
        q = self.mw_quantiles(df).iloc[0]
        return {"precedents": self.precedents(df, k)[0], "p_escalation": p, "mw_p50": float(q.mw_p50), "mw_p90": float(q.mw_p90),
                "p_natural": float(self.p_natural(df)[0]), "why": self.explain(df)[0], "model": "M34", "version": self.meta["version"]}

    # -- recurrence (batch)
    def recurrence_scores(self, horizon: str = "30d", top: int = 50, scope: str | None = None) -> pd.DataFrame:
        """Ranked substations for the latest window (horizon 7d|30d); `scope` = region code (NR..NER) or state name."""
        f = self.dir / f"recurrence_{horizon}_latest.parquet"
        P = pd.read_parquet(f)
        if scope:
            P = P[(P["region"] == scope) | (P["state"] == scope)]
        return P.sort_values("p", ascending=False).head(top)


def _js(v):
    if isinstance(v, (pd.Timestamp,)):
        return v.isoformat()
    if isinstance(v, (np.floating, float)):
        return None if np.isnan(v) else float(v)
    if isinstance(v, (np.integer,)):
        return int(v)
    if isinstance(v, (np.bool_,)):
        return bool(v)
    return v


def live_frame(trip: dict) -> pd.DataFrame:
    """Build an M34 feature row for a live trip: parse + link + history from the lake (events before the trip)."""
    from ..grid_events import features as F
    from ..grid_events import link as Lk
    from ..grid_events import parse as P
    start = pd.Timestamp(trip.get("start_ts") or pd.Timestamp.now(tz="UTC"))
    if start.tzinfo is None:
        start = start.tz_localize("Asia/Kolkata")
    start = start.tz_convert("UTC")
    subs = lake.q("SELECT id, name, cea_match_name, region, state, voltage_kv FROM grid__substations")
    lines = lake.q("SELECT id, from_substation_id, to_substation_id, voltage_kv FROM grid__lines")
    ev = pd.DataFrame([{"event_id": trip.get("event_id", "live"), "region": trip.get("region"), "area": trip.get("state"),
                        "details": trip.get("details", ""), "elements_tripped": trip.get("elements", trip.get("text", ""))}])
    pl = F.parse_and_link(ev, Lk.SubstationIndex(subs), Lk.LineIndex(lines)).iloc[0].to_dict()
    hist_ev = lake.q(f"SELECT event_id, start_ts, escalated, mw_lost, element_keys, area_key FROM {VIEW} WHERE start_ts < ?", [start])
    state = trip.get("state")
    area = state or (f"region:{trip.get('region')}" if trip.get("region") else None)
    probe = pd.DataFrame([{"event_id": "__live__", "start_ts": start, "escalated": False, "mw_lost": 0.0,
                           "element_keys": pl["element_keys"], "area_key": area}])
    h = F.history_features(pd.concat([hist_ev, probe], ignore_index=True))
    h = h[h.event_id == "__live__"].drop(columns="event_id").iloc[0].to_dict()
    ist = start.tz_convert("Asia/Kolkata")
    row = {"event_id": trip.get("event_id", "live"), "start_ts": start, "region": trip.get("region"), "state": state,
           "text": f"{trip.get('elements', trip.get('text', ''))} || {trip.get('details', '')}",
           "hour_ist": ist.hour, "weekday": ist.dayofweek, "month": ist.month, "monsoon": 6 <= ist.month <= 9,
           "antecedent_load_mw": trip.get("antecedent_load_mw"), "inferred": pl["inferred"], "match_score": pl["match_score"],
           "elements_json": json.dumps([{k: e.get(k) for k in ("raw", "kind", "kv", "ends")} for e in pl["elements"]]),
           **{k: pl[k] for k in ("first_kind", "first_kv", "n_elements", "n_circuits", "cause", "cause_hits", "radial_antecedent",
                                  "prior_outage", "pmu_fault_seen")}, **h}
    for c in ("wx_temp_c", "wx_rh_pct", "wx_precip_mm", "wx_wind_kmh", "wx_precip_24h_mm", "wx_wind_24h_max_kmh",
              "freq_fvi", "freq_pct_in_band", "freq_sd_hz"):
        row[c] = trip.get(c)
    return pd.DataFrame([row])


# ------------------------------------------------------------------------------------------------ train
def train(spec: C.ModelSpec = SPEC) -> dict:
    import lightgbm as lgb
    from sklearn.ensemble import IsolationForest
    from sklearn.isotonic import IsotonicRegression
    from sklearn.metrics import brier_score_loss, roc_auc_score

    d = A.model_dir(spec.name, spec.version)
    ev = load_events()
    ev = ev[ev["label"].notna()].reset_index(drop=True)
    tr, va, te = (ev[ev.split_m34 == s].reset_index(drop=True) for s in ("train", "val", "test"))
    C.log(f"M34 events train={len(tr)} val={len(va)} test={len(te)}")
    metrics: dict = {"data": {"train": len(tr), "val": len(va), "test": len(te),
                              "escalated_rate": {s: float(x.escalated.mean()) for s, x in (("train", tr), ("val", va), ("test", te))}}}

    # (a) precedents: fit on train, tune w on val, report on test
    pidx = fit_precedent_index(tr)
    tune = {w: precedent_eval(pidx, tr, va, w=w) for w in (0.3, 0.5, 0.6, 0.7, 0.8, 0.9, 1.0)}
    best_w = max(tune, key=lambda w: tune[w]["p_at_5_cause"] + 0.5 * tune[w]["p_at_5_escalation_agreement"])
    pidx.w = best_w
    pidx_full = fit_precedent_index(pd.concat([tr, va]), w_text=best_w)
    metrics["precedent"] = {**precedent_eval(pidx_full, pd.concat([tr, va]), te), "val_tuning": {str(k): v for k, v in tune.items()},
                            "text_only_p_at_5_cause": precedent_eval(pidx_full, pd.concat([tr, va]), te, w=1.0)["p_at_5_cause"],
                            "struct_only_p_at_5_cause": precedent_eval(pidx_full, pd.concat([tr, va]), te, w=0.0)["p_at_5_cause"],
                            "ablation_no_cause_in_struct_p_at_5_cause": _no_cause_eval(pidx_full, pd.concat([tr, va]), te),
                            "note": "cause labels are weak rule labels derived from the same text; see hand-check agreement"}
    C.log("precedent", {k: v for k, v in metrics["precedent"].items() if k != "val_tuning"})
    # serving library = all events (the index refits on everything up to now; queries only see earlier events)
    lib_idx = fit_precedent_index(ev, w_text=best_w)
    lib = ev[["event_id", "start_ts", "region", "state", "category", "cause", "first_kind", "first_kv", "mw_lost", "restore_min",
              "escalated", "text"]].copy()
    lib["first_element"] = [(json.loads(x)[0]["raw"] if isinstance(x, str) and x not in ("", "[]") else None) for x in ev["elements_json"]]
    lib["summary"] = ev["text"].str.split(r"\|\|").str[-1].str.strip().str.slice(0, 400)
    np.savez_compressed(d / "precedent_vectors.npz", text=lib_idx.text_vec(lib["text"].fillna("").tolist()), struct=lib_idx.struct_vec(ev))
    lib.drop(columns="text").to_parquet(d / "precedent_library.parquet", index=False)
    joblib.dump(lib_idx, d / "precedent_index.joblib", compress=3)

    # (b) escalation
    Xtr, vocab = esc_matrix(tr)
    Xva, _ = esc_matrix(va, vocab)
    Xte, _ = esc_matrix(te, vocab)
    cols = list(Xtr.columns)
    best = None
    for mono_on in (True, False):
        mono = [1 if (c in MONO_POS and mono_on) else 0 for c in cols]
        b = C.lgbm_classifier(Xtr, tr.escalated.astype(int).to_numpy(), ["no", "yes"], weight_power=0,
                              params={"num_leaves": 15, "learning_rate": 0.03, "min_data_in_leaf": 30, "feature_fraction": 0.8,
                                      "lambda_l2": 5.0}, rounds=1500, valid=(Xva, va.escalated.astype(int).to_numpy()), monotone=mono)
        auc = roc_auc_score(va.escalated, b.predict(Xva, num_iteration=b.best_iteration))
        C.log(f"escalation monotone={mono_on} val AUROC={auc:.4f}")
        if best is None or auc > best[0]:
            best = (auc, b, mono_on)
    _, esc, mono_on = best
    p_va = esc.predict(Xva, num_iteration=esc.best_iteration)
    iso = IsotonicRegression(out_of_bounds="clip", y_min=0.001, y_max=0.999).fit(p_va, va.escalated.astype(int))
    p_te_raw = esc.predict(Xte, num_iteration=esc.best_iteration)
    p_te = iso.predict(p_te_raw)
    em = C.binary_metrics(te.escalated.astype(int).to_numpy(), p_te)
    em["auroc_uncalibrated"] = float(roc_auc_score(te.escalated, p_te_raw))
    em["brier_uncalibrated"] = float(brier_score_loss(te.escalated, p_te_raw))
    em["val_auroc"] = float(best[0])
    em["monotone_history"] = mono_on
    # ablations (honesty): without text-derived flags; per region
    abl_cols = [c for c in cols if c not in ("radial_antecedent", "prior_outage", "pmu_fault_seen", "trigger_cause")]
    b2 = C.lgbm_classifier(Xtr[abl_cols], tr.escalated.astype(int).to_numpy(), ["no", "yes"], weight_power=0,
                           params={"num_leaves": 15, "learning_rate": 0.03, "min_data_in_leaf": 30}, rounds=1500,
                           valid=(Xva[abl_cols], va.escalated.astype(int).to_numpy()))
    em["ablation_structured_only_auroc"] = float(roc_auc_score(te.escalated, b2.predict(Xte[abl_cols], num_iteration=b2.best_iteration)))
    em["by_region_auroc"] = {r: float(roc_auc_score(te.escalated[m], p_te[m])) for r in regions()
                             if (m := (te.region == r).to_numpy()).sum() > 20 and 0 < te.escalated[m].mean() < 1}
    metrics["escalation"] = em
    C.log("escalation", {k: em[k] for k in ("auroc", "brier", "pr_auc", "ablation_structured_only_auroc")})
    esc.save_model(str(d / "escalation.txt"), num_iteration=esc.best_iteration)
    joblib.dump(iso, d / "escalation_isotonic.joblib")
    shap_esc = C.lgbm_shap(esc, Xte, ["no", "yes"])

    # MW quantiles (log1p MW lost)
    qm = {}
    for a, nm in ((0.5, "mw_q50"), (0.9, "mw_q90")):
        qb = lgb.train({"objective": "quantile", "alpha": a, "learning_rate": 0.03, "num_leaves": 15, "min_data_in_leaf": 30,
                        "verbose": -1, "seed": C.SEED, "num_threads": 4},
                       lgb.Dataset(Xtr, np.log1p(tr.mw_lost.fillna(0))), 2000,
                       valid_sets=[lgb.Dataset(Xva, np.log1p(va.mw_lost.fillna(0)))], callbacks=[lgb.early_stopping(50, verbose=False)])
        qb.save_model(str(d / f"{nm}.txt"), num_iteration=qb.best_iteration)
        pred = np.expm1(qb.predict(Xte, num_iteration=qb.best_iteration)).clip(0)
        y = te.mw_lost.fillna(0).to_numpy()
        qm[nm] = {"coverage": float((y <= pred).mean()), "pinball_log": float(np.mean(np.maximum(a * (np.log1p(y) - np.log1p(pred)),
                                                                                                (a - 1) * (np.log1p(y) - np.log1p(pred))))),
                  "median_abs_err_mw": float(np.median(np.abs(y - pred)))}
    metrics["mw_lost_quantiles"] = qm

    # (d) p_natural (density on natural train events)
    nat_fill = C.to_numeric_frame(tr, []).pipe(lambda _: None)
    Ntr = C.to_numeric_frame(tr, NAT_NUM)
    fill = Ntr.median().fillna(0).to_dict()
    fill["hist_el_days_since"] = 3650.0
    fill["hist_area_n30"] = 0.0
    iforest = IsolationForest(n_estimators=300, max_samples=512, random_state=C.SEED, n_jobs=2).fit(Ntr.fillna(fill).to_numpy())
    ref = iforest.score_samples(C.to_numeric_frame(va, NAT_NUM).fillna(fill).to_numpy())
    np.save(d / "p_natural_ref_scores.npy", ref)
    joblib.dump(iforest, d / "p_natural_iforest.joblib", compress=3)
    s_te = iforest.score_samples(C.to_numeric_frame(te, NAT_NUM).fillna(fill).to_numpy())
    pn_te = (np.searchsorted(np.sort(ref), s_te, side="right") + 1) / (len(ref) + 1)
    metrics["p_natural"] = {"auroc_vs_injected": None, "status": "pending_simulator",
                            "natural_test_events_below_tau_0.15": float((pn_te < 0.15).mean()),
                            "natural_test_events_below_tau_0.05": float((pn_te < 0.05).mean()),
                            "median_p_natural_test": float(np.median(pn_te)),
                            "note": "gate needs simulator D5/D10 injected trips (sim.truth); use evaluate_p_natural(load_from_simulator(path))"}

    # (c) recurrence panels
    subs = lake.q("SELECT id, region, state, voltage_kv FROM grid__substations WHERE region IS NOT NULL AND coalesce(voltage_kv,0) >= 66 ORDER BY id")
    deg = lake.q("SELECT s, count(*) AS degree FROM (SELECT from_substation_id s FROM grid__lines UNION ALL SELECT to_substation_id FROM grid__lines) WHERE s IS NOT NULL GROUP BY 1")
    subs = subs.merge(deg, left_on="id", right_on="s", how="left").drop(columns="s")
    subs["degree"] = subs["degree"].fillna(0)
    subs["region_code"] = subs["region"].map({r: i for i, r in enumerate(regions())}).astype(float)
    rec_metrics_all = {}
    for horizon, freq, days in (("30d", "MS", 30), ("7d", "W-MON", 7)):
        key = "month_start" if freq == "MS" else "week_start"
        trunc = "month" if freq == "MS" else "week"
        wx = lake.q(f"""SELECT state, strftime(date_trunc('{trunc}', ts AT TIME ZONE 'Asia/Kolkata'), '%Y-%m-%d') AS {key},
                               max(temperature_2m) wx_tmax, avg(temperature_2m) wx_tmean, sum(precipitation) wx_precip, max(wind_speed_10m) wx_wind_max
                        FROM weather__hourly GROUP BY ALL""")
        P = build_panel(ev, subs, freq, days, wx)
        P["ws"] = P["window_start"]
        trm = P.ws < pd.Timestamp("2024-07-01", tz="Asia/Kolkata")
        vam = (P.ws >= pd.Timestamp("2024-07-01", tz="Asia/Kolkata")) & (P.ws < pd.Timestamp("2025-07-01", tz="Asia/Kolkata"))
        tem = (P.ws >= pd.Timestamp("2025-07-01", tz="Asia/Kolkata")) & (P.ws + pd.Timedelta(days=days) <= pd.Timestamp("2026-10-01", tz="Asia/Kolkata"))
        rng = np.random.default_rng(C.SEED)
        neg_keep = 0.08 if horizon == "30d" else 0.03
        samp = trm & ((P.y == 1) | (rng.random(len(P)) < neg_keep))
        w = np.where(P.y[samp] == 1, 1.0, 1.0 / neg_keep)
        feats = [f for f in REC_FEATS if f in P.columns]
        mono = [REC_MONO.get(f, 0) for f in feats]
        import lightgbm as lgb
        dtr = lgb.Dataset(P.loc[samp, feats].astype("float32"), P.y[samp], weight=w)
        vs = vam & ((P.y == 1) | (rng.random(len(P)) < 0.2))
        dva = lgb.Dataset(P.loc[vs, feats].astype("float32"), P.y[vs], reference=dtr)
        rb = lgb.train({"objective": "binary", "learning_rate": 0.03, "num_leaves": 31, "min_data_in_leaf": 100, "feature_fraction": 0.8,
                        "bagging_fraction": 0.8, "bagging_freq": 1, "lambda_l2": 5, "monotone_constraints": mono, "verbose": -1,
                        "seed": C.SEED, "num_threads": 4}, dtr, 2000, valid_sets=[dva], callbacks=[lgb.early_stopping(60, verbose=False)])
        rb.save_model(str(d / f"recurrence_{horizon}.txt"), num_iteration=rb.best_iteration)
        pt = rb.predict(P.loc[tem, feats].astype("float32"), num_iteration=rb.best_iteration)
        rm = rec_metrics(P.y[tem].to_numpy(), pt)
        # baseline: rank by past-365-day trip count
        base = rec_metrics(P.y[tem].to_numpy(), P.loc[tem, "sub_n365"].to_numpy() + 1e-3 * P.loc[tem, "sub_n3650"].to_numpy())
        rm["baseline_count365"] = {k: base[k] for k in ("pr_auc", "top_decile_lift", "auroc")}
        rm["train_rows_sampled"] = int(samp.sum())
        rm["universe_substations"] = int(len(subs))
        rm["shap"] = C.lgbm_shap(rb, P.loc[tem, feats].astype("float32").sample(min(3000, int(tem.sum())), random_state=1), ["no", "yes"])["top"]
        rec_metrics_all[horizon] = rm
        C.log(f"recurrence {horizon}", {k: rm[k] for k in ("prevalence", "pr_auc", "top_decile_lift", "auroc")})
        # latest window scores for the watch list (the last complete window in the panel)
        last_ws = P.ws.max()
        L = P[P.ws == last_ws].copy()
        L["p"] = rb.predict(L[feats].astype("float32"), num_iteration=rb.best_iteration)
        L["substation_id"] = subs["id"].to_numpy()[L.sub_idx.to_numpy()]
        L["region"] = subs["region"].to_numpy()[L.sub_idx.to_numpy()]
        L[["substation_id", "region", "state", "voltage_kv", "p", "sub_n30", "sub_n365", "sub_days_since", "window_start"]].to_parquet(
            d / f"recurrence_{horizon}_latest.parquet", index=False)
        del P
    metrics["recurrence_30d"] = rec_metrics_all["30d"]
    metrics["recurrence_7d"] = rec_metrics_all["7d"]

    feats_json = {"version": spec.version, "escalation": {"features": cols, "vocab": vocab, "monotone_positive": sorted(MONO_POS) if mono_on else []},
                  "p_natural": {"features": NAT_NUM, "fill": fill}, "recurrence": {"features": [f for f in REC_FEATS], "monotone": REC_MONO},
                  "precedent": {"w_text": best_w, "tfidf": "char_wb 3-5, min_df 3, max 40k, sublinear", "svd_components": 192},
                  "splits": spec.split_note, "trigger_cause_excludes": sorted(TRIGGER_EXCLUDE), "region_order": regions()}
    A.write_json(d / "features.json", feats_json)
    A.write_json(d / "shap_summary.json", {"escalation": shap_esc, "recurrence_30d_top": rec_metrics_all["30d"]["shap"],
                                           "recurrence_7d_top": rec_metrics_all["7d"]["shap"]})
    export_qdrant_points(d, lib, lib_idx)
    headline = {"precedent_p_at_5": metrics["precedent"]["p_at_5_cause"], "escalation_auroc": em["auroc"], "escalation_brier": em["brier"],
                "recurrence_30d_pr_auc": rec_metrics_all["30d"]["pr_auc"], "recurrence_30d_prevalence": rec_metrics_all["30d"]["prevalence"],
                "recurrence_30d_lift": rec_metrics_all["30d"]["top_decile_lift"], "p_natural": "pending_simulator"}
    return C.finish(spec, metrics, d, headline=headline, status="trained",
                    notes="p_natural gate pending simulator injections (D5/D10); other three heads evaluated on the real time split")


def export_qdrant_points(d: Path, lib: pd.DataFrame, idx: PrecedentIndex) -> None:
    """JSONL points for the Qdrant `grid_events` collection (vector = LSA text embedding, payload = event facts)."""
    V = idx.text_vec(lib["text"].fillna("").tolist())
    with open(d / "qdrant_grid_events.jsonl", "w", encoding="utf-8") as f:
        for i, r in enumerate(lib.itertuples(index=False)):
            f.write(json.dumps({"id": r.event_id, "vector": [round(float(x), 5) for x in V[i]],
                                "payload": {"start_ts": str(r.start_ts), "region": r.region, "state": r.state, "category": r.category,
                                            "cause": r.cause, "mw_lost": None if pd.isna(r.mw_lost) else float(r.mw_lost)}}) + "\n")


# ------------------------------------------------------------------------------------------------ simulator hooks
def load_from_simulator(path: str | Path) -> pd.DataFrame:
    """Injected (cyber-induced) trips from the simulator (D5/D10 timing), as rows with the ml__grid_events columns
    needed by M34Predictor.p_natural (start_ts, first_kind, first_kv, n_elements, n_circuits, wx_*, hist_*).
    Accepts .parquet or .jsonl; rows must carry `sim_truth=True`."""
    p = Path(path)
    df = pd.read_parquet(p) if p.suffix == ".parquet" else pd.read_json(p, lines=True)
    if "start_ts" in df:
        df["start_ts"] = pd.to_datetime(df["start_ts"], utc=True)
        ist = df["start_ts"].dt.tz_convert("Asia/Kolkata")
        df["hour_ist"], df["month"], df["weekday"] = ist.dt.hour, ist.dt.month, ist.dt.day_of_week
    return df


def evaluate_p_natural(injected: pd.DataFrame, version: str = "1") -> dict:
    """Gate 4: AUROC of (1 - p_natural) separating injected trips from the real natural test events; updates metrics."""
    from sklearn.metrics import roc_auc_score
    from .. import serve
    pred: M34Predictor = serve.load("M34")
    te = add_derived(lake.q(f"SELECT * FROM {VIEW} WHERE split_m34 = 'test'"))
    pn = np.concatenate([pred.p_natural(te), pred.p_natural(injected)])
    y = np.r_[np.zeros(len(te)), np.ones(len(injected))]
    auc = float(roc_auc_score(y, 1 - pn))
    d = A.ARTEFACTS / "M34" / version
    m = A.read_json(d / "metrics.json")
    m["p_natural"].update({"auroc_vs_injected": auc, "status": "evaluated_on_simulator", "n_injected": int(len(injected))})
    m.pop("gates", None)
    m.pop("gate_pass", None)
    C.finish(SPEC, m, d)
    return {"auroc_vs_injected": auc}
PREDICTOR = M34Predictor
