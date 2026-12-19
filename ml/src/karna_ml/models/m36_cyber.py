"""M36 unified cyber-attack model ("Karna Cyber Brain").

Layers
  experts   M1 M2 M3 M3c M4 M5 M6 M7 M8 M9 M18 M19 M21 M24 M25 M26 M27 M28 (own data, own gates), canonical output
  M36-U     universal flow LightGBM on ml/features/common_flow.yaml (+ availability mask), dataset-balanced sampling,
            source id withheld; leave-one-dataset-out (LODO) table
  M36-F     calibrated stacking over expert canonical vector + M36-U vector + surface context, trained on the experts'
            TEST predictions and evaluated on the REPLAY split (never seen by experts or fusion)
  novelty   per-surface normal-only IsolationForest on the common flow features + expert/M36-U disagreement +
            low fused confidence; withheld-family test (ransomware removed from M36-U training)
"""
from __future__ import annotations

import json
import math
from functools import lru_cache
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import yaml

from .. import artefacts as A
from .. import core as C
from .. import lake
from ..paths import FEATURES
from ..tabular import CANONICAL

G = C.Gate
M = "karna_ml.models.m36_cyber"
K = len(CANONICAL)

# surface -> how to score a row of that dataset with its expert (and where its labelled data lives)
SURFACES: dict[str, dict] = {
    "iec104_cic": {"view": "ml__ics_iec104__iec104_cic_15s", "expert": ("M1", "iec104_cic"), "flow": "iec104_cic", "ts": "ts"},
    "iec104_apdu": {"view": "ml__ics_iec104__iec104_apdu_15s", "expert": ("M1", "iec104_apdu")},
    "dnp3_cic": {"view": "ml__ics_dnp3__dnp3_cic_120s", "expert": ("M2", "dnp3"), "flow": "dnp3_cic", "ts": "ts"},
    "msu": {"view": "ml__ics_msu__msu_power_system", "expert": ("M4", "msu")},
    "edge_iiot": {"view": "ml__iot_edge__edge_iiotset_ml", "expert": ("M3", "edge_iiot"), "flow": "edge_iiot"},
    "ton_iot": {"view": "ml__iot_ton__ton_iot_network", "expert": ("M3", "ton_iot"), "flow": "ton_iot"},
    "x_iiotid": {"view": "ml__iot_xiiotid__x_iiotid", "expert": ("M3", "x_iiotid"), "flow": "x_iiotid", "ts": "ts"},
    "wustl_iiot": {"view": "ml__iot_wustl__wustl_iiot_2021", "expert": ("M3", "wustl_iiot"), "flow": "wustl_iiot", "ts": "ts"},
    "ciciot2023": {"view": "ml__iot_ciciot2023__ciciot2023_partial", "expert": ("M3", "ciciot2023"), "flow": "ciciot2023"},
    "iot23": {"view": "ml__iot_iot23__iot23_conn", "expert": ("M3", "iot23"), "flow": "iot23", "ts": "ts"},
    "mqttset": {"view": "ml__iot_mqtt__mqttset_reduced", "expert": ("M3", "mqttset"), "flow": "mqttset"},
    "nbaiot": {"view": "ml__iot_nbaiot__nbaiot_device2", "expert": ("M3", "nbaiot")},
    "diad": {"view": "ml__iot_diad__cic_iot_diad2024_sample", "expert": None, "flow": "diad", "ts": "ts"},
    "wustl_ehms": {"view": "ml__iomt_wustl_ehms__wustl_ehms_2020", "expert": ("M5", "wustl_ehms"), "flow": "wustl_ehms"},
    "ecu_ioht": {"view": "ml__iomt_ecu_ioht__ecu_ioht", "expert": ("M5", "ecu_ioht"), "flow": "ecu_ioht"},
    "nidd_5g": {"view": "ml__telecom_5g__nidd_5g", "expert": ("M6", "nidd_5g"), "flow": "nidd_5g"},
    "ciciov_windows": {"view": "ml__can_ciciov__ciciov2024_windows", "expert": ("M7", "ciciov_windows")},
    "csic2010": {"view": "ml__m25_http__csic2010", "expert": ("M25", "csic2010")},
    "cicids2017_web": {"view": "ml__m25_http__cicids2017_web", "expert": ("M25", "cicids2017_web"), "flow": "cicids2017_web"},
    "cicddos2019": {"view": "ml__m26_ddos__cicddos2019", "expert": ("M26", "cicddos2019"), "flow": "cicddos2019", "attack_default": "dos_ddos"},
    "urls": {"view": "ml__m27_url__urls_unified", "expert": ("M27", "urls")},
    "veremi": {"view": "tmp_veremi", "expert": ("M19", "veremi"), "setup": "veremi"},
    "car_hacking": {"view": "tmp_car_hacking", "expert": ("M7", "car_hacking"), "setup": "car"},
    "beth": {"view": "ml__cloud_beth__beth_process", "expert": ("M9", None), "anomaly_class": "malware_backdoor_c2", "derive": "beth"},
    "nbaiot_baseline": {"view": "ml__iot_nbaiot__nbaiot_device2", "expert": ("M3c", None), "anomaly_class": "botnet", "suite": False},
    "batadal": {"view": "ml__m8_batadal__batadal", "expert": ("M8", None), "anomaly_class": "tamper_fdi", "series": True, "suite": False},
    "hai": {"view": "ml__m21_water_process__hai_2305", "expert": ("M21", "hai"), "anomaly_class": "tamper_fdi", "series": True},
    "swat": {"view": "ml__m21_water_process__swat", "expert": ("M21", "swat"), "anomaly_class": "tamper_fdi", "series": True},
    "wadi": {"view": "ml__m21_water_process__wadi", "expert": ("M21", "wadi"), "anomaly_class": "tamper_fdi", "series": True},
    "sgcc": {"view": "tmp_sgcc", "expert": ("M18", "sgcc"), "setup": "sgcc"},
    "lcl_patterns": {"view": "ml__m18_theft__lcl_synthetic", "expert": ("M18", "lcl_patterns")},
    "dlms": {"view": "ml__m24_dlms_session__dlms_pcaps", "expert": ("M24", None), "anomaly_class": "protocol_abuse", "suite": False},
    "cloudtrail": {"view": None, "expert": ("M28", None), "anomaly_class": "malware_backdoor_c2", "suite": False},
}
ALIASES = {"iec104": "iec104_cic", "dnp3": "dnp3_cic", "pmu": "msu", "iot": "ton_iot", "iiot": "x_iiotid", "mqtt": "mqttset",
           "iomt": "wustl_ehms", "telecom": "nidd_5g", "can": "ciciov_windows", "v2x": "veremi", "http": "csic2010",
           "http_flow": "cicids2017_web", "ddos": "cicddos2019", "url": "urls", "host": "beth", "water": "batadal",
           "water_process": "hai", "ami_meter": "sgcc", "dlms": "dlms", "cloud_api": "cloudtrail", "device_baseline": "nbaiot_baseline"}
SURFACE_LIST = sorted(SURFACES)
NOV_FEATS = None  # set after flow_schema is readable (features + derived + availability mask)
WATER_MAP = {"attack": "tamper_fdi", "theft": "tamper_fdi", "anomalous_web": "injection_command", "leak": "other_attack"}


@lru_cache(maxsize=1)
def flow_schema() -> dict:
    return yaml.safe_load((FEATURES / "common_flow.yaml").read_text(encoding="utf-8"))


def _expr(v: str, sch: dict) -> str:
    v = str(v)
    if v.startswith("port:"):
        return sch["port_class_sql"].format(p=f'TRY_CAST("{v[5:]}" AS DOUBLE)')
    if v.startswith("proto:"):
        return sch["proto_sql"].format(p=f'"{v[6:]}"')
    if v.startswith("service:"):
        return sch["service_sql"].format(s=f'CAST("{v[8:]}" AS VARCHAR)')
    return v


def flow_select(key: str, extra: str = "label, split, row_hash") -> str:
    sch = flow_schema()
    ds = sch["datasets"][key]
    cols = [f"CAST(({_expr(ds['map'][f], sch)}) AS DOUBLE) AS {f}" if f in ds["map"] else f"CAST(NULL AS DOUBLE) AS {f}"
            for f in sch["features"]]
    return f"(SELECT {', '.join(cols)}{', ' + extra if extra else ''} FROM {ds['view']})"


def flow_derive(df: pd.DataFrame) -> pd.DataFrame:
    """Derived features + availability mask (always computed the same way at train and serve time)."""
    sch = flow_schema()
    X = pd.DataFrame({f: pd.to_numeric(df[f], errors="coerce") if f in df else np.nan for f in sch["features"]}, index=df.index).astype("float64")
    X = X.replace([np.inf, -np.inf], np.nan)
    X["tot_pkts"] = X["fwd_pkts"].fillna(0) + X["bwd_pkts"].fillna(0)
    X.loc[X[["fwd_pkts", "bwd_pkts"]].isna().all(1), "tot_pkts"] = np.nan
    X["tot_bytes"] = X["fwd_bytes"].fillna(0) + X["bwd_bytes"].fillna(0)
    X.loc[X[["fwd_bytes", "bwd_bytes"]].isna().all(1), "tot_bytes"] = np.nan
    X["bytes_per_pkt"] = X["tot_bytes"] / X["tot_pkts"].replace(0, np.nan)
    X["fwd_pkt_share"] = X["fwd_pkts"] / X["tot_pkts"].replace(0, np.nan)
    X["fwd_byte_share"] = X["fwd_bytes"] / X["tot_bytes"].replace(0, np.nan)
    for g, fs in sch["groups"].items():
        X[f"avail_{g}"] = X[fs].notna().any(axis=1).astype("float64")
    X["n_available"] = X[sch["features"]].notna().sum(1).astype("float64")
    return X.astype("float32")


def flow_rows(key: str, split: str, cap: int, seed: int = C.SEED, where: str = "") -> pd.DataFrame:
    df = C.load_split(flow_select(key), flow_schema()["features"] + ["label", "row_hash"], split, cap=cap, stratify="label",
                      seed=seed, where=where)
    df["label"] = df["label"].map(lambda x: x if x in CANONICAL else WATER_MAP.get(x, "other_attack"))
    df["dataset"] = key
    return df


def _nov_feats() -> list[str]:
    sch = flow_schema()
    return sch["features"] + sch["derived"] + [f"avail_{g}" for g in sch["groups"]] + ["n_available"]


# ------------------------------------------------------------------------------------------------ M36-U
RANK_FEATS = ["duration_s", "fwd_pkts", "bwd_pkts", "fwd_bytes", "bwd_bytes", "pkts_per_s", "bytes_per_s", "pkt_len_mean",
              "pkt_len_std", "iat_mean_s", "iat_std_s", "tot_pkts", "tot_bytes", "bytes_per_pkt", "fwd_pkt_share", "fwd_byte_share"]
_QT: dict[str, dict] = {}


def qtable(key: str) -> dict:
    """Label-free per-dataset quantile table (101 points per feature) from the dataset's TRAIN split. Used to add
    within-dataset rank features so the model reasons about 'unusually high rate for this network' rather than
    absolute scales that differ between testbeds. For a new site, the table is built from its own baseline traffic."""
    if key not in _QT:
        df = C.load_split(flow_select(key), flow_schema()["features"] + ["row_hash"], "train", cap=20_000, stratify=None)
        X = flow_derive(df)
        _QT[key] = {f: np.nanquantile(X[f].to_numpy(float), np.linspace(0, 1, 101)).tolist() if X[f].notna().any() else None
                    for f in RANK_FEATS}
    return _QT[key]


def with_ranks(X: pd.DataFrame, qt: dict | None) -> pd.DataFrame:
    X = X.copy()
    for f in RANK_FEATS:
        q = None if qt is None else qt.get(f)
        if q is None or not np.isfinite(q).all():
            X[f"r_{f}"] = np.float32(np.nan)
            continue
        v = X[f].to_numpy(float)
        r = np.searchsorted(np.asarray(q), v, side="right") / 101.0
        X[f"r_{f}"] = np.where(np.isnan(v), np.nan, r).astype("float32")
    return X


def u_matrix(df: pd.DataFrame, key: str | None) -> pd.DataFrame:
    """Common flow features + availability mask + within-dataset ranks (the full M36-U input)."""
    parts = []
    if "dataset" in df and key is None:
        for k, g in df.groupby("dataset", sort=False):
            parts.append(with_ranks(flow_derive(g), qtable(k)))
        return pd.concat(parts).loc[df.index]
    return with_ranks(flow_derive(df), qtable(key) if key else None)


def train_universal(keys: list[str], cap_train: int, exclude_classes: tuple = (), rounds: int = 800, seed: int = C.SEED):
    parts = [flow_rows(k, "train", cap_train, seed) for k in keys]
    tr = pd.concat(parts, ignore_index=True)
    if exclude_classes:
        tr = tr[~tr.label.isin(exclude_classes)].reset_index(drop=True)
    # dataset balance: each dataset contributes equal total weight; within a dataset sqrt class balance
    w = np.ones(len(tr))
    for k, g in tr.groupby("dataset"):
        cw = C.class_weights(g.label.to_numpy(), 0.5)
        w[g.index] = cw / cw.sum() * (len(tr) / tr.dataset.nunique())
    X = u_matrix(tr, None)
    classes = [c for c in CANONICAL if c in set(tr.label)]
    import lightgbm as lgb
    y = np.searchsorted(np.array(classes), tr.label.to_numpy()) if False else np.array([classes.index(c) for c in tr.label])
    hm = C.holdout_mask(len(X), 0.1, seed)
    p = {"objective": "multiclass", "num_class": len(classes), "learning_rate": 0.08, "num_leaves": 127, "min_data_in_leaf": 40,
         "feature_fraction": 0.9, "bagging_fraction": 0.85, "bagging_freq": 1, "lambda_l2": 1.0, "verbose": -1, "seed": seed,
         "num_threads": 4, "deterministic": True, "force_row_wise": True}
    b = lgb.train(p, lgb.Dataset(X[~hm], y[~hm], weight=w[~hm]), rounds,
                  valid_sets=[lgb.Dataset(X[hm], y[hm], weight=w[hm])], callbacks=[lgb.early_stopping(40, verbose=False)])
    return b, classes, list(X.columns)


def u_proba(b, classes: list[str], X: pd.DataFrame) -> np.ndarray:
    """M36-U probabilities embedded in the full canonical vector (absent classes = 0)."""
    p = b.predict(X, num_iteration=b.best_iteration or None)
    out = np.zeros((len(X), K))
    for j, c in enumerate(classes):
        out[:, CANONICAL.index(c)] = p[:, j]
    return out


# ------------------------------------------------------------------------------------------------ experts
class ExpertBank:
    """Lazy loader for the expert predictors; returns canonical vectors + fine labels for a surface."""

    def __init__(self):
        self._p = {}
        self._beth_freq = None

    def pred(self, name):
        if name not in self._p:
            from .. import serve
            self._p[name] = serve.load(name)
        return self._p[name]

    def canonical(self, surface: str, df: pd.DataFrame) -> tuple[np.ndarray, list[str | None], list[float]]:
        s = SURFACES[surface]
        if not s.get("expert"):
            return np.full((len(df), K), np.nan), [None] * len(df), [np.nan] * len(df)
        name, src = s["expert"]
        pr = self.pred(name)
        out = np.zeros((len(df), K))
        if name in ("M21",):
            p = pr.predict_proba(df, src)[:, 1]
            fine = [("attack" if x > 0.5 else "normal") for x in p]
        elif name == "M24":
            v = pr.predict_proba(df)["policy_violation"].to_numpy()
            p = v
            fine = [("policy_violation" if x else "ok") for x in v]
        elif src is None:
            d = df
            if s.get("derive") == "beth":
                from .anomaly import beth_features
                if self._beth_freq is None:
                    self._beth_freq = joblib.load(pr.dir / "rarity.joblib")
                d = beth_features(df, self._beth_freq)
            p = pr.predict_proba(d)[:, 1]
            fine = [("anomalous" if x > 0.5 else "normal") for x in p]
        else:
            cp = pr.canonical_proba(df, src)
            fp = pr.predict_proba(df, src)
            out[:] = cp[CANONICAL].to_numpy()
            fine = list(fp.columns[fp.to_numpy().argmax(1)])
            return out, fine, list(fp.to_numpy().max(1))
        out[:, CANONICAL.index("normal")] = 1 - p
        out[:, CANONICAL.index(s["anomaly_class"])] = p
        return out, fine, list(np.maximum(p, 1 - p))


def fusion_features(E: np.ndarray, U: np.ndarray, surface: list[str]) -> pd.DataFrame:
    F = pd.DataFrame(E, columns=[f"e_{c}" for c in CANONICAL])
    for j, c in enumerate(CANONICAL):
        F[f"u_{c}"] = U[:, j]
    Ef = np.nan_to_num(E, nan=0)
    F["e_max"] = Ef.max(1)
    F["e_entropy"] = -(np.clip(Ef, 1e-9, 1) * np.log(np.clip(Ef, 1e-9, 1))).sum(1)
    F["u_max"] = U.max(1)
    F["agree"] = np.where(np.isnan(U[:, 0]) | np.isnan(E[:, 0]), np.nan, (Ef.argmax(1) == np.nan_to_num(U).argmax(1)).astype(float))
    F["has_expert"] = (~np.isnan(E[:, 0])).astype(float)
    F["has_flow"] = (~np.isnan(U[:, 0])).astype(float)
    F["surface"] = [SURFACE_LIST.index(s) if s in SURFACE_LIST else -1 for s in surface]
    return F


# ------------------------------------------------------------------------------------------------ suite loading
def _setup(surface: str):
    from . import experts as X
    from .grid_models import SGCC_SQL
    from ..tabular import Source, ensure_setup
    st = SURFACES[surface].get("setup")
    if st == "veremi":
        ensure_setup(Source("veremi", "tmp_veremi", setup_sql=X.VEREMI_SQL))
    elif st == "car":
        ensure_setup(Source("car_hacking", "tmp_car_hacking", setup_sql=X.CAN_SQL))
    elif st == "sgcc":
        ensure_setup(Source("sgcc", "tmp_sgcc", setup_sql=SGCC_SQL))


def surface_rows(surface: str, split: str, cap: int, seed: int = C.SEED) -> pd.DataFrame:
    s = SURFACES[surface]
    _setup(surface)
    cols = [c for c, _ in lake.columns(s["view"])]
    if s.get("series"):
        df = lake.q(f"SELECT * FROM {s['view']} WHERE split = '{split}' ORDER BY ts")
        return df
    df = C.load_split(s["view"], cols, split, cap=cap, stratify="label", seed=seed)
    return df


def canonical_label(surface: str, labels: pd.Series, bank: ExpertBank) -> np.ndarray:
    s = SURFACES[surface]
    c2c = {}
    if s.get("expert") and s["expert"][1] and hasattr(bank.pred(s["expert"][0]), "sources"):
        pr = bank.pred(s["expert"][0])
        meta = pr.sources[s["expert"][1]].meta
        if meta["target"] == "label":
            c2c = meta["class_to_canonical"]
    dflt = s.get("attack_default", "other_attack")
    return np.array([x if x in CANONICAL else c2c.get(x, WATER_MAP.get(x, dflt)) for x in labels.astype(str)])


# ------------------------------------------------------------------------------------------------ train
FLOW_KEYS = list(flow_schema()["datasets"]) if (FEATURES / "common_flow.yaml").exists() else []
NOV_FEATS = _nov_feats() if FLOW_KEYS else []

SPEC = C.ModelSpec(
    name="M36", title="Unified cyber-attack model (Karna Cyber Brain)", module=M,
    datasets=sorted({s["view"] for s in SURFACES.values() if s.get("view") and not s["view"].startswith("tmp_")} |
                    {"ml__m7_can_ids__car_hacking", "ml__m19_v2x_misbehaviour__veremi_ext", "ml__ami_theft_sgcc__daily_kwh",
                     "ml__ami_theft_sgcc__consumers", "muni__cloudtrail_flaws", "muni__cloudtrail_invictus", "cyber__attack_ics_revoked_map",
                     "cyber__attack_ics_technique"}),
    gates=[G("universal.in_distribution.macro_f1", ">=", 0.90, "M36-U canonical macro-F1 (test)"),
           G("universal.lodo.mean_auroc", ">=", 0.85, "LODO mean attack-vs-normal AUROC"),
           G("fusion.replay.macro_f1", ">=", 0.93, "M36-F macro-F1 on the replay suite"),
           G("fusion.replay.normal_recall", ">=", 0.99, "M36-F normal recall on the replay suite"),
           G("fusion.replay.ece", "<=", 0.05, "expected calibration error"),
           G("novelty.withheld_detection", ">=", 0.80, "withheld family (ransomware) detection"),
           G("novelty.fp_per_day", "<=", 2.0, "novel-alert false positives per day on normal replay")],
    provenance="replayed", algorithm="experts + universal flow LightGBM + calibrated LightGBM stacking + IsolationForest novelty",
    split_note="per-dataset capture/time splits; experts trained on train, fusion on experts' test predictions, evaluated on replay")


def train(spec: C.ModelSpec = SPEC) -> dict:
    import lightgbm as lgb
    from sklearn.ensemble import IsolationForest
    from sklearn.metrics import roc_auc_score
    d = A.model_dir(spec.name, spec.version)
    metrics: dict = {}
    keys = FLOW_KEYS

    # ---- M36-U in-distribution
    C.log("M36-U: training on", len(keys), "flow datasets")
    ub, ucls, ufeat = train_universal(keys, cap_train=40_000)
    ub.save_model(str(d / "universal.txt"), num_iteration=ub.best_iteration)
    te = pd.concat([flow_rows(k, "test", 15_000) for k in keys], ignore_index=True)
    Xte = u_matrix(te, None)
    P = u_proba(ub, ucls, Xte)
    present = [c for c in CANONICAL if c in set(te.label)]
    idm = C.multiclass_metrics(te.label.to_numpy(), P[:, [CANONICAL.index(c) for c in present]] /
                               np.maximum(P[:, [CANONICAL.index(c) for c in present]].sum(1, keepdims=True), 1e-9), present)
    per_ds = {}
    for k, g in te.groupby("dataset"):
        pk = P[g.index]
        y_att = (g.label != "normal").astype(int).to_numpy()
        per_ds[k] = {"n": int(len(g)), "accuracy": float((np.array(CANONICAL)[pk.argmax(1)] == g.label.to_numpy()).mean()),
                     "attack_auroc": float(roc_auc_score(y_att, 1 - pk[:, 0])) if 0 < y_att.mean() < 1 else None}
    metrics["universal"] = {"in_distribution": {k: idm[k] for k in ("macro_f1", "accuracy", "per_class", "normal_recall", "binary_attack_f1",
                                                                    "binary_attack_auroc", "ece")}, "per_dataset": per_ds,
                            "classes": ucls, "features": ufeat, "train_cap_per_dataset": 40_000}
    C.log("M36-U in-dist macro-F1", round(idm["macro_f1"], 4))
    shap_u = C.lgbm_shap(ub, Xte, ucls)

    # ---- LODO
    lodo = {}
    import os
    for k in ([] if os.environ.get("KARNA_M36_SKIP_LODO") else keys):
        rest = [x for x in keys if x != k]
        b, cls, _ = train_universal(rest, cap_train=20_000, rounds=300)
        g = te[te.dataset == k]
        pk = u_proba(b, cls, u_matrix(g, None))
        y_att = (g.label != "normal").astype(int).to_numpy()
        if 0 < y_att.mean() < 1:
            lodo[k] = {"auroc": float(roc_auc_score(y_att, 1 - pk[:, 0])), "n": int(len(g)),
                       "attack_recall_at_0.5": float(((1 - pk[:, 0]) > 0.5)[y_att == 1].mean()),
                       "normal_recall_at_0.5": float(((1 - pk[:, 0]) <= 0.5)[y_att == 0].mean())}
        else:
            lodo[k] = {"auroc": None, "n": int(len(g)), "note": "held-out test has a single class"}
        C.log(f"  LODO {k}: {lodo[k].get('auroc')}")
    vals = [v["auroc"] for v in lodo.values() if v["auroc"] is not None]
    metrics["universal"]["lodo"] = {"mean_auroc": float(np.mean(vals)) if vals else None,
                                    "median_auroc": float(np.median(vals)) if vals else None, "per_dataset": lodo}

    # ---- novelty: per-surface normal-only IsolationForest on the common flow features
    nov = {}
    ref = {}
    for k in keys:
        n = flow_rows(k, "train", 20_000, where="label = 'normal'")
        if len(n) < 200:
            continue
        Xn = flow_derive(n)[NOV_FEATS].fillna(-1).to_numpy()
        ifo = IsolationForest(n_estimators=100, max_samples=512, random_state=C.SEED, n_jobs=4).fit(Xn)
        nov[k] = ifo
        ref[k] = np.sort(-ifo.score_samples(Xn))
    joblib.dump({"iforest": nov, "ref": {k: v[:: max(1, len(v) // 2000)] for k, v in ref.items()}}, d / "novelty.joblib", compress=3)

    def nov_pct(k, X):
        if k not in nov:
            return np.full(len(X), np.nan)
        s = -nov[k].score_samples(X.fillna(-1).to_numpy())
        r = ref[k]
        return np.searchsorted(r, s, side="right") / len(r)

    # ---- withheld family (ransomware) test
    b_w, cls_w, _ = train_universal(keys, cap_train=25_000, exclude_classes=("ransomware",), rounds=400)
    rans = te[te.label == "ransomware"]
    Xr = u_matrix(rans, None)
    pr_ = u_proba(b_w, cls_w, Xr)
    nov_r = pd.Series(np.nan, index=rans.index)
    for k_, g_ in rans.groupby("dataset"):
        nov_r.loc[g_.index] = nov_pct(k_, Xr.loc[g_.index, NOV_FEATS])
    nov_r = nov_r.to_numpy()
    att_r = (1 - pr_[:, 0]) > 0.5

    # ---- fusion training data: experts' TEST predictions; evaluation on REPLAY
    bank = ExpertBank()

    def assemble(split: str, cap: int):
        rows = []
        for sname, s in SURFACES.items():
            if s.get("suite") is False or not s.get("view"):
                continue
            try:
                df = surface_rows(sname, split, cap)
            except Exception as e:
                C.log(f"  suite {sname} {split}: skipped ({e})")
                continue
            if df.empty or "label" not in df:
                continue
            df = df[df["label"].notna()].reset_index(drop=True)
            E, fine, _ = bank.canonical(sname, df)
            y = canonical_label(sname, df["label"], bank)
            if s.get("series"):        # sample after scoring in time order (rolling windows need contiguity)
                idx = C._quota({c: int((y == c).sum()) for c in set(y)}, cap)
                pick = np.concatenate([np.random.default_rng(1).choice(np.where(y == c)[0], n, replace=False) for c, n in idx.items()])
                df, E, y = df.iloc[pick].reset_index(drop=True), E[pick], y[pick]
                fine = [fine[i] for i in pick]
            if s.get("flow"):
                fl = C.load_split(flow_select(s["flow"], extra="split, row_hash"), flow_schema()["features"] + ["row_hash"], split, cap=None,
                                  stratify=None, where=f"row_hash IN ({','.join(repr(h) for h in df.row_hash.astype(str))})") \
                    if "row_hash" in df else None
                U = np.full((len(df), K), np.nan)
                Nv = np.full(len(df), np.nan)
                if fl is not None and len(fl):
                    fl = fl.drop_duplicates("row_hash").set_index("row_hash").reindex(df.row_hash.astype(str))
                    Xf = u_matrix(fl.reset_index(drop=True), s["flow"])
                    U = u_proba(ub, ucls, Xf)
                    Nv = nov_pct(s["flow"], Xf[NOV_FEATS])
            else:
                U = np.full((len(df), K), np.nan)
                Nv = np.full(len(df), np.nan)
            ts = pd.to_datetime(df[s["ts"]], utc=True) if s.get("ts") and s["ts"] in df else pd.Series(pd.NaT, index=df.index)
            rows.append(pd.DataFrame({"surface_name": sname, "y": y, "fine": fine, "nov_if": Nv, "ts": ts.to_numpy()}).join(
                fusion_features(E, U, [sname] * len(df))))
            C.log(f"  suite {sname} {split}: {len(df)} rows")
        return pd.concat(rows, ignore_index=True)

    ftr = assemble("test", 4000)
    frp = assemble("replay", 3000)
    fcols = [c for c in ftr.columns if c.startswith(("e_", "u_")) or c in ("agree", "has_expert", "has_flow", "surface")]
    fcls = [c for c in CANONICAL if c in set(ftr.y)]
    yi = np.array([fcls.index(c) for c in ftr.y])
    hm = C.holdout_mask(len(ftr), 0.2)
    w = C.class_weights(ftr.y.to_numpy(), 0.5)
    fb = lgb.train({"objective": "multiclass", "num_class": len(fcls), "learning_rate": 0.05, "num_leaves": 31, "min_data_in_leaf": 30,
                    "feature_fraction": 0.9, "lambda_l2": 2.0, "verbose": -1, "seed": C.SEED, "num_threads": 4},
                   lgb.Dataset(ftr.loc[~hm, fcols], yi[~hm], weight=w[~hm], categorical_feature=["surface"]), 1500,
                   valid_sets=[lgb.Dataset(ftr.loc[hm, fcols], yi[hm], categorical_feature=["surface"])],
                   callbacks=[lgb.early_stopping(60, verbose=False)])
    # temperature scaling on the held-out 20% (calibration)
    logit = np.log(np.clip(fb.predict(ftr.loc[hm, fcols], num_iteration=fb.best_iteration), 1e-9, 1))
    best_T, best_nll = 1.0, np.inf
    for T in np.linspace(0.5, 3.0, 26):
        z = logit / T
        p = np.exp(z - z.max(1, keepdims=True))
        p /= p.sum(1, keepdims=True)
        nll = -np.log(np.clip(p[np.arange(len(p)), yi[hm]], 1e-12, 1)).mean()
        if nll < best_nll:
            best_T, best_nll = float(T), nll

    def fuse(F):
        z = np.log(np.clip(fb.predict(F[fcols], num_iteration=fb.best_iteration), 1e-9, 1)) / best_T
        p = np.exp(z - z.max(1, keepdims=True))
        return p / p.sum(1, keepdims=True)
    Prp = fuse(frp)
    keep = frp.y.isin(fcls).to_numpy()
    fm = C.multiclass_metrics(frp.y[keep].to_numpy(), Prp[keep], fcls)
    per_surface = {s: {"n": int(len(g)), "accuracy": float((np.array(fcls)[Prp[g.index].argmax(1)] == g.y.to_numpy()).mean())}
                   for s, g in frp.groupby("surface_name")}
    # expert-only baseline on the same replay rows
    Eb = frp[[f"e_{c}" for c in CANONICAL]].to_numpy()
    eb_pred = np.array(CANONICAL)[np.nan_to_num(Eb, nan=0).argmax(1)]
    from sklearn.metrics import f1_score
    metrics["fusion"] = {"replay": {k: fm[k] for k in ("macro_f1", "accuracy", "normal_recall", "binary_attack_f1", "ece", "per_class", "n_test")},
                         "per_surface": per_surface, "temperature": best_T, "classes": fcls,
                         "expert_only_macro_f1_same_rows": float(f1_score(frp.y, eb_pred, labels=fcls, average="macro", zero_division=0)),
                         "train_rows": int(len(ftr)), "replay_rows": int(len(frp)), "surfaces": sorted(frp.surface_name.unique())}
    C.log("M36-F replay macro-F1", round(fm["macro_f1"], 4), "normal recall", round(fm["normal_recall"], 4), "ece", round(fm["ece"], 4))

    # ---- novelty score + thresholds (fixed on the fusion TEST set normal rows) and replay FP
    def novelty(F, nov_if, P):
        dis = 1 - np.nan_to_num(F["agree"].to_numpy(), nan=1.0)
        low = 1 - P.max(1)
        nv = np.nan_to_num(nov_if, nan=0.5)
        return 0.6 * nv + 0.2 * dis + 0.2 * low
    Ptr = fuse(ftr)
    ntr = novelty(ftr, ftr.nov_if.to_numpy(), Ptr)
    tau = float(np.quantile(ntr[(ftr.y == "normal").to_numpy() & ftr.nov_if.notna().to_numpy()], 0.999))
    nrp = novelty(frp, frp.nov_if.to_numpy(), Prp)
    novel_flag = (nrp > tau) & (np.array(fcls)[Prp.argmax(1)] == "normal")
    nm = (frp.y == "normal").to_numpy() & frp.nov_if.notna().to_numpy()
    fp_rows = int(novel_flag[nm].sum())
    tsn = pd.to_datetime(frp.loc[nm, "ts"], utc=True).dropna()
    span_days = max((tsn.max() - tsn.min()).total_seconds() / 86400, 1e-9) if len(tsn) > 1 else None
    fp_ts = int(novel_flag[nm & frp.ts.notna().to_numpy()].sum())
    # withheld ransomware: detected if M36-U' calls it an attack OR the novelty score is above tau
    rans_nov = 0.6 * nov_pct_safe(nov_r) + 0.2 * (1 - pr_.max(1)) if len(rans) else np.array([])   # no expert vote -> no disagreement credit
    det = (att_r | (rans_nov > tau)) if len(rans) else np.array([])
    metrics["novelty"] = {"tau": tau, "withheld_family": "ransomware (removed from M36-U training)", "withheld_n": int(len(rans)),
                          "withheld_detection": float(det.mean()) if len(det) else None,
                          "withheld_detected_as_attack_by_u": float(att_r.mean()) if len(rans) else None,
                          "withheld_flagged_novel": float((rans_nov > tau).mean()) if len(rans) else None,
                          "normal_replay_rows": int(nm.sum()), "novel_alerts_on_normal_replay": fp_rows,
                          "novel_alert_rate_per_10k_normal_flows": 1e4 * fp_rows / max(int(nm.sum()), 1),
                          "fp_per_day": (fp_ts / span_days) if span_days else None,
                          "fp_per_day_basis": "replay rows of timestamped flow datasets (alerts / capture span in days)",
                          "note": "experts were trained with ransomware; the withheld test exercises M36-U + novelty only"}
    # ---- save
    fb.save_model(str(d / "fusion.txt"), num_iteration=fb.best_iteration)
    A.write_json(d / "rank_quantiles.json", {k: qtable(k) for k in keys})
    techs = resolve_techniques()
    A.write_json(d / "class_to_technique_resolved.json", techs)
    A.write_json(d / "features.json", {"version": spec.version, "universal": {"classes": ucls, "features": ufeat},
                                       "fusion": {"classes": fcls, "features": fcols, "temperature": best_T, "surfaces": SURFACE_LIST},
                                       "novelty": {"tau": tau, "weights": {"iforest_pct": 0.6, "disagreement": 0.2, "low_confidence": 0.2}},
                                       "surfaces": {k: {kk: (list(vv) if isinstance(vv, tuple) else vv) for kk, vv in v.items()} for k, v in SURFACES.items()},
                                       "aliases": ALIASES})
    A.write_json(d / "shap_summary.json", {"universal": shap_u, "fusion": C.lgbm_shap(fb, frp[fcols], fcls)})
    return C.finish(spec, metrics, d, headline={
        "u_macro_f1": idm["macro_f1"], "lodo_mean_auroc": metrics["universal"]["lodo"]["mean_auroc"],
        "fusion_macro_f1": fm["macro_f1"], "fusion_normal_recall": fm["normal_recall"], "fusion_ece": fm["ece"],
        "withheld_detection": metrics["novelty"]["withheld_detection"], "fp_per_day": metrics["novelty"]["fp_per_day"]})


def nov_pct_safe(x):
    x = np.asarray(x, float)
    return np.nan_to_num(x, nan=0.5)


def resolve_techniques() -> dict:
    y = yaml.safe_load((FEATURES / "class_to_technique.yaml").read_text(encoding="utf-8"))
    rm = dict(lake.q("SELECT old_id, new_id FROM cyber__attack_ics_revoked_map").values.tolist())
    names = dict(lake.q("SELECT technique_id, name FROM cyber__attack_ics_technique").values.tolist())

    def res(t):
        seen = set()
        while t in rm and t not in seen:
            seen.add(t)
            t = rm[t]
        return t

    def conv(lst):
        out = []
        for t in lst:
            r = res(t)
            out.append({"id": r, "name": names.get(r), "original": t if r != t else None,
                        "domain": "ics" if r in names else "enterprise"})
        return out
    return {"canonical": {k: conv(v) for k, v in y["canonical"].items()}, "fine": {k: conv(v) for k, v in y["fine"].items()},
            "killchain_stage": y["killchain_stage"]}
