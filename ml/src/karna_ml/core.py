"""Common trainer framework: model specs, gates, LightGBM helpers, evaluation, SHAP, save + register.

A model module (karna_ml.models.mXX) exposes `SPEC: ModelSpec` and `train(spec) -> dict` (the metrics).
`run(spec)` wraps it: timing, peak RSS, gate evaluation, metrics.json, SHA256SUMS, registry entry.
"""
from __future__ import annotations

import ctypes
import datetime as dt
import importlib
import json
import operator
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

import numpy as np
import pandas as pd

from . import artefacts as A
from . import lake

SEED = 20261031
OPS: dict[str, Callable[[float, float], bool]] = {">=": operator.ge, "<=": operator.le, ">": operator.gt, "<": operator.lt}


@dataclass
class Gate:
    metric: str            # key in metrics (dotted path allowed: "escalation.auroc")
    op: str                # >=, <=, >, <
    target: float | str    # number, or "metric:<path>" to compare with another metric (e.g. 2x prevalence)
    desc: str = ""
    scale: float = 1.0     # target multiplier when target is a metric reference

    def evaluate(self, metrics: dict) -> dict:
        v = get_path(metrics, self.metric)
        t = self.target
        if isinstance(t, str) and t.startswith("metric:"):
            ref = get_path(metrics, t[7:])
            t = None if ref is None else ref * self.scale
        ok = None if v is None or t is None else bool(OPS[self.op](float(v), float(t)))
        return {"metric": self.metric, "op": self.op, "target": t, "value": v, "pass": ok, "desc": self.desc}


@dataclass
class ModelSpec:
    name: str                                 # "M1"
    title: str
    module: str                               # karna_ml.models.<module>
    datasets: list[str]                       # lake views read
    gates: list[Gate]
    provenance: str = "replayed"              # chip shown on S29: real | historical | replayed | synthetic
    version: str = "1"
    algorithm: str = "LightGBM"
    split_note: str = ""
    status: str = "trained"                   # trained | pending_simulator | uncalibrated
    surface: str | None = None                # CyberBrain surface this expert serves (None: not a cyber expert)
    extra: dict = field(default_factory=dict)


def get_path(d: dict, path: str):
    cur: Any = d
    for p in path.split("."):
        if not isinstance(cur, dict) or p not in cur:
            return None
        cur = cur[p]
    return cur


def peak_rss_mb() -> float | None:
    try:
        from ctypes import wintypes

        class PMC(ctypes.Structure):
            _fields_ = [("cb", wintypes.DWORD), ("PageFaultCount", wintypes.DWORD), ("PeakWorkingSetSize", ctypes.c_size_t),
                        ("WorkingSetSize", ctypes.c_size_t), ("a", ctypes.c_size_t), ("b", ctypes.c_size_t),
                        ("c", ctypes.c_size_t), ("d", ctypes.c_size_t), ("e", ctypes.c_size_t), ("f", ctypes.c_size_t)]
        c = PMC()
        c.cb = ctypes.sizeof(PMC)
        ctypes.windll.kernel32.GetCurrentProcess.restype = wintypes.HANDLE
        ctypes.windll.psapi.GetProcessMemoryInfo.argtypes = [wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD]
        ctypes.windll.psapi.GetProcessMemoryInfo(ctypes.windll.kernel32.GetCurrentProcess(), ctypes.byref(c), c.cb)
        return round(c.PeakWorkingSetSize / 2**20, 1)
    except Exception:
        try:
            import resource
            return round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024, 1)
        except Exception:
            return None


def log(*a) -> None:
    print(f"[{dt.datetime.now().strftime('%H:%M:%S')}]", *a, flush=True)


# ------------------------------------------------------------------------------------------------ data
META_COLS = {"label", "label_raw", "label_fine", "label_stage", "split", "split_orig", "row_hash", "source",
             "capture", "src_row", "flow_id", "uid", "ts", "ts_last", "date", "frame_time", "attack_id",
             "classification", "attack_tool", "subset", "slice", "pattern", "attack_active", "synthetic"}


def numeric_columns(view: str, exclude: set[str] | None = None) -> list[str]:
    ex = META_COLS | (exclude or set())
    out = []
    for c, t in lake.columns(view):
        if c in ex:
            continue
        if any(k in t for k in ("INT", "DOUBLE", "FLOAT", "DECIMAL", "REAL", "BOOLEAN")) and "[]" not in t:
            out.append(c)
    return out


def load_split(view: str, cols: list[str], split: str | list[str], cap: int | None = None,
               where: str = "", stratify: str | None = "label", seed: int = SEED) -> pd.DataFrame:
    """Load rows of one or more splits, optionally capped with a per-class stratified, deterministic sample
    (hash of row_hash, so the same rows are chosen every run)."""
    splits = [split] if isinstance(split, str) else split
    sl = ",".join(f"'{s}'" for s in splits)
    sel = ", ".join(f'"{c}"' for c in dict.fromkeys(cols))
    w = f"split IN ({sl})" + (f" AND ({where})" if where else "")
    if cap is None:
        return lake.q(f"SELECT {sel} FROM {view} WHERE {w}")
    n = lake.con().execute(f"SELECT count(*) FROM {view} WHERE {w}").fetchone()[0]
    if n <= cap:
        return lake.q(f"SELECT {sel} FROM {view} WHERE {w}")
    if stratify:
        # per-class quota: sqrt-balanced so rare classes keep all their rows
        cnt = dict(lake.con().execute(f"SELECT {stratify}, count(*) FROM {view} WHERE {w} GROUP BY 1").fetchall())
        quota = _quota(cnt, cap)
        parts = []
        for k, qn in quota.items():
            kk = "IS NULL" if k is None else "= ?"
            params = [] if k is None else [k]
            parts.append(lake.q(f"SELECT {sel} FROM {view} WHERE {w} AND {stratify} {kk} "
                                f"ORDER BY hash(row_hash || '{seed}') LIMIT {int(qn)}", params))
        return pd.concat(parts, ignore_index=True)
    return lake.q(f"SELECT {sel} FROM {view} WHERE {w} ORDER BY hash(row_hash || '{seed}') LIMIT {cap}")


def _quota(cnt: dict, cap: int) -> dict:
    """Water-filling: give each class min(count, level) with sum == cap."""
    items = sorted(cnt.items(), key=lambda kv: kv[1])
    left, out = cap, {}
    for i, (k, n) in enumerate(items):
        share = left // (len(items) - i)
        take = min(n, share)
        out[k] = take
        left -= take
    return out


def to_numeric_frame(df: pd.DataFrame, cols: list[str]) -> pd.DataFrame:
    # build all columns first and the frame once: inserting column by column fragments the frame (slow, and pandas
    # warned on every scoring call, which filled the sentinel log at ~330 MB a day)
    out: dict[str, pd.Series] = {}
    for c in cols:
        s = df[c] if c in df.columns else pd.Series(np.nan, index=df.index)
        if s.dtype == bool or str(s.dtype) == "boolean":
            s = s.astype("float32")
        out[c] = pd.to_numeric(s, errors="coerce").astype("float32")
    X = pd.DataFrame(out, index=df.index, columns=list(cols))
    return X.replace([np.inf, -np.inf], np.nan)


def encode_categoricals(df: pd.DataFrame, cats: dict[str, list[str]] | list[str], fit: bool = False,
                        max_levels: int = 50) -> tuple[pd.DataFrame, dict[str, list[str]]]:
    """Map string columns to integer codes (unknown -> -1 -> NaN) with a vocabulary stored in features.json."""
    vocab: dict[str, list[str]] = {}
    out = pd.DataFrame(index=df.index)
    names = cats if isinstance(cats, list) else list(cats)
    for c in names:
        s = df[c].astype("string").fillna("<na>") if c in df.columns else pd.Series("<na>", index=df.index, dtype="string")
        if fit:
            vc = s.value_counts()
            v = [str(x) for x in vc.index[:max_levels]]
        else:
            v = cats[c]  # type: ignore[index]
        vocab[c] = v
        m = {k: i for i, k in enumerate(v)}
        out[c] = s.map(m).astype("float32")
    return out, vocab


def class_weights(y: np.ndarray, power: float = 0.5) -> np.ndarray:
    vals, cnt = np.unique(y, return_counts=True)
    w = {v: (cnt.max() / c) ** power for v, c in zip(vals, cnt)}
    return np.array([w[v] for v in y], dtype="float32")


def holdout_mask(n: int, frac: float = 0.1, seed: int = SEED) -> np.ndarray:
    rng = np.random.default_rng(seed)
    return rng.random(n) < frac


# ------------------------------------------------------------------------------------------------ training
def lgbm_classifier(X: pd.DataFrame, y: np.ndarray, classes: list[str], weight_power: float = 0.5,
                    params: dict | None = None, rounds: int = 600, valid: tuple | None = None,
                    categorical: list[str] | None = None, monotone: list[int] | None = None):
    """Train a LightGBM binary/multiclass booster with early stopping on `valid` (or a 10% train holdout)."""
    import lightgbm as lgb
    pos = {c: i for i, c in enumerate(classes)}
    yi = np.array([pos[c] for c in y]) if not np.issubdtype(np.asarray(y).dtype, np.integer) else np.asarray(y)
    K = len(classes)
    w = class_weights(yi, weight_power) if weight_power else None
    if valid is None:
        hm = holdout_mask(len(X))
        Xtr, ytr, Xva, yva = X[~hm], yi[~hm], X[hm], yi[hm]
        wtr = w[~hm] if w is not None else None
    else:
        Xtr, ytr, wtr = X, yi, w
        Xva, yv = valid
        yva = np.array([pos[c] for c in yv]) if not np.issubdtype(np.asarray(yv).dtype, np.integer) else np.asarray(yv)
    p = {"objective": "multiclass" if K > 2 else "binary", "learning_rate": 0.08, "num_leaves": 63,
         "min_data_in_leaf": 20, "feature_fraction": 0.85, "bagging_fraction": 0.85, "bagging_freq": 1,
         "lambda_l2": 1.0, "verbose": -1, "seed": SEED, "num_threads": 4, "max_bin": 255,
         "deterministic": True, "force_row_wise": True}
    if K > 2:
        p["num_class"] = K
    if monotone is not None:
        p["monotone_constraints"] = monotone
    p.update(params or {})
    dtr = lgb.Dataset(Xtr, ytr, weight=wtr, categorical_feature=categorical or "auto", free_raw_data=True)
    dva = lgb.Dataset(Xva, yva, reference=dtr, categorical_feature=categorical or "auto")
    booster = lgb.train(p, dtr, num_boost_round=rounds, valid_sets=[dva],
                        callbacks=[lgb.early_stopping(40, verbose=False)])
    return booster


def lgbm_proba(booster, X: pd.DataFrame) -> np.ndarray:
    p = booster.predict(X, num_iteration=booster.best_iteration or None)
    if p.ndim == 1:
        p = np.column_stack([1 - p, p])
    return p


def lgbm_shap(booster, X: pd.DataFrame, classes: list[str], n: int = 1000) -> dict:
    """Mean |TreeSHAP| per feature (overall and per class) from LightGBM's exact pred_contrib."""
    Xs = X.sample(min(n, len(X)), random_state=SEED) if len(X) > n else X
    c = booster.predict(Xs, pred_contrib=True, num_iteration=booster.best_iteration or None)
    F = Xs.shape[1]
    K = len(classes)
    if K > 2:
        c = c.reshape(len(Xs), K, F + 1)[:, :, :F]   # drop bias
        per = {cls: dict(zip(Xs.columns, np.abs(c[:, k, :]).mean(0).round(6).tolist())) for k, cls in enumerate(classes)}
        overall = np.abs(c).mean((0, 1))
    else:
        c = c[:, :F]
        per = {classes[1]: dict(zip(Xs.columns, np.abs(c).mean(0).round(6).tolist()))}
        overall = np.abs(c).mean(0)
    order = np.argsort(-overall)
    return {"method": "TreeSHAP (lightgbm pred_contrib)", "n_rows": len(Xs),
            "mean_abs": {Xs.columns[i]: round(float(overall[i]), 6) for i in order},
            "top": [Xs.columns[i] for i in order[:15]],
            "per_class_top": {k: sorted(v, key=v.get, reverse=True)[:8] for k, v in per.items()}}


# ------------------------------------------------------------------------------------------------ metrics
def multiclass_metrics(y_true: np.ndarray, proba: np.ndarray, classes: list[str], normal: str | None = "normal") -> dict:
    from sklearn.metrics import accuracy_score, classification_report, confusion_matrix, f1_score, roc_auc_score
    pos = {c: i for i, c in enumerate(classes)}
    yi = np.array([pos[c] for c in y_true]) if len(y_true) else np.array([], int)
    pred = proba.argmax(1)
    labels = list(range(len(classes)))
    present = sorted(set(yi.tolist()))
    rep = classification_report(yi, pred, labels=labels, target_names=classes, output_dict=True, zero_division=0)
    m = {"n_test": int(len(y_true)), "accuracy": float(accuracy_score(yi, pred)),
         "macro_f1": float(f1_score(yi, pred, labels=present, average="macro", zero_division=0)),
         "weighted_f1": float(f1_score(yi, pred, average="weighted", zero_division=0)),
         "per_class": {c: {"precision": rep[c]["precision"], "recall": rep[c]["recall"], "f1": rep[c]["f1-score"],
                           "support": int(rep[c]["support"])} for c in classes},
         "confusion": {"labels": classes, "matrix": confusion_matrix(yi, pred, labels=labels).tolist()},
         "ece": ece(proba, yi)}
    if normal and normal in classes:
        k = classes.index(normal)
        is_att = (yi != k).astype(int)
        p_att = 1 - proba[:, k]
        pred_att = (pred != k).astype(int)
        m["normal_recall"] = rep[normal]["recall"]
        m["binary_attack_f1"] = float(f1_score(is_att, pred_att, zero_division=0))
        m["attack_recall"] = float(pred_att[is_att == 1].mean()) if is_att.any() else None
        if 0 < is_att.sum() < len(is_att):
            m["binary_attack_auroc"] = float(roc_auc_score(is_att, p_att))
    return m


def binary_metrics(y: np.ndarray, p: np.ndarray, thr: float = 0.5) -> dict:
    from sklearn.metrics import (average_precision_score, brier_score_loss, f1_score, precision_score, recall_score,
                                 roc_auc_score)
    y = np.asarray(y).astype(int)
    pred = (p >= thr).astype(int)
    out = {"n_test": int(len(y)), "prevalence": float(y.mean()), "threshold": thr,
           "precision": float(precision_score(y, pred, zero_division=0)), "recall": float(recall_score(y, pred, zero_division=0)),
           "f1": float(f1_score(y, pred, zero_division=0)), "brier": float(brier_score_loss(y, p))}
    if 0 < y.sum() < len(y):
        out["auroc"] = float(roc_auc_score(y, p))
        out["pr_auc"] = float(average_precision_score(y, p))
    out["ece"] = ece(np.column_stack([1 - p, p]), y)
    return out


def tpr_at_fpr(y: np.ndarray, s: np.ndarray, fpr_max: float) -> dict:
    from sklearn.metrics import roc_curve
    fpr, tpr, thr = roc_curve(y, s)
    ok = np.where(fpr <= fpr_max)[0]
    i = ok[np.argmax(tpr[ok])]
    return {"tpr": float(tpr[i]), "fpr": float(fpr[i]), "threshold": float(thr[i]) if np.isfinite(thr[i]) else None}


def ece(proba: np.ndarray, yi: np.ndarray, bins: int = 15) -> float:
    conf = proba.max(1)
    pred = proba.argmax(1)
    acc = (pred == yi).astype(float)
    edges = np.linspace(0, 1, bins + 1)
    e = 0.0
    for lo, hi in zip(edges[:-1], edges[1:]):
        m = (conf > lo) & (conf <= hi)
        if m.any():
            e += m.mean() * abs(acc[m].mean() - conf[m].mean())
    return float(e)


# ------------------------------------------------------------------------------------------------ save / run
def save_lgbm(d: Path, booster, features: dict) -> None:
    booster.save_model(str(d / "model.txt"), num_iteration=booster.best_iteration or None)
    A.write_json(d / "features.json", features)


def finish(spec: ModelSpec, metrics: dict, d: Path | None, datasets_used: list[str] | None = None,
           status: str | None = None, headline: dict | None = None, notes: str = "") -> dict:
    gates = [g.evaluate(metrics) for g in spec.gates]
    decided = [g["pass"] for g in gates if g["pass"] is not None]
    gate_pass = (all(decided) if decided and len(decided) == len(gates) else (False if decided and not all(decided) else None))
    metrics = dict(metrics)
    metrics["gates"] = gates
    metrics["gate_pass"] = gate_pass
    metrics["peak_rss_mb"] = peak_rss_mb()
    st = status or spec.status
    sums = {}
    if d is not None:
        A.write_json(d / "metrics.json", metrics)
        sums = A.write_shasums(d)
    used = datasets_used or spec.datasets
    entry = {"name": spec.name, "title": spec.title, "version": spec.version, "status": st, "algorithm": spec.algorithm,
             "module": spec.module, "surface": spec.surface, "gate_pass": gate_pass, "gates": gates,
             "metrics_headline": headline or {g["metric"]: g["value"] for g in gates},
             "provenance_chip": spec.provenance, "datasets": [lake.provenance(v) for v in used],
             "split": spec.split_note, "artefact_dir": (d.relative_to(A.ARTEFACTS.parent.parent).as_posix() if d else None),
             "sha256": sums, "notes": notes, "peak_rss_mb": metrics["peak_rss_mb"],
             "created_at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")}
    A.register(entry)
    log(f"{spec.name} {st} gate_pass={gate_pass}", json.dumps({g['metric']: (g['value'], g['target'], g['pass']) for g in gates}, default=str))
    return entry


def get_module(spec_or_name):
    from .models import MODELS
    spec = MODELS[spec_or_name] if isinstance(spec_or_name, str) else spec_or_name
    return importlib.import_module(spec.module), spec


def run(name: str) -> dict:
    mod, spec = get_module(name)
    t0 = time.time()
    log(f"=== train {name}: {spec.title}")
    entry = mod.train(spec)
    log(f"=== {name} done in {time.time() - t0:.0f}s peak_rss={peak_rss_mb()} MB")
    return entry
