"""Generic supervised tabular experts (LightGBM / XGBoost) with canonical-taxonomy outputs.

A model = one or more *sources* (one per dataset/family). Each source trains its own booster on its dataset's
`train` split (capped, class-stratified, deterministic), early-stops on a 10% train holdout, and is evaluated on
the untouched `test` split. When the target is a fine label, canonical probabilities are the sum of the fine
classes that map to each canonical class, so every expert outputs both.

Artefact: ml/artefacts/<M>/<v>/sources/<key>/model.txt + features.json, plus top-level metrics/shap.
"""
from __future__ import annotations

import importlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

import numpy as np
import pandas as pd

from . import artefacts as A
from . import core as C
from . import lake

CANONICAL = ["normal", "recon_scan", "dos_ddos", "botnet", "brute_force", "injection_command", "mitm_spoof",
             "malware_backdoor_c2", "ransomware", "data_exfil", "tamper_fdi", "protocol_abuse", "other_attack"]


@dataclass
class Source:
    key: str
    view: str
    target: str = "label"                 # label | label_fine | label_raw | label_stage
    canonical: str | None = "label"       # column holding the canonical class (None: not a cyber taxonomy)
    exclude: list[str] = field(default_factory=list)
    categorical: list[str] = field(default_factory=list)
    numeric_strings: list[str] = field(default_factory=list)
    cap_train: int | None = 300_000
    cap_test: int | None = 250_000
    where: str = ""
    derive: str | None = None             # "module:function" df -> df (adds engineered columns); also used at serve time
    normal: str | None = "normal"
    algo: str = "lgbm"                    # lgbm | xgb
    weight_power: float = 0.5
    params: dict = field(default_factory=dict)
    surface: str | None = None
    test_split: str = "test"
    extra_cols: list[str] = field(default_factory=list)   # needed by derive()
    fixed_canonical: dict | None = None   # target class -> canonical class (when the dataset's own label is not canonical)
    augment: str | None = None            # "module:function" () -> extra TRAIN rows (same columns)
    setup_sql: str | None = None          # SELECT materialised once as TEMP TABLE named `view` (sequence features etc.)
    text_fn: str | None = None            # "module:function" df -> Series of text; adds out-of-fold TF-IDF+LR probabilities
    recall_target: float | None = None    # choose an attack operating threshold on the early-stopping holdout (train only)


def _derive_fn(spec: str | None) -> Callable | None:
    if not spec:
        return None
    mod, fn = spec.split(":")
    return getattr(importlib.import_module(mod), fn)


def ensure_setup(src: Source) -> None:
    if src.setup_sql:
        exists = lake.con().execute("SELECT count(*) FROM duckdb_tables() WHERE table_name = ?", [src.view]).fetchone()[0]
        if not exists:
            C.log(f"  [{src.key}] materialising {src.view}")
            lake.con().execute(f"CREATE TEMP TABLE {src.view} AS {src.setup_sql}")


def source_columns(src: Source) -> tuple[list[str], list[str]]:
    ensure_setup(src)
    cols = lake.columns(src.view)
    names = {c for c, _ in cols}
    num = C.numeric_columns(src.view, exclude=set(src.exclude) | set(src.categorical))
    num += [c for c in src.numeric_strings if c in names and c not in num]
    return num, list(src.categorical)


def prepare(df: pd.DataFrame, num: list[str], cats: list[str], vocab: dict | None = None, derive: str | None = None,
            derived_cols: list[str] | None = None) -> tuple[pd.DataFrame, dict, list[str]]:
    fn = _derive_fn(derive)
    if fn is not None:
        df = fn(df)
    dcols = derived_cols if derived_cols is not None else ([c for c in getattr(df, "attrs", {}).get("derived", [])])
    X = C.to_numeric_frame(df, num + [c for c in dcols if c not in num])
    if cats:
        Xc, vocab = C.encode_categoricals(df, vocab if vocab else cats, fit=vocab is None)
        X = pd.concat([X, Xc], axis=1)
    return X, (vocab or {}), dcols


def train_source(src: Source, outdir: Path) -> dict:
    num, cats = source_columns(src)
    present = {c for c, _ in lake.columns(src.view)}
    need = list(dict.fromkeys(num + [c for c in cats if c in present] + [src.target] + ([src.canonical] if src.canonical else []) + ["row_hash"] + src.extra_cols))
    C.log(f"  [{src.key}] loading {src.view} ({len(num)} numeric, {len(cats)} categorical)")
    tr = C.load_split(src.view, need, "train", cap=src.cap_train, where=src.where, stratify=src.target)
    te = C.load_split(src.view, need, src.test_split, cap=src.cap_test, where=src.where, stratify=src.target)
    if src.augment:
        tr = pd.concat([tr, _derive_fn(src.augment)()], ignore_index=True)
    tr = tr[tr[src.target].notna()].reset_index(drop=True)
    te = te[te[src.target].notna()].reset_index(drop=True)
    overlap = len(set(tr.row_hash) & set(te.row_hash))
    Xtr, vocab, dcols = prepare(tr, num, cats, None, src.derive)
    Xte, _, _ = prepare(te, num, cats, vocab, src.derive, dcols)
    text_model = None
    if src.text_fn:
        text_model, Ttr, Tte = _text_stack(src, tr, te)
        Xtr = pd.concat([Xtr, Ttr], axis=1)
        Xte = pd.concat([Xte, Tte], axis=1)
    # drop constant columns
    keep = [c for c in Xtr.columns if Xtr[c].nunique(dropna=True) > 1]
    Xtr, Xte = Xtr[keep], Xte[keep]
    classes = sorted(tr[src.target].astype(str).unique().tolist())
    ytr = tr[src.target].astype(str).to_numpy()
    yte = te[src.target].astype(str).to_numpy()
    unseen = sorted(set(yte) - set(classes))
    mask = np.isin(yte, classes)
    if src.algo == "xgb":
        model, proba = _xgb(Xtr, ytr, Xte, classes, src)
    else:
        model = C.lgbm_classifier(Xtr, ytr, classes, weight_power=src.weight_power, params=src.params)
        proba = C.lgbm_proba(model, Xte)
    fine_m = C.multiclass_metrics(yte[mask], proba[mask], classes, normal=src.normal if src.normal in classes else None)
    op = None
    if src.recall_target and src.normal in classes and src.algo != "xgb":
        # holdout rows = the deterministic 10% early-stopping split inside lgbm_classifier (never used to grow trees)
        hm = C.holdout_mask(len(Xtr))
        k = classes.index(src.normal)
        p_att_h = 1 - C.lgbm_proba(model, Xtr[keep_all := [c for c in Xtr.columns]][hm])[:, k]
        att_h = ytr[hm] != src.normal
        ts_ = np.sort(p_att_h[att_h])
        thr = float(ts_[int(np.floor((1 - src.recall_target) * len(ts_)))]) if len(ts_) else 0.5
        p_att = 1 - proba[:, k]
        is_att = yte != src.normal
        flag = p_att >= thr
        op = {"threshold_p_attack": thr, "chosen_on": "train early-stopping holdout", "recall_target": src.recall_target,
              "attack_recall": float(flag[is_att].mean()) if is_att.any() else None,
              "precision": float(is_att[flag].mean()) if flag.any() else None,
              "normal_recall": float((~flag[~is_att]).mean()) if (~is_att).any() else None}
    out = {"n_train": int(len(tr)), "n_test": int(len(te)), "row_hash_overlap": overlap, "classes": classes,
           "unseen_test_classes": unseen, "fine" if src.target != src.canonical else "canonical": fine_m}
    if op:
        out["operating_point"] = op
    c2c = {}
    if src.fixed_canonical is not None:
        c2c = {c: src.fixed_canonical.get(c, src.fixed_canonical.get("*", "other_attack")) for c in classes}
        can = sorted(set(c2c.values()))
        P = np.zeros((len(Xte), len(can)))
        for j, c in enumerate(classes):
            P[:, can.index(c2c[c])] += proba[:, j]
        yc = np.array([c2c.get(y, "other_attack") for y in yte])
        out["canonical"] = C.multiclass_metrics(yc[mask], P[mask], can, normal="normal" if "normal" in can else None)
    elif src.canonical and src.target != src.canonical:
        c2c = tr.groupby(src.target)[src.canonical].agg(lambda s: s.mode().iat[0]).astype(str).to_dict()
        can = sorted(set(c2c.values()))
        P = np.zeros((len(Xte), len(can)))
        for j, c in enumerate(classes):
            P[:, can.index(c2c[c])] += proba[:, j]
        out["canonical"] = C.multiclass_metrics(te[src.canonical].astype(str).to_numpy()[mask], P[mask], can,
                                                normal=src.normal if src.normal in can else None)
    elif src.canonical:
        c2c = {c: c for c in classes}
    d = outdir / "sources" / src.key
    d.mkdir(parents=True, exist_ok=True)
    feat = {"source": src.key, "view": src.view, "target": src.target, "classes": classes, "features": keep,
            "numeric": num, "categorical": vocab, "derive": src.derive, "derived": dcols, "class_to_canonical": c2c,
            "normal": src.normal, "algo": src.algo, "surface": src.surface, "text_fn": src.text_fn,
            "operating_threshold_p_attack": op["threshold_p_attack"] if op else None}
    if text_model is not None:
        import joblib
        joblib.dump(text_model, d / "text_model.joblib", compress=3)
        feat["text_model"] = "text_model.joblib"
    if src.algo == "xgb":
        model.save_model(str(d / "model.json"))
        A.write_json(d / "features.json", feat)
        out["shap"] = _xgb_shap(model, Xte[keep], classes)
    else:
        C.save_lgbm(d, model, feat)
        out["shap"] = C.lgbm_shap(model, Xte, classes)
    C.log(f"  [{src.key}] train={len(tr)} test={len(te)} " + " ".join(
        f"{k}:macroF1={v['macro_f1']:.4f}" for k, v in out.items() if isinstance(v, dict) and "macro_f1" in v))
    out["_test_proba_sample"] = None
    return out


def _text_stack(src: Source, tr: pd.DataFrame, te: pd.DataFrame):
    """Char n-gram TF-IDF + logistic regression on the raw request text; out-of-fold probabilities on train
    (5-fold) so the tree model never sees in-sample text predictions."""
    from sklearn.feature_extraction.text import TfidfVectorizer
    from sklearn.linear_model import LogisticRegression
    from sklearn.model_selection import cross_val_predict
    from sklearn.pipeline import make_pipeline
    fn = _derive_fn(src.text_fn)
    pipe = make_pipeline(TfidfVectorizer(analyzer="char", ngram_range=(1, 4), min_df=3, max_features=200_000, sublinear_tf=True),
                         LogisticRegression(C=4.0, max_iter=2000, class_weight="balanced"))
    ytr = tr[src.target].astype(str).to_numpy()
    ttr, tte = fn(tr), fn(te)
    oof = cross_val_predict(pipe, ttr, ytr, cv=5, method="predict_proba", n_jobs=1)
    pipe.fit(ttr, ytr)
    cls = list(pipe.classes_)
    cols = [f"text_p_{c}" for c in cls]
    return pipe, pd.DataFrame(oof, columns=cols, index=tr.index).astype("float32"),         pd.DataFrame(pipe.predict_proba(tte), columns=cols, index=te.index).astype("float32")


def _xgb(Xtr, ytr, Xte, classes, src: Source):
    import xgboost as xgb
    yi = np.searchsorted(np.array(classes), ytr)
    hm = C.holdout_mask(len(Xtr))
    w = C.class_weights(yi, src.weight_power)
    params = {"objective": "multi:softprob" if len(classes) > 2 else "binary:logistic", "eta": 0.1, "max_depth": 8,
              "subsample": 0.85, "colsample_bytree": 0.85, "tree_method": "hist", "nthread": 4, "seed": C.SEED,
              "eval_metric": "mlogloss" if len(classes) > 2 else "logloss", **src.params}
    if len(classes) > 2:
        params["num_class"] = len(classes)
    dtr = xgb.DMatrix(Xtr[~hm], yi[~hm], weight=w[~hm])
    dva = xgb.DMatrix(Xtr[hm], yi[hm])
    b = xgb.train(params, dtr, 800, evals=[(dva, "val")], early_stopping_rounds=40, verbose_eval=False)
    p = b.predict(xgb.DMatrix(Xte), iteration_range=(0, b.best_iteration + 1))
    if p.ndim == 1:
        p = np.column_stack([1 - p, p])
    return b, p


def _xgb_shap(b, X: pd.DataFrame, classes: list[str], n: int = 800) -> dict:
    import xgboost as xgb
    Xs = X.sample(min(n, len(X)), random_state=C.SEED)
    c = b.predict(xgb.DMatrix(Xs), pred_contribs=True, iteration_range=(0, b.best_iteration + 1))
    if c.ndim == 3:
        c = c[:, :, :-1]
        overall = np.abs(c).mean((0, 1))
    else:
        c = c[:, :-1]
        overall = np.abs(c).mean(0)
    o = np.argsort(-overall)
    return {"method": "TreeSHAP (xgboost pred_contribs)", "n_rows": len(Xs),
            "mean_abs": {Xs.columns[i]: round(float(overall[i]), 6) for i in o}, "top": [Xs.columns[i] for i in o[:15]]}


def train_model(spec: C.ModelSpec, sources: list[Source], extra: Callable[[Path, dict], dict] | None = None) -> dict:
    d = A.model_dir(spec.name, spec.version)
    metrics: dict = {"sources": {}}
    shap = {}
    for s in sources:
        m = train_source(s, d)
        shap[s.key] = m.pop("shap")
        m.pop("_test_proba_sample", None)
        metrics["sources"][s.key] = m
    A.write_json(d / "features.json", {"version": spec.version, "sources": [s.key for s in sources],
                                       "surface": spec.surface, "kind": "tabular"})
    if extra:
        metrics.update(extra(d, metrics) or {})
    A.write_json(d / "shap_summary.json", shap)
    return C.finish(spec, metrics, d)


# ------------------------------------------------------------------------------------------------ predictor
class _SourceModel:
    def __init__(self, d: Path):
        self.meta = A.read_json(d / "features.json")
        self.algo = self.meta.get("algo", "lgbm")
        if self.algo == "xgb":
            import xgboost as xgb
            self.b = xgb.Booster()
            self.b.load_model(str(d / "model.json"))
        else:
            import lightgbm as lgb
            self.b = lgb.Booster(model_file=str(d / "model.txt"))
        self.classes = self.meta["classes"]
        self.text = None
        if self.meta.get("text_model"):
            import joblib
            self.text = joblib.load(d / self.meta["text_model"])

    def X(self, df: pd.DataFrame) -> pd.DataFrame:
        X, _, _ = prepare(df, self.meta["numeric"], list(self.meta["categorical"]), self.meta["categorical"] or None,
                          self.meta["derive"], self.meta["derived"])
        if self.text is not None:
            P = self.text.predict_proba(_derive_fn(self.meta["text_fn"])(df))
            for j, c in enumerate(self.text.classes_):
                X[f"text_p_{c}"] = P[:, j].astype("float32")
        for c in self.meta["features"]:
            if c not in X:
                X[c] = np.nan
        return X[self.meta["features"]]

    def proba(self, df: pd.DataFrame) -> np.ndarray:
        X = self.X(df)
        if self.algo == "xgb":
            import xgboost as xgb
            p = self.b.predict(xgb.DMatrix(X))
        else:
            p = self.b.predict(X)
        return np.column_stack([1 - p, p]) if p.ndim == 1 else p

    def contrib(self, df: pd.DataFrame) -> tuple[pd.DataFrame, np.ndarray]:
        X = self.X(df)
        if self.algo == "xgb":
            import xgboost as xgb
            c = self.b.predict(xgb.DMatrix(X), pred_contribs=True)
        else:
            c = self.b.predict(X, pred_contrib=True)
        return X, c


class TabularPredictor:
    """predict_proba(df, source=None) -> DataFrame over the source's classes;
    canonical_proba(df, source=None) -> DataFrame over canonical classes; explain(df) -> top SHAP factors."""

    def __init__(self, d: Path):
        self.dir = Path(d)
        self.meta = A.read_json(self.dir / "features.json")
        self.sources = {k: _SourceModel(self.dir / "sources" / k) for k in self.meta["sources"]}
        self.default = self.meta["sources"][0]

    def _s(self, source):
        return self.sources[source or self.default]

    def predict_proba(self, df: pd.DataFrame, source: str | None = None) -> pd.DataFrame:
        s = self._s(source)
        return pd.DataFrame(s.proba(df), columns=s.classes, index=df.index)

    def canonical_proba(self, df: pd.DataFrame, source: str | None = None) -> pd.DataFrame:
        s = self._s(source)
        p = s.proba(df)
        c2c = s.meta["class_to_canonical"]
        out = pd.DataFrame(0.0, index=df.index, columns=CANONICAL)
        for j, c in enumerate(s.classes):
            k = c2c.get(c)
            if k in out.columns:
                out[k] += p[:, j]
        return out

    def explain(self, df: pd.DataFrame, source: str | None = None, top: int = 5) -> list[list[dict]]:
        s = self._s(source)
        X, c = s.contrib(df)
        K = len(s.classes)
        F = X.shape[1]
        p = s.proba(df)
        res = []
        for i in range(len(X)):
            k = int(p[i].argmax())
            row = c[i].reshape(K, F + 1)[k, :F] if (c.ndim == 2 and c.shape[1] == K * (F + 1)) else (
                c[i, k, :F] if c.ndim == 3 else c[i, :F])
            o = np.argsort(-np.abs(row))[:top]
            res.append([{"feature": X.columns[j], "value": None if pd.isna(X.iat[i, j]) else float(X.iat[i, j]),
                         "shap": float(row[j]), "class": s.classes[k]} for j in o])
        return res
