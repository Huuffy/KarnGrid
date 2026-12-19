"""In-process serving for Karna services (risk-ml, sentinel). See ml/README.md.

    from karna_ml import serve
    m = serve.load("M34")            # predictor for any trained model in ml/artefacts/registry.json
    m.predict_proba(df); m.explain(df)

    brain = serve.CyberBrain()        # M36 + all experts (lazy), for sentinel
    brain.score("iec104", {...})      # -> dict (see CyberBrain.score)

Every predictor verifies the artefact's SHA256SUMS on load (tamper evidence) and raises ModelUnavailable when a
model is not trained (e.g. pending_simulator) so callers can fall back explicitly.
"""
from __future__ import annotations

import importlib
import threading
from functools import lru_cache
from pathlib import Path

import numpy as np
import pandas as pd

from . import artefacts as A

__all__ = ["load", "info", "available", "CyberBrain", "ModelUnavailable"]


class ModelUnavailable(RuntimeError):
    """Raised when a model is registered but not servable (pending simulator data, missing or tampered artefact)."""


_LOCK = threading.Lock()
_CACHE: dict[str, object] = {}


def info(name: str) -> dict:
    reg = A.load_registry()["models"]
    if name not in reg:
        raise ModelUnavailable(f"{name} is not in {A.REGISTRY}")
    return reg[name]


def available() -> dict[str, str]:
    return {k: v["status"] for k, v in A.load_registry()["models"].items()}


def _artefact_dir(e: dict) -> Path:
    if not e.get("artefact_dir"):
        raise ModelUnavailable(f"{e['name']} has no artefact ({e['status']})")
    return A.ARTEFACTS.parent.parent / e["artefact_dir"]


def load(name: str, verify: bool = True):
    """Return the predictor for a registered model (cached per process).

    Stable names used by services: M15 (load forecast), M17 (compromise likelihood), M33 (asset failure 30 d),
    M34 (grid-event precedent/recurrence: .match(trip, k), .recurrence_scores(horizon, top)), M35 (campaign match:
    .match(techniques, top)), plus every expert (M1..M28) and M36 (use CyberBrain)."""
    with _LOCK:
        if name in _CACHE:
            return _CACHE[name]
        e = info(name)
        if e["status"] in ("pending_simulator",):
            raise ModelUnavailable(f"{name} is {e['status']}: {e.get('notes', '')}")
        d = _artefact_dir(e)
        if verify and not A.verify_shasums(d):
            raise ModelUnavailable(f"{name}: SHA256SUMS mismatch in {d} (artefact tampered or partially written)")
        mod = importlib.import_module(e["module"])
        cls = None
        if hasattr(mod, "predictor_for"):
            cls = mod.predictor_for(name)
        cls = cls or getattr(mod, "PREDICTOR", None)
        if cls is None:
            raise ModelUnavailable(f"{name}: module {e['module']} has no predictor")
        p = cls(d)
        _CACHE[name] = p
        return p


# ------------------------------------------------------------------------------------------------ CyberBrain
class CyberBrain:
    """Experts + M36-U + M36-F + novelty, in-process (LightGBM/NumPy, no GPU). Experts load lazily on first use
    of their surface, so resident memory stays well under 0.6 GB.

    score(surface, features) -> {
        canonical_class, fine_class, confidence, techniques, killchain_stage, novelty, novel_attack,
        expert_votes, shap_top, surface, model_versions }
    `surface` is a dataset/surface key (e.g. "iec104_cic", "dnp3_cic", "ton_iot", "x_iiotid", "csic2010", "urls",
    "hai", "beth") or an alias ("iec104", "dnp3", "iot", "iiot", "mqtt", "iomt", "telecom", "can", "v2x", "http",
    "ddos", "url", "host", "water", "water_process", "ami_meter", "dlms", "cloud_api"). `features` is a dict (one
    event) or a DataFrame (batch) with the surface's native columns (as in the lake view). Flow surfaces may also
    pass the common flow schema columns (ml/features/common_flow.yaml) directly.
    """

    def __init__(self, version: str | None = None):
        from .models import m36_cyber as M36
        e = info("M36")
        self.dir = _artefact_dir(e)
        if not A.verify_shasums(self.dir):
            raise ModelUnavailable("M36 artefact SHA256SUMS mismatch")
        import joblib
        import lightgbm as lgb
        self.M36 = M36
        self.meta = A.read_json(self.dir / "features.json")
        self.u = lgb.Booster(model_file=str(self.dir / "universal.txt"))
        self.f = lgb.Booster(model_file=str(self.dir / "fusion.txt"))
        self.nov = joblib.load(self.dir / "novelty.joblib")
        self.techs = A.read_json(self.dir / "class_to_technique_resolved.json")
        self.qt = A.read_json(self.dir / "rank_quantiles.json")
        self.bank = M36.ExpertBank()
        self.version = e["version"]
        self._sql_cache: dict[str, str] = {}

    # -- helpers
    def resolve_surface(self, surface: str) -> str:
        s = self.meta["aliases"].get(surface, surface)
        if s not in self.M36.SURFACES:
            raise KeyError(f"unknown surface {surface!r}; known: {sorted(self.M36.SURFACES)} + aliases {sorted(self.meta['aliases'])}")
        return s

    def _flow(self, surface: str, df: pd.DataFrame) -> pd.DataFrame | None:
        """Project native columns onto the common flow schema (same SQL as training, run on the in-memory frame)."""
        key = self.M36.SURFACES[surface].get("flow")
        if not key:
            return None
        feats = self.M36.flow_schema()["features"]
        if set(feats) & set(df.columns) and not (set(df.columns) - set(feats) - {"label", "row_hash"}):
            return self.M36.with_ranks(self.M36.flow_derive(df), self.qt.get(key))
        import threading

        import duckdb
        sel = self.M36.flow_select(key, extra="")
        view = self.M36.flow_schema()["datasets"][key]["view"]
        local = self.__dict__.setdefault("_duck_local", threading.local())
        con = getattr(local, "con", None)
        if con is None:  # one in-memory connection per thread, reused (was one per call: ~300 ms each)
            con = local.con = duckdb.connect()
            con.execute("SET threads = 1")
        con.register(view, df)
        try:
            proj = con.execute(f"SELECT * FROM {sel}").df()
        finally:
            con.unregister(view)
        return self.M36.with_ranks(self.M36.flow_derive(proj), self.qt.get(key))

    def _u(self, X: pd.DataFrame) -> np.ndarray:
        return self.M36.u_proba(self.u, self.meta["universal"]["classes"], X[self.meta["universal"]["features"]])

    def _novelty_pct(self, surface: str, X: pd.DataFrame | None) -> np.ndarray:
        key = self.M36.SURFACES[surface].get("flow")
        if X is None or key not in self.nov["iforest"]:
            return np.full(0 if X is None else len(X), np.nan)
        s = -self.nov["iforest"][key].score_samples(X[self.M36.NOV_FEATS].fillna(-1).to_numpy())
        r = self.nov["ref"][key]
        return np.searchsorted(r, s, side="right") / len(r)

    def _techniques(self, cls: str, fine: str | None) -> list[dict]:
        if fine and fine in self.techs["fine"]:
            return self.techs["fine"][fine]
        return self.techs["canonical"].get(cls, [])

    # -- main entry
    def score(self, surface: str, features: dict | pd.DataFrame) -> dict | list[dict]:
        single = isinstance(features, dict)
        df = pd.DataFrame([features]) if single else features.reset_index(drop=True)
        s = self.resolve_surface(surface)
        M36 = self.M36
        E, fine, fine_conf = self.bank.canonical(s, df)
        Xf = self._flow(s, df)
        U = self._u(Xf) if Xf is not None else np.full((len(df), M36.K), np.nan)
        F = M36.fusion_features(E, U, [s] * len(df))
        fm = self.meta["fusion"]
        z = np.log(np.clip(self.f.predict(F[fm["features"]]), 1e-9, 1)) / fm["temperature"]
        P = np.exp(z - z.max(1, keepdims=True))
        P /= P.sum(1, keepdims=True)
        cls = [fm["classes"][i] for i in P.argmax(1)]
        conf = P.max(1)
        nv_if = self._novelty_pct(s, Xf) if Xf is not None else np.full(len(df), np.nan)
        dis = 1 - np.nan_to_num(F["agree"].to_numpy(), nan=1.0)
        w = self.meta["novelty"]["weights"]
        novelty = w["iforest_pct"] * np.nan_to_num(nv_if, nan=0.5) + w["disagreement"] * dis + w["low_confidence"] * (1 - conf)
        tau = self.meta["novelty"]["tau"]
        # explanations: the expert's own SHAP factors (if a tabular expert) + M36-U factors
        shap_top = [[] for _ in range(len(df))]
        ex = M36.SURFACES[s].get("expert")
        # explanations only where they are shown: predicted attacks and novelty candidates (normal rows skip SHAP)
        want = [i for i in range(len(df)) if cls[i] != "normal" or novelty[i] > tau]
        try:
            if want and ex and ex[1] and hasattr(self.bank.pred(ex[0]), "explain"):
                pr = self.bank.pred(ex[0])
                expl = pr.explain(df.iloc[want].reset_index(drop=True), ex[1])
                for i, e_ in zip(want, expl):
                    shap_top[i] += [{"model": ex[0], **x} for x in e_[:5]]
            if want and Xf is not None:
                c_sub = self.u.predict(Xf.iloc[want][self.meta["universal"]["features"]], pred_contrib=True)
                c = {i: c_sub[k] for k, i in enumerate(want)}
                nf = Xf.shape[1]
                ucls = self.meta["universal"]["classes"]
                for i in want:
                    k = int(np.nanargmax(U[i][[M36.CANONICAL.index(x) for x in ucls]]))
                    row = c[i].reshape(len(ucls), nf + 1)[k, :nf]
                    for j in np.argsort(-np.abs(row))[:3]:
                        shap_top[i].append({"model": "M36-U", "feature": Xf.columns[j], "value": None if pd.isna(Xf.iat[i, j]) else float(Xf.iat[i, j]),
                                            "shap": float(row[j]), "class": ucls[k]})
        except Exception as err:  # explanations never block a detection
            for i in range(len(df)):
                shap_top[i].append({"error": f"explain unavailable: {err}"[:160]})
        out = []
        for i in range(len(df)):
            votes = []
            if ex and not np.isnan(E[i, 0]):
                votes.append({"model": ex[0], "source": ex[1], "class": M36.CANONICAL[int(E[i].argmax())], "fine_class": fine[i],
                              "p": float(E[i].max()), "p_attack": float(1 - E[i, 0])})
            if not np.isnan(U[i, 0]):
                votes.append({"model": "M36-U", "class": M36.CANONICAL[int(U[i].argmax())], "p": float(U[i].max()), "p_attack": float(1 - U[i, 0])})
            nov_alert = bool(novelty[i] > tau and cls[i] == "normal")
            out.append({"surface": s, "canonical_class": "novel_attack" if nov_alert else cls[i], "fused_class": cls[i],
                        "fine_class": fine[i], "confidence": float(conf[i]),
                        "techniques": self._techniques(cls[i], fine[i]) if cls[i] != "normal" else [],
                        "killchain_stage": self.techs["killchain_stage"].get(cls[i]),
                        "novelty": float(novelty[i]), "novel_attack": nov_alert, "expert_votes": votes, "shap_top": shap_top[i],
                        "model_versions": {"M36": self.version, **({ex[0]: info(ex[0])["version"]} if ex else {})}})
        return out[0] if single else out

    def surfaces(self) -> dict:
        return {k: {"expert": v.get("expert"), "flow": v.get("flow")} for k, v in self.M36.SURFACES.items()}
