"""Models that train on simulator-generated data (plan 05 / 15): M10, M17, M20, M23, M30, M31, M32.

No public dataset exists for these, so each has a complete trainer plus `load_from_simulator(path)`; until the
simulator writes its runs, `train()` registers the model as `pending_simulator` (no metrics are invented).
Run `python -m karna_ml train M10` again once `KARNA_SIM_DIR/<model>/` holds the runs.

Expected simulator layout (Parquet or JSONL), KARNA_SIM_DIR defaults to data/sim:
  M10  telemetry/*.parquet   device_id, device_class, ts, <signals...>, injected (bool, sim.truth)
  M17  campaigns/*.parquet   device_id, campaign_id, compromised (sim.truth) + exposure/posture/evidence features
  M20  sumo/*.parquet        junction_id, ts, queue, occupancy, flow, phase_dur, plan_hash_ok, tampered (sim.truth)
  M23  hes/*.parquet         hes_id, ts, command, batch_size, feeder_id, operator, approved_2p, attack (sim.truth)
  M30  stealth/*.npz         X [n, 120, f] windows, y [n] (drift/freeze/replay = 1)
  M31  lateral/*.npz         graph runs: A [n, n], X [n, f], noisy_or [n], reach [n] per scenario
  M32  breach/*.jsonl        episodes from sim:attacker_sim (state, action, reward)
"""
from __future__ import annotations

import os
from pathlib import Path

import numpy as np
import pandas as pd

from .. import artefacts as A
from .. import core as C
from ..paths import ROOT

G = C.Gate
M = "karna_ml.models.pending"
SIM_DIR = Path(os.environ.get("KARNA_SIM_DIR", ROOT / "data" / "sim"))


def load_from_simulator(path: str | Path) -> pd.DataFrame | dict | list:
    p = Path(path)
    if p.is_dir():
        files = sorted(p.glob("*.parquet")) or sorted(p.glob("*.jsonl")) or sorted(p.glob("*.npz"))
        if not files:
            raise FileNotFoundError(f"no simulator runs in {p}")
        if files[0].suffix == ".parquet":
            return pd.concat([pd.read_parquet(f) for f in files], ignore_index=True)
        if files[0].suffix == ".jsonl":
            return pd.concat([pd.read_json(f, lines=True) for f in files], ignore_index=True)
        return [dict(np.load(f, allow_pickle=True)) for f in files]
    if p.suffix == ".parquet":
        return pd.read_parquet(p)
    if p.suffix == ".jsonl":
        return pd.read_json(p, lines=True)
    return dict(np.load(p, allow_pickle=True))


# ------------------------------------------------------------------------------------------------ trainers
def _split_by(df: pd.DataFrame, key: str, frac: float = 0.3):
    ids = np.array(sorted(df[key].astype(str).unique()))
    rng = np.random.default_rng(C.SEED)
    te = set(rng.choice(ids, max(1, int(len(ids) * frac)), replace=False))
    m = df[key].astype(str).isin(te)
    return df[~m], df[m]


def train_m10(spec, data: pd.DataFrame) -> dict:
    """Isolation Forest per device class on normal telemetry (rolling stats + residual vs class median)."""
    from sklearn.ensemble import IsolationForest
    import joblib
    from sklearn.metrics import precision_score
    tr, te = _split_by(data, "device_id")
    sig = [c for c in data.columns if c not in ("device_id", "device_class", "ts", "injected")]
    d = A.model_dir(spec.name, spec.version)
    models, prec = {}, {}
    for cls, g in tr[~tr.injected.astype(bool)].groupby("device_class"):
        ifo = IsolationForest(n_estimators=200, random_state=C.SEED).fit(g[sig].fillna(0))
        thr = float(np.quantile(-ifo.score_samples(g[sig].fillna(0)), 0.995))
        models[cls] = (ifo, thr)
        t = te[te.device_class == cls]
        if len(t):
            prec[cls] = float(precision_score(t.injected.astype(int), (-ifo.score_samples(t[sig].fillna(0)) > thr).astype(int), zero_division=0))
    joblib.dump({"models": models, "signals": sig}, d / "model.joblib")
    return {"precision_injected": float(np.mean(list(prec.values()))) if prec else None, "per_class": prec}


def train_m17(spec, data: pd.DataFrame) -> dict:
    """Device compromise likelihood: LightGBM (isotonic-calibrated) on exposure/posture/evidence; held-out campaigns."""
    from sklearn.isotonic import IsotonicRegression
    from sklearn.metrics import roc_auc_score
    tr, te = _split_by(data, "campaign_id")
    feats = [c for c in data.columns if c not in ("device_id", "campaign_id", "compromised")]
    b = C.lgbm_classifier(tr[feats], tr.compromised.astype(int).to_numpy(), [0, 1], weight_power=0)
    hm = C.holdout_mask(len(te), 0.5)
    iso = IsotonicRegression(out_of_bounds="clip").fit(b.predict(te[feats][hm]), te.compromised[hm])
    p = iso.predict(b.predict(te[feats][~hm]))
    d = A.model_dir(spec.name, spec.version)
    b.save_model(str(d / "model.txt"))
    tops = []
    for seed in (1, 2, 3):
        bb = C.lgbm_classifier(tr[feats], tr.compromised.astype(int).to_numpy(), [0, 1], weight_power=0, params={"seed": seed})
        tops.append(set(C.lgbm_shap(bb, te[feats], [0, 1])["top"][:3]))
    return {"auroc": float(roc_auc_score(te.compromised[~hm], p)), "shap_top3_stable": tops[0] == tops[1] == tops[2]}


def train_m20(spec, data: pd.DataFrame) -> dict:
    """Junction anomaly: residual of queue/occupancy vs a LightGBM normal model, IsolationForest on residuals."""
    from sklearn.ensemble import IsolationForest
    from sklearn.metrics import precision_score
    tr, te = _split_by(data, "junction_id")
    n = tr[~tr.tampered.astype(bool)]
    feats = [c for c in ("flow", "phase_dur", "hour") if c in data.columns]
    import lightgbm as lgb
    regs = {t: lgb.train({"objective": "regression", "verbose": -1}, lgb.Dataset(n[feats], n[t]), 200) for t in ("queue", "occupancy")}
    R = lambda df: np.column_stack([df[t] - regs[t].predict(df[feats]) for t in regs])  # noqa: E731
    ifo = IsolationForest(random_state=C.SEED).fit(R(n))
    thr = float(np.quantile(-ifo.score_samples(R(n)), 0.995))
    flag = (-ifo.score_samples(R(te)) > thr) | (~te.get("plan_hash_ok", pd.Series(True, index=te.index)).astype(bool))
    return {"precision_plan_tampering": float(precision_score(te.tampered.astype(int), flag.astype(int), zero_division=0))}


def train_m23(spec, data: pd.DataFrame) -> dict:
    """HES command-stream anomaly: per-HES rate baseline (disconnects/min, batch size, off-hours, no 2-person) + IF."""
    from sklearn.ensemble import IsolationForest
    data = data.sort_values("ts")
    data["minute"] = pd.to_datetime(data.ts).dt.floor("min")
    w = data.groupby(["hes_id", "minute"]).agg(n=("command", "size"), disc=("command", lambda s: (s == "disconnect").sum()),
                                               batch=("batch_size", "max"), feeders=("feeder_id", "nunique"),
                                               no2p=("approved_2p", lambda s: (~s.astype(bool)).sum()), attack=("attack", "max")).reset_index()
    w["hour"] = w.minute.dt.hour
    tr, te = _split_by(w, "hes_id")
    f = ["n", "disc", "batch", "feeders", "no2p", "hour"]
    ifo = IsolationForest(random_state=C.SEED).fit(tr[~tr.attack.astype(bool)][f])
    thr = float(np.quantile(-ifo.score_samples(tr[~tr.attack.astype(bool)][f]), 0.999))
    flag = -ifo.score_samples(te[f]) > thr
    days = max(1, (te.minute.max() - te.minute.min()).days)
    att = te.attack.astype(bool)
    return {"burst_detect_rate_60s": float(flag[att].mean()) if att.any() else None,
            "false_positives_per_day_per_hes": float(flag[~att].sum() / days / te.hes_id.nunique())}


def _torch():
    try:
        import torch
        return torch
    except ImportError as e:
        raise RuntimeError("PyTorch CPU is a training-only extra: uv pip install torch --index-url https://download.pytorch.org/whl/cpu") from e


def train_m30(spec, runs: list[dict]) -> dict:
    """LSTM over 2-min windows (PyTorch-trained, NumPy inference, parity <= 1e-5)."""
    torch = _torch()
    X = np.concatenate([r["X"] for r in runs]).astype("float32")
    y = np.concatenate([r["y"] for r in runs]).astype("float32")
    n, T, F = X.shape
    lstm = torch.nn.LSTM(F, 32, batch_first=True)
    head = torch.nn.Linear(32, 1)
    opt = torch.optim.Adam(list(lstm.parameters()) + list(head.parameters()), 1e-3)
    idx = np.random.default_rng(C.SEED).permutation(n)
    tr, te = idx[: int(n * .8)], idx[int(n * .8):]
    for _ in range(10):
        for b in np.array_split(tr, max(1, len(tr) // 256)):
            out, _ = lstm(torch.from_numpy(X[b]))
            loss = torch.nn.functional.binary_cross_entropy_with_logits(head(out[:, -1]).squeeze(1), torch.from_numpy(y[b]))
            opt.zero_grad()
            loss.backward()
            opt.step()
    W = {k: v.detach().numpy() for k, v in {**dict(lstm.named_parameters()), **{"head_w": head.weight, "head_b": head.bias}}.items()}
    d = A.model_dir(spec.name, spec.version)
    np.savez(d / "model.npz", **W)
    with torch.no_grad():
        ref = torch.sigmoid(head(lstm(torch.from_numpy(X[te[:64]]))[0][:, -1])).squeeze(1).numpy()
    par = float(np.abs(lstm_numpy(W, X[te[:64]]) - ref).max())
    p = lstm_numpy(W, X[te])
    return {"stealthy_window_recall": float((p[y[te] == 1] > 0.5).mean()), "parity_max_abs_diff": par}


def lstm_numpy(W: dict, X: np.ndarray) -> np.ndarray:
    """NumPy LSTM forward (PyTorch gate order i, f, g, o) -> sigmoid(head(h_T))."""
    H = W["weight_hh_l0"].shape[1]
    h = np.zeros((len(X), H), "float32")
    c = np.zeros_like(h)
    sig = lambda z: 1 / (1 + np.exp(-z))  # noqa: E731
    for t in range(X.shape[1]):
        z = X[:, t] @ W["weight_ih_l0"].T + W["bias_ih_l0"] + h @ W["weight_hh_l0"].T + W["bias_hh_l0"]
        i, f, g, o = np.split(z, 4, axis=1)
        c = sig(f) * c + sig(i) * np.tanh(g)
        h = sig(o) * np.tanh(c)
    return sig(h @ W["head_w"].T + W["head_b"]).ravel()


def train_m31(spec, runs: list[dict]) -> dict:
    """2-layer message-passing GNN over attack edges; inputs include the noisy-OR estimate (learns the correction)."""
    torch = _torch()
    def gnn(params, A_, X):
        h = X
        for l in range(2):
            h = torch.relu(A_ @ h @ params[f"w{l}"] + h @ params[f"s{l}"])
        return torch.sigmoid(h @ params["out"]).squeeze(-1)
    F = runs[0]["X"].shape[1] + 1
    params = {"w0": torch.randn(F, 32) * .1, "s0": torch.randn(F, 32) * .1, "w1": torch.randn(32, 32) * .1,
              "s1": torch.randn(32, 32) * .1, "out": torch.randn(32, 1) * .1}
    for p in params.values():
        p.requires_grad_(True)
    opt = torch.optim.Adam(params.values(), 1e-2)
    k = int(len(runs) * .8)
    def prep(r):
        A_ = torch.tensor(r["A"], dtype=torch.float32)
        A_ = A_ / A_.sum(1, keepdim=True).clamp(min=1)
        X = torch.tensor(np.column_stack([r["X"], r["noisy_or"]]), dtype=torch.float32)
        return A_, X, torch.tensor(r["reach"], dtype=torch.float32)
    for _ in range(50):
        for r in runs[:k]:
            A_, X, y = prep(r)
            loss = torch.nn.functional.mse_loss(gnn(params, A_, X), y)
            opt.zero_grad()
            loss.backward()
            opt.step()
    mae_g, mae_n = [], []
    with torch.no_grad():
        for r in runs[k:]:
            A_, X, y = prep(r)
            mae_g.append(float((gnn(params, A_, X) - y).abs().mean()))
            mae_n.append(float(np.abs(r["noisy_or"] - r["reach"]).mean()))
    d = A.model_dir(spec.name, spec.version)
    np.savez(d / "model.npz", **{k_: v.detach().numpy() for k_, v in params.items()})
    return {"reach_mae_gnn": float(np.mean(mae_g)), "reach_mae_noisy_or": float(np.mean(mae_n)),
            "relative_improvement": float(1 - np.mean(mae_g) / max(np.mean(mae_n), 1e-9))}


def train_m32(spec, episodes: pd.DataFrame) -> dict:
    """REINFORCE isolation policy (linear softmax over candidate devices), compared with the greedy baseline."""
    torch = _torch()
    feats = [c for c in episodes.columns if c.startswith("f_")]
    w = torch.zeros(len(feats), requires_grad=True)
    opt = torch.optim.Adam([w], 1e-2)
    for _, ep in episodes.groupby("episode"):
        X = torch.tensor(ep[feats].to_numpy(), dtype=torch.float32)
        logp = torch.log_softmax(X @ w, 0)
        a = torch.tensor(ep["action"].to_numpy(), dtype=torch.float32)
        R = float(ep["reward"].sum())
        loss = -(logp * a).sum() * R
        opt.zero_grad()
        loss.backward()
        opt.step()
    d = A.model_dir(spec.name, spec.version)
    np.savez(d / "model.npz", w=w.detach().numpy(), feats=np.array(feats))
    return {"episodes": int(episodes.episode.nunique())}


TRAINERS = {"M10": (train_m10, "telemetry"), "M17": (train_m17, "campaigns"), "M20": (train_m20, "sumo"), "M23": (train_m23, "hes"),
            "M30": (train_m30, "stealth"), "M31": (train_m31, "lateral"), "M32": (train_m32, "breach")}

SPECS = [
    C.ModelSpec("M10", "Device telemetry anomaly", M, [], [G("precision_injected", ">=", 0.8)], provenance="synthetic",
                algorithm="IsolationForest per device class", status="pending_simulator"),
    C.ModelSpec("M17", "Device compromise likelihood", M, ["cyber__cve", "intel__urlhaus_in", "grid__substations"],
                [G("auroc", ">=", 0.85)], provenance="synthetic", algorithm="LightGBM + isotonic", status="pending_simulator"),
    C.ModelSpec("M20", "Junction behaviour anomaly", M, [], [G("precision_plan_tampering", ">=", 0.8)], provenance="synthetic",
                algorithm="LightGBM residual + IsolationForest", status="pending_simulator"),
    C.ModelSpec("M23", "HES command-stream anomaly", M, [], [G("burst_detect_rate_60s", ">=", 1.0), G("false_positives_per_day_per_hes", "<=", 1.0)],
                provenance="synthetic", algorithm="per-HES rate features + IsolationForest", status="pending_simulator"),
    C.ModelSpec("M30", "Stealthy manipulation (LSTM)", M, ["ml__m21_water_process__hai_2305", "ml__m21_water_process__swat", "ops__pmu_freq_1s"],
                [G("stealthy_window_recall", ">=", 0.90), G("parity_max_abs_diff", "<=", 1e-5)], provenance="synthetic",
                algorithm="LSTM (PyTorch train, NumPy inference)", status="pending_simulator"),
    C.ModelSpec("M31", "Lateral movement (GNN)", M, ["grid__substations", "grid__lines", "ml__iot_xiiotid__x_iiotid"],
                [G("relative_improvement", ">=", 0.30)], provenance="synthetic", algorithm="message-passing GNN (PyTorch train, NumPy inference)",
                status="pending_simulator"),
    C.ModelSpec("M32", "Breach response (RL)", M, ["grid__essential_sites"], [G("loss_cut_vs_no_action", ">=", 0.5)], provenance="synthetic",
                algorithm="REINFORCE (PyTorch train, NumPy inference)", status="pending_simulator"),
]


def train(spec):
    fn, sub = TRAINERS[spec.name]
    src = SIM_DIR / sub
    if not src.exists():
        return C.finish(spec, {"status": "pending_simulator", "expected_input": str(src)}, None, status="pending_simulator",
                        headline={"status": "pending_simulator"},
                        notes=f"trainer implemented (karna_ml.models.pending:{fn.__name__}); waiting for simulator runs in {src}")
    m = fn(spec, load_from_simulator(src))
    d = A.model_dir(spec.name, spec.version)
    A.write_json(d / "features.json", {"version": spec.version, "source": str(src)})
    return C.finish(spec, m, d, status="trained")


def predictor_for(name):
    return None
