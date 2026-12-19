"""Artefact layout and the model registry.

ml/artefacts/<model>/<version>/
    model.txt | model.joblib | model.json   the fitted model (LightGBM text, joblib, or a JSON library)
    features.json                            feature list, classes, encodings, preprocessing spec
    metrics.json                             evaluation metrics + gate results
    shap_summary.json                        mean |SHAP| per feature (per class where relevant)
    SHA256SUMS                               sha256 of every file above
ml/artefacts/registry.json                   one entry per model (latest version + previous versions)
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import math
import os
import tempfile
from pathlib import Path
from typing import Any

import numpy as np

from .paths import ARTEFACTS, REGISTRY


def _default(o: Any):
    if isinstance(o, (np.integer,)):
        return int(o)
    if isinstance(o, (np.floating,)):
        f = float(o)
        return None if math.isnan(f) or math.isinf(f) else f
    if isinstance(o, np.ndarray):
        return o.tolist()
    if isinstance(o, (np.bool_,)):
        return bool(o)
    if isinstance(o, (dt.datetime, dt.date)):
        return o.isoformat()
    if isinstance(o, Path):
        return o.as_posix()
    if isinstance(o, set):
        return sorted(o)
    return str(o)


def _clean(o: Any):
    """Replace NaN/inf floats with None so the JSON is strict."""
    if isinstance(o, float):
        return None if math.isnan(o) or math.isinf(o) else o
    if isinstance(o, dict):
        return {str(k): _clean(v) for k, v in o.items()}
    if isinstance(o, (list, tuple)):
        return [_clean(v) for v in o]
    return o


def dumps(o: Any) -> str:
    return json.dumps(_clean(json.loads(json.dumps(o, default=_default))), indent=2, allow_nan=False)


def write_json(path: Path, o: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(dumps(o), encoding="utf-8")


def read_json(path: Path) -> Any:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def model_dir(name: str, version: str) -> Path:
    d = ARTEFACTS / name / version
    d.mkdir(parents=True, exist_ok=True)
    return d


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def write_shasums(d: Path) -> dict[str, str]:
    sums = {p.relative_to(d).as_posix(): sha256_file(p) for p in sorted(d.rglob("*"))
            if p.is_file() and p.name != "SHA256SUMS"}
    (d / "SHA256SUMS").write_text("".join(f"{v}  {k}\n" for k, v in sums.items()), encoding="utf-8")
    return sums


def verify_shasums(d: Path) -> bool:
    f = d / "SHA256SUMS"
    if not f.exists():
        return False
    for line in f.read_text(encoding="utf-8").splitlines():
        h, name = line.split("  ", 1)
        p = d / name
        if not p.exists() or sha256_file(p) != h:
            return False
    return True


# ------------------------------------------------------------------------------------------------ registry
def load_registry() -> dict:
    if REGISTRY.exists():
        return read_json(REGISTRY)
    return {"schema": 1, "models": {}}


def _atomic_write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".reg", suffix=".tmp")
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(text)
    os.replace(tmp, path)


def register(entry: dict) -> dict:
    """Insert/replace the entry for entry['name']; the previous version (if different) is kept in `previous`."""
    reg = load_registry()
    name = entry["name"]
    old = reg["models"].get(name)
    entry = dict(entry)
    entry.setdefault("created_at", dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"))
    prev = []
    if old:
        prev = old.get("previous", [])
        if old.get("version") != entry.get("version") and old.get("status") == "trained":
            prev = [{k: old.get(k) for k in ("version", "created_at", "gate_pass", "metrics_headline")}] + prev
    entry["previous"] = prev[:5]
    reg["models"][name] = entry
    reg["updated_at"] = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
    _atomic_write(REGISTRY, dumps(reg))
    return entry
