"""Model registry: name -> ModelSpec. Each spec's module exposes train(spec)."""
from __future__ import annotations

import importlib

from ..core import ModelSpec

_MODULES = ["m34_grid_events", "m35_campaign", "experts", "anomaly", "grid_models", "pending", "m36_cyber"]
MODELS: dict[str, ModelSpec] = {}


def _load() -> None:
    for m in _MODULES:
        try:
            mod = importlib.import_module(f"{__name__}.{m}")
        except ModuleNotFoundError as e:
            if e.name and e.name.endswith(m):
                continue
            raise
        specs = getattr(mod, "SPECS", None) or [mod.SPEC]
        for s in specs:
            MODELS[s.name] = s


_load()
