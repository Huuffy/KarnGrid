"""Load the parsers in tools/data/ (scripts, not packages) so connectors and the offline pipeline share one
implementation. Modules are loaded by path under a private name; their main() is never called."""
from __future__ import annotations

import importlib.util
import sys
from functools import lru_cache
from types import ModuleType

from karna_common.settings import ROOT

TOOLS = ROOT / "tools" / "data"
ALLOWED = {"fetch_grid_india", "fetch_certin_advisories", "fetch_open_meteo", "parse_psp_timeseries",
           "extract_frequency_trace", "parse_grid_disturbance"}


@lru_cache(maxsize=None)
def load(name: str) -> ModuleType:
    if name not in ALLOWED:
        raise ValueError(f"not a connector parser: {name}")
    path = TOOLS / f"{name}.py"
    spec = importlib.util.spec_from_file_location(f"karna_tools_{name}", path)
    if spec is None or spec.loader is None:
        raise ImportError(path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod
