"""Filesystem locations used by karna_ml (all relative to the repo root)."""
from __future__ import annotations

import os
from pathlib import Path

ROOT = Path(os.environ.get("KARNA_ROOT", Path(__file__).resolve().parents[3]))
ML = ROOT / "ml"
ARTEFACTS = Path(os.environ.get("KARNA_ML_ARTEFACTS", ML / "artefacts"))
REGISTRY = ARTEFACTS / "registry.json"
LABEL_MAPS = ML / "label_maps"
FEATURES = ML / "features"
STORE = ROOT / "store" / "karna.duckdb"
PROCESSED = ROOT / "data" / "processed"
MODEL_CARDS = ROOT / "docs" / "model_cards"
CONFIG = ROOT / "config"
