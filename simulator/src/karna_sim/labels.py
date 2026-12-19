"""Canonical attack taxonomy for replayed rows.

`label` in the ICS/IoT datasets is already canonical (ml/label_maps/ics_iot.yaml). The core-domain datasets use
their own labels with a `family` map (ml/label_maps/domains.yaml); this module maps those families onto the
canonical classes so every replayed flow carries one canonical `truth_label`.
"""
from __future__ import annotations

from functools import lru_cache

import yaml

from karna_common.settings import ROOT

# domains.yaml families -> canonical classes (names differ only; meaning is kept)
FAMILY_TO_CANONICAL = {
    "normal": "normal", "injection": "injection_command", "recon": "recon_scan", "backdoor_c2": "malware_backdoor_c2",
    "malware": "malware_backdoor_c2", "anomaly": "tamper_fdi", "defacement": "other_attack",
    "phishing": "other_attack", "mitm_spoof": "mitm_spoof", "brute_force": "brute_force", "dos_ddos": "dos_ddos",
    "botnet": "botnet", "ransomware": "ransomware",
}


@lru_cache
def canonical_classes() -> tuple[str, ...]:
    d = yaml.safe_load((ROOT / "ml" / "label_maps" / "ics_iot.yaml").read_text(encoding="utf-8"))
    return tuple(d["canonical"])


@lru_cache
def _domains() -> dict:
    return yaml.safe_load((ROOT / "ml" / "label_maps" / "domains.yaml").read_text(encoding="utf-8"))["tasks"]


def canonical(dataset: str, label: str | None) -> str:
    """dataset like 'ml/m26_ddos/cicddos2019'; label = the lake `label` value."""
    if label is None:
        return "normal"
    if label in canonical_classes():
        return label
    parts = dataset.split("/")
    task = _domains().get(parts[1]) if len(parts) > 1 else None
    if task:
        fam = (task.get("family") or {}).get(label) or task.get("family_default")
        if fam:
            return FAMILY_TO_CANONICAL.get(fam, "other_attack")
    return "other_attack"
