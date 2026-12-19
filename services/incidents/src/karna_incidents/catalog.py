"""CERT-In categories and playbooks from config/playbooks/ (YAML), plus category suggestion."""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from karna_common.settings import ROOT

PLAYBOOK_DIR = ROOT / "config" / "playbooks"
SHARED_CATEGORIES = ROOT / "config" / "certin_categories.yaml"  # shared with sentinel
REQUIRED_STEP_KEYS = {"step_no", "phase", "what", "who", "when_sla", "where", "how", "tool", "confirm"}


class PlaybookError(ValueError):
    pass


@dataclass(frozen=True)
class Catalog:
    categories: dict[int, dict[str, Any]]
    device_groups: dict[str, set[str]]
    rules: list[dict[str, Any]]
    playbooks: dict[str, dict[str, Any]]

    def category(self, n: int) -> dict[str, Any]:
        if n not in self.categories:
            raise KeyError(n)
        return self.categories[n]

    def suggest(self, techniques: list[str], device_classes: list[str],
                tactics: set[str] | None = None) -> tuple[int, str]:
        tset = set(techniques)
        groups = {g for g, members in self.device_groups.items() if members & set(device_classes)}
        for r in self.rules:
            if "techniques" in r and not tset & set(r["techniques"]):
                continue
            if "device_group" in r and r["device_group"] not in groups:
                continue
            if "tactics" in r:
                if not tactics:
                    continue
                want = set(r["tactics"])
                if r.get("tactics_match", "any") == "all" and not tactics <= want:
                    continue
                if not tactics & want:
                    continue
            return int(r["category"]), r["why"]
        return 2, "default"

    def playbooks_for(self, category: int | None, techniques: list[str]) -> list[dict[str, Any]]:
        out = []
        for pb in self.playbooks.values():
            if (category and category in pb["certin_categories"]) or set(techniques) & set(pb["attack_techniques"]):
                out.append(pb)
        out.sort(key=lambda p: (p["kind"] != "category", p["id"]))
        return out


def _validate(pb: dict[str, Any], path: Path) -> dict[str, Any]:
    for k in ("id", "name", "kind", "certin_categories", "attack_techniques", "roles", "steps", "version"):
        if k not in pb:
            raise PlaybookError(f"{path.name}: missing {k}")
    if not pb["steps"]:
        raise PlaybookError(f"{path.name}: no steps")
    nos = [s.get("step_no") for s in pb["steps"]]
    if nos != list(range(1, len(nos) + 1)):
        raise PlaybookError(f"{path.name}: step numbers must be 1..n")
    for s in pb["steps"]:
        missing = REQUIRED_STEP_KEYS - s.keys()
        if missing:
            raise PlaybookError(f"{path.name} step {s.get('step_no')}: missing {sorted(missing)}")
        if s["confirm"] != "operator":
            raise PlaybookError(f"{path.name} step {s['step_no']}: steps must be operator-confirmed (no auto actuation)")
        if s["who"] not in pb["roles"]:
            raise PlaybookError(f"{path.name} step {s['step_no']}: unknown role {s['who']}")
    return pb


def load(directory: Path = PLAYBOOK_DIR) -> Catalog:
    meta = yaml.safe_load((directory / "category_rules.yaml").read_text(encoding="utf-8"))
    titles = {int(k): v for k, v in yaml.safe_load(SHARED_CATEGORIES.read_text(encoding="utf-8"))["categories"].items()}
    cats = {int(c["id"]): {**c, "title": titles.get(int(c["id"]))} for c in meta["categories"]}
    if sorted(cats) != list(range(1, 21)) or sorted(titles) != list(range(1, 21)):
        raise PlaybookError("category_rules.yaml and config/certin_categories.yaml must define categories 1..20")
    pbs: dict[str, dict[str, Any]] = {}
    for sub in ("category", "technique"):
        for p in sorted((directory / sub).glob("*.yaml")):
            pb = _validate(yaml.safe_load(p.read_text(encoding="utf-8")), p)
            if pb["id"] in pbs:
                raise PlaybookError(f"duplicate playbook id {pb['id']}")
            pbs[pb["id"]] = pb
    return Catalog(categories=cats, device_groups={k: set(v) for k, v in meta["device_class_groups"].items()},
                   rules=meta["suggest"], playbooks=pbs)
