"""Gate DV-8: every processed dataset must be used.

Fails if:
  * a dataset in data/processed has no entry in config/data_usage.yaml
  * an entry has no consumers
  * a consumer id is not declared in the registry's `consumers:` section
  * a registry entry points to a dataset that no longer exists in the lake
Also prints the consumer → datasets index (who reads what), used to keep the plan in sync.

Usage: .venv/Scripts/python -I -X utf8 tools/data/check_data_usage.py [--index]
"""
import argparse
import sys
from collections import defaultdict
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--index", action="store_true", help="print consumer → datasets index")
    ap.add_argument("--md", default=None, help="write the consumer index as markdown to this path")
    a = ap.parse_args()
    reg = yaml.safe_load((ROOT / "config/data_usage.yaml").read_text(encoding="utf-8"))
    declared = {f"{k}:{v}" for k, vals in reg["consumers"].items() for v in vals}
    entries = reg["datasets"]
    lake = sorted(p.parent.relative_to(ROOT / "data/processed").as_posix()
                  for p in (ROOT / "data/processed").glob("**/_validation.json"))
    errors = []
    for ds in lake:
        if ds not in entries:
            errors.append(f"UNUSED (no registry entry): {ds}")
    for ds, e in entries.items():
        if ds not in lake:
            errors.append(f"STALE (not in lake): {ds}")
        cons = e.get("consumers") or []
        if not cons:
            errors.append(f"NO CONSUMERS: {ds}")
        for c in cons:
            if c not in declared:
                errors.append(f"UNKNOWN CONSUMER {c} on {ds}")
        if e.get("prov") not in {"real", "historical", "replayed", "synthetic"}:
            errors.append(f"BAD PROVENANCE on {ds}: {e.get('prov')}")
    used = {c for e in entries.values() for c in e.get("consumers", [])}
    idle_models = sorted(c for c in declared if c.startswith("model:") and c not in used)
    if a.index:
        idx = defaultdict(list)
        for ds, e in entries.items():
            for c in e.get("consumers", []):
                idx[c].append(ds)
        for c in sorted(idx):
            print(f"{c:22} {len(idx[c]):3}  {', '.join(sorted(idx[c]))}")
    if a.md:
        idx = defaultdict(list)
        for ds, e in entries.items():
            for c in e.get("consumers", []):
                idx[c].append((ds, e.get("prov", "?"), e.get("use", "")))
        titles = {"svc": "Services", "model": "Models", "screen": "Screens", "scenario": "Scenarios",
                  "sim": "Simulator packs", "wp": "Work packages", "test": "Test suites"}
        out = ["# 14: Who uses which data (GENERATED from `config/data_usage.yaml`, do not edit by hand)", "",
               f"Gate **DV-8**: {len(lake)} lake datasets, {len(entries)} registered, "
               f"{len(errors)} errors. Regenerate with `.venv/Scripts/python -I -X utf8 tools/data/check_data_usage.py "
               "--md docs/plan/14_data_usage_index_generated.md`.", ""]
        if idle_models:
            out.append(f"Models trained only on simulator-generated data (no lake dataset): {', '.join(m.split(':')[1] for m in idle_models)}.")
            out.append("")
        for kind, title in titles.items():
            keys = sorted(k for k in idx if k.startswith(kind + ":"))
            if not keys:
                continue
            out += [f"## {title}", ""]
            for k in keys:
                out.append(f"### `{k.split(':', 1)[1]}`")
                out += ["| dataset | provenance | how it is used |", "|---|---|---|"]
                for ds, prov, use in sorted(idx[k]):
                    out.append(f"| `{ds}` | {prov} | {use} |")
                out.append("")
        Path(a.md).write_text("\n".join(out), encoding="utf-8")
        print(f"wrote {a.md}")
    print(f"lake datasets: {len(lake)} | registry entries: {len(entries)} | errors: {len(errors)}")
    if idle_models:
        print("models with no training/eval data registered:", ", ".join(idle_models))
    for e in errors:
        print("  ", e)
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
