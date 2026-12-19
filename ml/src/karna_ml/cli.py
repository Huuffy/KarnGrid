"""CLI: python -m karna_ml train <M#|all> | eval [M#...] | list

train   trains one model (or all, sequentially: one job at a time per the RAM rules) and registers it
eval    re-checks every registered model's gates from its metrics.json + SHA256SUMS; exit 1 if any trained model fails
list    prints the registry
"""
from __future__ import annotations

import argparse
import json
import sys

from . import artefacts as A
from . import core as C


def _order() -> list[str]:
    from .models import MODELS
    return list(MODELS)


def cmd_train(names: list[str]) -> int:
    from .models import MODELS
    todo = _order() if names == ["all"] else names
    bad = [n for n in todo if n not in MODELS]
    if bad:
        print(f"unknown model(s): {bad}; known: {list(MODELS)}")
        return 2
    rc = 0
    for n in todo:
        try:
            C.run(n)
        except Exception as e:  # keep going with the other models, report at the end
            import traceback
            traceback.print_exc()
            print(f"!! {n} failed: {e}")
            rc = 1
    return rc


def cmd_eval(names: list[str]) -> int:
    reg = A.load_registry()["models"]
    from .models import MODELS
    rc = 0
    for n, e in sorted(reg.items(), key=lambda kv: (len(kv[0]), kv[0])):
        if names and n not in names:
            continue
        d = A.ARTEFACTS.parent.parent / e["artefact_dir"] if e.get("artefact_dir") else None
        integrity = A.verify_shasums(d) if d and d.exists() else None
        if d and (d / "metrics.json").exists() and n in MODELS:
            m = A.read_json(d / "metrics.json")
            gates = [g.evaluate(m) for g in MODELS[n].gates]
        else:
            gates = e.get("gates", [])
        decided = [g["pass"] for g in gates if g["pass"] is not None]
        ok = all(decided) if decided else None
        status = e.get("status")
        flag = "PASS" if ok and len(decided) == len(gates) else ("FAIL" if ok is False else "PENDING")
        if status == "trained" and ok is False:
            rc = 1
        if integrity is False:
            rc = 1
            flag += " (sha256 mismatch!)"
        print(f"{n:5s} {status:18s} {flag:8s} " + "; ".join(
            f"{g['metric']}={_f(g['value'])}{g['op']}{_f(g['target'])}" for g in gates))
    return rc


def _f(v):
    return f"{v:.4f}" if isinstance(v, float) else str(v)


def cmd_list() -> int:
    reg = A.load_registry()["models"]
    for n, e in sorted(reg.items(), key=lambda kv: (len(kv[0]), kv[0])):
        print(f"{n:5s} v{e['version']:3s} {e['status']:18s} gate_pass={str(e['gate_pass']):5s} {e['title']}  "
              f"{json.dumps(e.get('metrics_headline'), default=str)[:160]}")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="karna_ml")
    sub = ap.add_subparsers(dest="cmd", required=True)
    t = sub.add_parser("train")
    t.add_argument("models", nargs="+")
    e = sub.add_parser("eval")
    e.add_argument("models", nargs="*")
    sub.add_parser("list")
    sub.add_parser("cards")
    a = ap.parse_args(argv)
    if a.cmd == "cards":
        from .cards import write_all
        print("wrote", ", ".join(write_all()))
        return 0
    if a.cmd == "train":
        return cmd_train(a.models)
    if a.cmd == "eval":
        return cmd_eval(a.models)
    return cmd_list()


if __name__ == "__main__":
    sys.exit(main())
