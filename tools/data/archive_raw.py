"""Move every folder marked safe_to_move in data/processed/_deletion_plan_combined.json to an archive location.

Copy first, verify file count and total bytes match, then remove the source. A folder that fails
verification is left in place and reported. Writes <dest>/ARCHIVE_MANIFEST.json (appends on re-run).

Usage: .venv/Scripts/python tools/data/archive_raw.py --dest D:/t/karna_archive [--dry-run]
"""
import argparse, json, shutil, sys, time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def _clear_readonly(func, path, _exc):
    """git pack files are read-only on Windows; clear the flag and retry the removal."""
    import os, stat
    os.chmod(path, stat.S_IWRITE)
    func(path)


def rmtree(p: Path) -> None:
    shutil.rmtree(p, onexc=_clear_readonly)


def stats(p: Path) -> tuple[int, int]:
    files = [f for f in p.rglob("*") if f.is_file()]
    return len(files), sum(f.stat().st_size for f in files)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dest", required=True)
    ap.add_argument("--dry-run", action="store_true")
    a = ap.parse_args()
    dest = Path(a.dest)
    plan = json.loads((ROOT / "data/processed/_deletion_plan_combined.json").read_text(encoding="utf-8"))
    items = [x for x in plan["raw_folders"] + plan["interim_folders"] if x["safe_to_move"]]
    man_path = dest / "ARCHIVE_MANIFEST.json"
    manifest = json.loads(man_path.read_text(encoding="utf-8")) if man_path.exists() else []
    failed = 0
    for x in items:
        src = ROOT / x["path"]
        if not src.exists():
            print(f"skip (already gone) {x['path']}")
            continue
        n, b = stats(src)
        tgt = dest / x["path"]
        print(f"{'would move' if a.dry_run else 'moving'} {x['path']}  {n} files  {b/1e6:,.0f} MB", flush=True)
        if a.dry_run:
            continue
        if tgt.exists():
            rmtree(tgt)  # stale partial copy from an interrupted run
        tgt.parent.mkdir(parents=True, exist_ok=True)
        shutil.copytree(src, tgt)
        n2, b2 = stats(tgt)
        if (n2, b2) != (n, b):
            print(f"  VERIFY FAILED {x['path']}: src {n}/{b} vs dest {n2}/{b2}; source kept", flush=True)
            failed += 1
            continue
        rmtree(src)
        manifest.append({"path": x["path"], "files": n, "bytes": b, "archived_to": str(tgt),
                         "moved_at": time.strftime("%Y-%m-%dT%H:%M:%S"), "reason": x["reason"],
                         "refetch_example": x.get("refetch_example")})
        man_path.write_text(json.dumps(manifest, indent=1), encoding="utf-8")
    print(f"done; failures={failed}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
