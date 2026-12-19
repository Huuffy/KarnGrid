"""Move an explicit list of data paths (files or folders) to the archive: copy, verify file count and bytes, then delete
the source. Appends to <dest>/ARCHIVE_MANIFEST.json with the reason and how to restore. Anything that fails
verification stays in place. Companion to archive_raw.py (which follows the deletion plan).

Usage: .venv/Scripts/python tools/data/archive_paths.py --root C:/.../dj_geo --dest D:/t/karna_archive \
         --item "data/raw/osm|why|restore" [--item ...] [--dry-run]
"""
import argparse
import json
import shutil
import time
from pathlib import Path


def stats(p: Path) -> tuple[int, int]:
    if p.is_file():
        return 1, p.stat().st_size
    files = [f for f in p.rglob("*") if f.is_file()]
    return len(files), sum(f.stat().st_size for f in files)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", required=True)
    ap.add_argument("--dest", required=True)
    ap.add_argument("--item", action="append", required=True, help="path|reason|how to restore")
    ap.add_argument("--dry-run", action="store_true")
    a = ap.parse_args()
    root, dest = Path(a.root), Path(a.dest)
    man_path = dest / "ARCHIVE_MANIFEST.json"
    manifest = json.loads(man_path.read_text(encoding="utf-8")) if man_path.exists() else []
    moved = failed = 0
    for spec in a.item:
        rel, why, restore = (spec.split("|") + ["", ""])[:3]
        src = root / rel
        if not src.exists():
            print(f"skip (not found) {rel}")
            continue
        n, b = stats(src)
        dst = dest / rel
        print(f"{'would move' if a.dry_run else 'moving'} {rel}: {n} files, {b / 1e6:.1f} MB")
        if a.dry_run:
            continue
        dst.parent.mkdir(parents=True, exist_ok=True)
        if src.is_file():
            shutil.copy2(src, dst)
        else:
            shutil.copytree(src, dst, dirs_exist_ok=True)
        if stats(dst) != (n, b):
            print(f"  VERIFY FAILED, source kept: {rel}")
            failed += 1
            continue
        if src.is_file():
            src.unlink()
        else:
            shutil.rmtree(src)
        manifest.append({"path": rel, "files": n, "bytes": b, "moved_to": str(dst), "moved_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
                         "reason": why, "restore": restore})
        moved += 1
    if not a.dry_run:
        dest.mkdir(parents=True, exist_ok=True)
        man_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print(f"moved {moved}, failed {failed}")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
