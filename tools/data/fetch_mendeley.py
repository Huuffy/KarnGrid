"""Download every file of a public Mendeley Data dataset and verify its SHA-256.

Usage: python tools/data/fetch_mendeley.py <dataset_id> <out_dir> [only_filename ...]
"""
import hashlib
import json
import sys
import urllib.request
from pathlib import Path

UA = "Karna-research/0.1 (+https://github.com/Huuffy)"


def get(url: str) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    with urllib.request.urlopen(req, timeout=120) as r:
        return r.read()


def main(dataset_id: str, out_dir: str, only: list[str] | None = None) -> int:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    meta = json.loads(get(f"https://data.mendeley.com/public-api/datasets/{dataset_id}"))
    (out / "_metadata.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
    failures = 0
    for f in meta.get("files", []):
        name = f["filename"]
        if only and name not in only:
            continue
        cd = f["content_details"]
        target = out / name
        if target.exists() and hashlib.sha256(target.read_bytes()).hexdigest() == cd["sha256_hash"]:
            print(f"skip  {name} (verified)")
            continue
        data = get(cd["download_url"])
        digest = hashlib.sha256(data).hexdigest()
        ok = digest == cd["sha256_hash"]
        target.write_bytes(data)
        failures += 0 if ok else 1
        print(f"{'ok   ' if ok else 'BAD  '} {name} {len(data):,} bytes")
    print(f"{meta['name']!r}: {len(meta.get('files', []))} files, {failures} hash failures")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1], sys.argv[2], sys.argv[3:] or None))
