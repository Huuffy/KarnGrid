"""Fetch public Grid-India (NLDC) report files via the grid-india.in file API.

Polite by design: one request at a time, a fixed delay, skips files already on disk,
identifying User-Agent. Never retries around 403/429/503.

Usage:
  .venv/Scripts/python -I tools/data/fetch_grid_india.py DAILY_FREQUENCY_PROFILE --from 2025-11 --to 2026-10 --out data/raw/grid_india/frequency_pdf
  .venv/Scripts/python -I tools/data/fetch_grid_india.py DAILY_PSP_REPORT --from 2025-11 --to 2026-10 --ext .xls --out data/raw/grid_india/psp_xls
  .venv/Scripts/python -I tools/data/fetch_grid_india.py MONTHLY_GRID_DISTURBANCE --from 2016-04 --to 2026-10 --out data/raw/grid_india/grid_disturbance
"""
import argparse
import json
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

API = "https://webapi.grid-india.in/api/v1/file"
CDN = "https://webcdn.grid-india.in/"
UA = "Karna-research/0.1 (+https://github.com/Huuffy)"
DELAY_S = 3.0
NET_RETRIES = 3
NET_BACKOFF_S = 60


def with_retry(fn, *args):
    """Retry transient network faults (DNS, resets, timeouts). HTTP status errors are NOT retried."""
    for attempt in range(NET_RETRIES + 1):
        try:
            return fn(*args)
        except urllib.error.HTTPError:
            raise
        except (urllib.error.URLError, ConnectionError, TimeoutError, OSError) as e:
            if attempt == NET_RETRIES:
                raise
            print(f"  network error ({e}); retry {attempt + 1}/{NET_RETRIES} in {NET_BACKOFF_S}s", flush=True)
            time.sleep(NET_BACKOFF_S)


def fy_of(year: int, month: int) -> str:
    start = year if month >= 4 else year - 1
    return f"{start}-{str(start + 1)[2:]}"


def months(frm: str, to: str):
    y, m = map(int, frm.split("-"))
    ye, me = map(int, to.split("-"))
    while (y, m) <= (ye, me):
        yield y, m
        m += 1
        if m == 13:
            y, m = y + 1, 1


def post(body: dict) -> dict:
    req = urllib.request.Request(API, data=json.dumps(body).encode(), method="POST",
                                 headers={"User-Agent": UA, "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.loads(r.read())


def download(path: str, target: Path) -> int:
    url = CDN + urllib.parse.quote(urllib.parse.unquote(path), safe="/")
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    with urllib.request.urlopen(req, timeout=120) as r:
        data = r.read()
    target.write_bytes(data)
    return len(data)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("file_type")
    ap.add_argument("--from", dest="frm", required=True, help="YYYY-MM")
    ap.add_argument("--to", required=True, help="YYYY-MM")
    ap.add_argument("--ext", default="", help="only keep files with this extension, e.g. .xls")
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    manifest_path = out / "_manifest.jsonl"
    got = skipped = failed = 0
    for y, m in months(a.frm, a.to):
        try:
            res = with_retry(post, {"_source": "GRDW", "_type": a.file_type, "_fileDate": fy_of(y, m), "_month": f"{m:02d}"})
        except urllib.error.HTTPError as e:
            print(f"list {y}-{m:02d}: HTTP {e.code}; stopping (no retry)")
            return 1
        except (urllib.error.URLError, OSError) as e:
            print(f"list {y}-{m:02d}: network failed after retries ({e}); skipping month")
            failed += 1
            continue
        files = res.get("retData") or []
        time.sleep(DELAY_S)
        for f in files:
            path = f["FilePath"]
            name = Path(urllib.parse.unquote(path)).name
            if a.ext and not name.lower().endswith(a.ext):
                continue
            target = out / name
            if target.exists() and target.stat().st_size > 0:
                skipped += 1
                continue
            try:
                size = with_retry(download, path, target)
                got += 1
                with manifest_path.open("a", encoding="utf-8") as mf:
                    mf.write(json.dumps({"file": name, "title": f.get("Title_"), "date": f.get("Field2"),
                                         "bytes": size, "source": CDN + path}) + "\n")
            except urllib.error.HTTPError as e:
                failed += 1
                print(f"  {name}: HTTP {e.code}")
                if e.code in (403, 429, 503):
                    print("  server pushing back; stopping")
                    return 1
            except (urllib.error.URLError, OSError) as e:
                failed += 1
                print(f"  {name}: network failed after retries ({e}); skipping")
                target.unlink(missing_ok=True)
            time.sleep(DELAY_S)
        print(f"{y}-{m:02d}: {len(files)} listed, total got={got} skipped={skipped} failed={failed}", flush=True)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
