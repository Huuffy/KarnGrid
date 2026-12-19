"""Fetch hourly historical weather (Open-Meteo archive API, CC BY 4.0) for each SLDC anchor city.

Usage: .venv/Scripts/python -I tools/data/fetch_open_meteo.py --start 2021-09-01 --end 2026-10-30
Writes data/raw/weather_open_meteo/<code>.json (one file per state/UT anchor) and skips existing files.
"""
import argparse
import csv
import json
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
UA = "Karna-research/0.1 (+https://github.com/Huuffy)"
VARS = "temperature_2m,relative_humidity_2m,apparent_temperature,precipitation,wind_speed_10m,shortwave_radiation"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--start", required=True)
    ap.add_argument("--end", required=True)
    ap.add_argument("--out", default=str(ROOT / "data" / "raw" / "weather_open_meteo"))
    a = ap.parse_args()
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    rows = list(csv.DictReader((ROOT / "data" / "seed" / "sldcs.csv").open(encoding="utf-8")))
    failed = 0
    for r in rows:
        if not r.get("lat") or not r.get("lon"):
            continue
        target = out / f"{r['code']}.json"
        if target.exists():
            continue
        q = urllib.parse.urlencode({"latitude": r["lat"], "longitude": r["lon"], "start_date": a.start,
                                    "end_date": a.end, "hourly": VARS, "timezone": "Asia/Kolkata"})
        req = urllib.request.Request(f"https://archive-api.open-meteo.com/v1/archive?{q}", headers={"User-Agent": UA})
        try:
            with urllib.request.urlopen(req, timeout=180) as resp:
                data = json.loads(resp.read())
        except urllib.error.HTTPError as e:
            failed += 1
            print(f"{r['code']}: HTTP {e.code} {e.read()[:200]!r}")
            if e.code == 429:
                print("rate limited; stopping")
                return 1
            continue
        data["_anchor"] = {"code": r["code"], "state_ut": r["state_ut"], "city": r["sldc_city"]}
        target.write_text(json.dumps(data), encoding="utf-8")
        print(f"{r['code']:6} {r['state_ut'][:28]:28} hours={len(data['hourly']['time']):,}", flush=True)
        time.sleep(3)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
