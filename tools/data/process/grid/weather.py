"""Open-Meteo hourly weather per SLDC anchor city -> data/processed/weather/hourly.

Usage: .venv/Scripts/python -I tools/data/process/grid/weather.py
One JSON per control-area code (data/raw/weather_open_meteo/<CODE>.json, timezone Asia/Kolkata). ts stored UTC.
"""
from __future__ import annotations

import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import _lake as L  # noqa: E402

VERSION = "1.0.0"
SCRIPT = "tools/data/process/grid/weather.py"
SRC = L.RAW / "weather_open_meteo"
VARS = ["temperature_2m", "relative_humidity_2m", "apparent_temperature", "precipitation", "wind_speed_10m", "shortwave_radiation"]


def main() -> None:
    t0 = time.time()
    con = L.connect()
    files = sorted(SRC.glob("*.json"))
    cols = ", ".join(f"unnest(hourly.{v})::FLOAT AS {v}" for v in VARS)
    for k, p in enumerate(files):  # one file at a time keeps the multi-unnest under the memory limit
        con.execute(f"""{'CREATE OR REPLACE TEMP TABLE w AS' if k == 0 else 'INSERT INTO w'}
            SELECT '{p.stem}' AS code, latitude::DOUBLE AS lat, longitude::DOUBLE AS lon,
                   elevation::FLOAT AS elevation_m, unnest(hourly.time) AS t_local, {cols}
            FROM read_json('{p.as_posix()}', maximum_object_size=200000000)""").fetchall()
    con.execute(f"CREATE OR REPLACE TEMP TABLE s AS SELECT code, state_ut AS state, rldc FROM read_csv('{(L.SEED / 'sldcs.csv').as_posix()}')").fetchall()
    rows_in = con.execute("SELECT count(*) FROM w").fetchall()[0][0]
    d = L.dataset_dir("weather", "hourly")
    sql = f"""SELECT w.code, s.state, s.rldc, timezone('Asia/Kolkata', strptime(t_local, '%Y-%m-%dT%H:%M')) AS ts, w.lon, w.lat, w.elevation_m,
              {', '.join(VARS)} FROM w LEFT JOIN s USING (code)"""
    n = L.write_sorted(con, sql, d, "code, ts")
    T = f"read_parquet('{d.as_posix()}/*.parquet')"
    ch = L.Checks()
    ch.add("rows_equal_source", n == rows_in, rows=n)
    ch.add("37_anchors", con.execute(f"SELECT count(DISTINCT code) FROM {T}").fetchall()[0][0] == len(files) == 37)
    bad = con.execute(f"SELECT count(*) FROM (SELECT code, ts::DATE d, count(*) c FROM {T} GROUP BY ALL HAVING c <> 24)").fetchall()[0][0]
    ch.add("DV6_24_rows_per_day", bad <= 37 * 2, code_days_not_24=bad, note="first/last UTC day are partial by construction")
    dup = con.execute(f"SELECT count(*) FROM (SELECT code, ts FROM {T} GROUP BY ALL HAVING count(*)>1)").fetchall()[0][0]
    ch.add("no_duplicate_code_ts", dup == 0, duplicates=dup)
    lo, hi, tmin, tmax, hmin, hmax = con.execute(f"SELECT min(ts), max(ts), min(temperature_2m), max(temperature_2m), min(relative_humidity_2m), max(relative_humidity_2m) FROM {T}").fetchall()[0]
    ch.add("no_future_timestamps", str(hi) <= "2026-11-01", min=lo, max=hi)
    ch.add("temperature_bounds_-40_55C", tmin >= -40 and tmax <= 55, min=tmin, max=tmax)
    ch.add("humidity_0_100", hmin >= 0 and hmax <= 100)
    ch.add("state_mapped", con.execute(f"SELECT count(*) FROM {T} WHERE state IS NULL").fetchall()[0][0] == 0)
    L.bbox_check(con, d, ch)
    ch.write(d, {"null_pct": L.null_pct(con, d)})
    L.write_schema(con, d, {"code": (None, "SLDC/control-area code (data/seed/sldcs.csv)"), "ts": ("UTC", "Hour (source local IST)"),
                            "temperature_2m": ("degC", ""), "relative_humidity_2m": ("%", ""), "apparent_temperature": ("degC", ""),
                            "precipitation": ("mm", "Hourly sum"), "wind_speed_10m": ("km/h", ""), "shortwave_radiation": ("W/m2", "Mean over preceding hour"),
                            "lon": ("deg", "Anchor city"), "lat": ("deg", "Anchor city")}, {"primary_key": ["code", "ts"], "sort_key": ["code", "ts"]})
    L.write_manifest(d, [L.source_entry(p) for p in files], rows_in, n, SCRIPT, VERSION)
    print(L.summary_line(d, n), f"{time.time()-t0:.0f}s peak={L.peak_rss_mb()}MB")


if __name__ == "__main__":
    main()
