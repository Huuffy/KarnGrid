"""NERLDC 1 s PMU frequency (Mendeley bvwh9d6227 v4, 'Frequency Data IV.csv') -> data/processed/ops/pmu_freq_1s.

Usage: .venv/Scripts/python -I tools/data/process/grid/pmu_freq.py
Source timestamps are IST -> stored UTC. Blank readings stay NULL (0.25%). Partitioned by month (IST).
"""
from __future__ import annotations

import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import _lake as L  # noqa: E402

VERSION = "1.0.0"
SCRIPT = "tools/data/process/grid/pmu_freq.py"
SRC = L.RAW / "pmu_freq_1s_nerldc" / "Frequency Data IV.csv"


def main() -> None:
    t0 = time.time()
    con = L.connect()
    rows_in = con.execute(f"SELECT count(*) FROM read_csv('{SRC.as_posix()}', header=true)").fetchall()[0][0]
    d = L.dataset_dir("ops", "pmu_freq_1s")
    sql = f"""SELECT timezone('Asia/Kolkata', STARTDATE::TIMESTAMP) AS ts, CASE WHEN isnan(TRY_CAST(MeasurementData1hz AS FLOAT)) THEN NULL ELSE TRY_CAST(MeasurementData1hz AS FLOAT) END AS hz,
                     strftime(STARTDATE::TIMESTAMP, '%Y-%m') AS month
              FROM read_csv('{SRC.as_posix()}', header=true, all_varchar=true)"""
    n = L.write_sorted(con, sql, d, "ts", partition_by="month")
    T = f"read_parquet('{d.as_posix()}/**/*.parquet', hive_partitioning=true)"
    ch = L.Checks()
    ch.add("rows_vs_08_13651200", n == rows_in == 13651200, rows=n, source=rows_in)
    lo, hi, mn, mx, avg, sd, nulls, inband = con.execute(
        f"SELECT min(ts), max(ts), min(hz), max(hz), avg(hz), stddev(hz), avg((hz IS NULL)::INT)*100, "
        f"avg((hz BETWEEN 49.90 AND 50.05)::INT) FILTER (WHERE hz IS NOT NULL)*100 FROM {T}").fetchall()[0]
    ch.add("time_range_2022-09-01_2023-02-05", str(lo)[:10] in ("2022-08-31", "2022-09-01") and str(hi)[:10] == "2023-02-05", min=lo, max=hi)
    ch.add("hz_bounds_vs_08", 49.3 < mn and mx < 50.6, min=mn, max=mx, mean=avg, sd=sd)
    ch.add("blank_pct_le_0.5", nulls <= 0.5, null_pct=round(nulls, 3))
    ch.add("iegc_band_pct_approx_70", 65 <= inband <= 75, in_band_pct=round(inband, 2))
    gaps = con.execute(f"SELECT count(*) FILTER (WHERE g > 5), max(g) FROM (SELECT date_diff('second', lag(ts) OVER (ORDER BY ts), ts) g FROM {T})").fetchall()[0]
    ch.add("no_gaps_over_5s_and_monotonic", gaps[0] == 0, gaps_over_5s=gaps[0], max_gap_s=gaps[1])
    ch.write(d, {})
    L.write_schema(con, d, {"ts": ("UTC", "Sample time (source IST)"), "hz": ("Hz", "PMU frequency, NERLDC"), "month": (None, "Partition (IST yyyy-mm)")},
                   {"primary_key": ["ts"], "sort_key": ["ts"], "partition": "month"})
    L.write_manifest(d, [L.source_entry(SRC)], rows_in, n, SCRIPT, VERSION)
    print(L.summary_line(d, n), f"{time.time()-t0:.0f}s peak={L.peak_rss_mb()}MB")


if __name__ == "__main__":
    main()
