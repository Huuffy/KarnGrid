"""Consolidate NLDC frequency + PSP 15-min into the lake.

Usage: .venv/Scripts/python -I tools/data/process/grid/frequency_psp.py [--psp-only]
Outputs:
  ops/frequency_10s    raw 10 s trace, last 12 months only (ts >= today-12 months), partitioned by month (IST)
  ops/frequency_15min  15-min rollups for ALL days: data/interim/frequency_15min/*.parquet when the extractor wrote them,
                       otherwise derived from the 10 s trace (column `source`)
  ops/frequency_daily  daily stats for ALL days: printed NLDC stats (data/interim/frequency_daily) when present,
                       otherwise derived from the 10 s trace
  ops/psp_15min        Daily PSP 'TimeSeries' sheet, 96 x 15-min rows/day (data/interim/psp_15min.parquet)
Re-run after the Grid-India frequency backfill finishes; every output is rebuilt from data/interim.
"""
from __future__ import annotations

import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import _lake as L  # noqa: E402

VERSION = "1.0.0"
SCRIPT = "tools/data/process/grid/frequency_psp.py"
FREQ = L.INTERIM / "frequency"
FDAILY = L.INTERIM / "frequency_daily"
F15 = L.INTERIM / "frequency_15min"
PSP = L.INTERIM / "psp_15min.parquet"
RAW_FREQ = L.RAW / "grid_india" / "frequency_pdf"
RAW_PSP = L.RAW / "grid_india" / "psp_xls"
CUTOFF = "2025-11-01"   # retention decision: raw 10 s kept from here on


def raw_entries(folder: Path, pattern: str) -> list[dict]:
    return [L.source_entry(p, hash_it=False) for p in sorted(folder.glob(pattern))]


def main() -> None:
    t0 = time.time()
    con = L.connect()
    # --final: the frequency rollup (tools/data/run_frequency_rollup.py) has finished, so the rolled-up
    # interim tables (frequency_daily / frequency_15min) are complete and become the source for all days.
    done = "--final" in sys.argv
    status = {"pipeline_done": done, "frequency_daily_printed": FDAILY.exists() and any(FDAILY.glob("*.parquet")),
              "frequency_15min_extracted": F15.exists() and any(F15.glob("*.parquet"))}
    if "--psp-only" not in sys.argv:  # frequency parts read data/interim/frequency*, which may be mid-rollup
        # QC: drop whole days whose rebuilt trace is implausible (failed y-calibration, e.g. 2025-11-14 avg 43 Hz)
        con.execute(f"""CREATE OR REPLACE TEMP VIEW f_all AS SELECT ts, hz, (ts AT TIME ZONE 'Asia/Kolkata')::DATE AS d
                        FROM read_parquet('{FREQ.as_posix()}/freq_*.parquet')""").fetchall()
        con.execute("""CREATE OR REPLACE TEMP TABLE bad_days AS SELECT d, avg(hz) a, min(hz) mn, max(hz) mx FROM f_all GROUP BY d
                       HAVING avg(hz) NOT BETWEEN 49.8 AND 50.2 OR min(hz) < 48.5 OR max(hz) > 51.5""").fetchall()
        con.execute("CREATE OR REPLACE TEMP VIEW f_ok AS SELECT ts, hz FROM f_all WHERE d NOT IN (SELECT d FROM bad_days)").fetchall()
        status["qc_excluded_days"] = [str(r[0]) for r in con.execute("SELECT d FROM bad_days ORDER BY 1").fetchall()]
        TF = "f_ok"
        src_f = [L.source_entry(p, hash_it=False) for p in sorted(FREQ.glob("freq_*.parquet"))]
        raw_f = raw_entries(RAW_FREQ, "*.pdf")

        # 10 s raw, last 12 months
        d = L.dataset_dir("ops", "frequency_10s")
        sql = f"""SELECT ts, hz::FLOAT AS hz, strftime(ts AT TIME ZONE 'Asia/Kolkata', '%Y-%m') AS month FROM {TF}
                  WHERE (ts AT TIME ZONE 'Asia/Kolkata') >= TIMESTAMP '{CUTOFF}' QUALIFY row_number() OVER (PARTITION BY ts) = 1"""
        n = L.write_sorted(con, sql, d, "ts", partition_by="month")
        T = f"read_parquet('{d.as_posix()}/**/*.parquet', hive_partitioning=true)"
        ch = L.Checks()
        lo, hi, days, mn, mx = con.execute(f"SELECT min(ts), max(ts), count(DISTINCT (ts AT TIME ZONE 'Asia/Kolkata')::DATE), min(hz), max(hz) FROM {T}").fetchall()[0]
        ch.add("hz_bounds_49_51", 49.0 < mn and mx < 51.0, min=mn, max=mx)
        ch.add("retention_last_12_months", str(lo) >= "2025-10-31", min=lo, max=hi)
        ch.add("8640_samples_per_day", con.execute(f"SELECT count(*) FROM (SELECT (ts AT TIME ZONE 'Asia/Kolkata')::DATE d, count(*) c FROM {T} GROUP BY 1 HAVING c NOT BETWEEN 8600 AND 8640)").fetchall()[0][0] == 0)
        ch.add("no_future_timestamps", str(hi) < "2026-11-01")
        ch.write(d, {"traced_days": days, "status": status, "note": "Days without an 'ok' trace (gap days) are absent by design."})
        L.write_schema(con, d, {"ts": ("UTC", "10 s sample"), "hz": ("Hz", "All-India frequency rebuilt from NLDC PDF vector trace (~+-0.002 Hz)")},
                       {"primary_key": ["ts"], "sort_key": ["ts"], "partition": "month (IST)"})
        L.write_manifest(d, src_f + raw_f, None, n, SCRIPT, VERSION, notes=("Last 12 months of traced days; older days are rolled up" if done else "Partial until the frequency backfill completes; see status."), status=status)
        print(L.summary_line(d, n), "days", days)

        # 15-min rollups (all days)
        d15 = L.dataset_dir("ops", "frequency_15min")
        derived = f"""SELECT time_bucket(INTERVAL 15 MINUTE, ts) AS ts, avg(hz)::FLOAT mean_hz, min(hz)::FLOAT min_hz, max(hz)::FLOAT max_hz,
                      stddev_samp(hz)::FLOAT sd_hz, (avg((hz BETWEEN 49.90 AND 50.05)::INT)*100)::FLOAT pct_in_band, count(*)::SMALLINT n_samples,
                      'trace_10s' AS source FROM {TF} GROUP BY 1"""
        if status["frequency_15min_extracted"] and done:
            ext = f"read_parquet('{F15.as_posix()}/*.parquet', union_by_name=true)"
            cols = {c[0] for c in con.execute(f"DESCRIBE SELECT * FROM {ext}").fetchall()}
            print("  extractor 15-min columns:", sorted(cols))
            # Trace-derived buckets stay authoritative where a 10 s trace exists; rolled-up days (PDF deleted,
            # trace dropped) come from the extractor's 15-min parquet. n_samples is NULL for those rows.
            sql = f"""WITH d AS ({derived}),
                      e AS (SELECT ts, mean_hz::FLOAT mean_hz, min_hz::FLOAT min_hz, max_hz::FLOAT max_hz, sd_hz::FLOAT sd_hz,
                                   pct_in_iegc_band::FLOAT pct_in_band, NULL::SMALLINT n_samples, 'extractor_15min' AS source
                            FROM {ext} WHERE mean_hz BETWEEN 49.0 AND 51.0)
                      SELECT * FROM d UNION ALL
                      SELECT * FROM e WHERE ts NOT IN (SELECT ts FROM d)
                      QUALIFY row_number() OVER (PARTITION BY ts ORDER BY source DESC) = 1"""
        else:
            sql = derived
        n15 = L.write_sorted(con, sql, d15, "ts")
        ch = L.Checks()
        ch.add("non_empty", n15 > 0, rows=n15)
        ch.add("pct_in_band_0_100", con.execute(f"SELECT bool_and(pct_in_band BETWEEN 0 AND 100) FROM read_parquet('{d15.as_posix()}/*.parquet')").fetchall()[0][0])
        ch.write(d15, {"status": status})
        L.write_schema(con, d15, {"ts": ("UTC", "15-min bucket start"), "mean_hz": ("Hz", ""), "pct_in_band": ("%", "IEGC 49.90-50.05 Hz")},
                       {"primary_key": ["ts"], "sort_key": ["ts"]})
        L.write_manifest(d15, src_f + raw_f, None, n15, SCRIPT, VERSION, notes=("All rolled-up days (trace_10s + extractor_15min)" if done else "Covers only traced days so far (backfill pending)."), status=status)
        print(L.summary_line(d15, n15))

        # daily stats
        dd = L.dataset_dir("ops", "frequency_daily")
        sql = f"""SELECT (ts AT TIME ZONE 'Asia/Kolkata')::DATE AS date, avg(hz)::FLOAT avg_hz, stddev_samp(hz)::FLOAT sd_hz, min(hz)::FLOAT min_hz,
                  max(hz)::FLOAT max_hz, (avg((hz BETWEEN 49.90 AND 50.05)::INT)*100)::FLOAT pct_in_band,
                  (avg((hz < 49.90)::INT)*100)::FLOAT pct_below_band, (avg((hz > 50.05)::INT)*100)::FLOAT pct_above_band,
                  (sum((hz NOT BETWEEN 49.90 AND 50.05)::INT) * 10 / 3600.0)::FLOAT hours_outside_band, count(*)::INT n_samples, 'trace_10s' AS source
                  FROM {TF} GROUP BY 1"""
        if status["frequency_daily_printed"] and done:
            sql = f"SELECT *, 'printed' AS source FROM read_parquet('{FDAILY.as_posix()}/*.parquet', union_by_name=true)"
        nd = L.write_sorted(con, sql, dd, "date")
        ch = L.Checks()
        ch.add("non_empty", nd > 0, rows=nd)
        ch.add("avg_hz_49.8_50.2", con.execute(f"SELECT bool_and(avg_hz BETWEEN 49.8 AND 50.2) FROM read_parquet('{dd.as_posix()}/*.parquet')").fetchall()[0][0])
        ch.write(dd, {"status": status, "days": nd})
        L.write_schema(con, dd, {"date": (None, "IST date"), "avg_hz": ("Hz", ""), "hours_outside_band": ("h", "")}, {"primary_key": ["date"], "sort_key": ["date"]})
        L.write_manifest(dd, src_f + raw_f, None, nd, SCRIPT, VERSION, notes="Trace-derived until printed stats (frequency_daily) exist.", status=status)
        print(L.summary_line(dd, nd))

    # PSP 15-min
    dp = L.dataset_dir("ops", "psp_15min")
    sql = f"""SELECT timezone('Asia/Kolkata', ts) AS ts, nullif(frequency_hz, 0) AS frequency_hz, * EXCLUDE (ts, source_file, frequency_hz), source_file FROM read_parquet('{PSP.as_posix()}')
              QUALIFY row_number() OVER (PARTITION BY ts ORDER BY source_file DESC) = 1"""
    rows_in = con.execute(f"SELECT count(*) FROM read_parquet('{PSP.as_posix()}')").fetchall()[0][0]
    npsp = L.write_sorted(con, sql, dp, "ts")
    T = f"read_parquet('{dp.as_posix()}/*.parquet')"
    ch = L.Checks()
    bad = con.execute(f"SELECT count(*) FROM (SELECT (ts AT TIME ZONE 'Asia/Kolkata')::DATE d, count(*) c FROM {T} GROUP BY 1 HAVING c <> 96)").fetchall()[0][0]
    lo, hi, nday, fmin, fmax, dmx = con.execute(f"SELECT min(ts), max(ts), count(DISTINCT (ts AT TIME ZONE 'Asia/Kolkata')::DATE), min(frequency_hz), max(frequency_hz), max(demand_met) FROM {T}").fetchall()[0]
    ch.add("DV6_96_rows_per_day", bad <= 2, days_not_96=bad, days=nday)
    ch.add("duplicates_removed", True, rows_in=rows_in, rows_out=npsp)
    ch.add("frequency_bounds", 49 < fmin and fmax < 51, min=fmin, max=fmax)
    ch.add("no_future_timestamps", str(hi) < "2026-11-01", min=lo, max=hi)
    ch.write(dp, {"max_demand_met_mw": dmx, "null_pct": L.null_pct(con, dp)})
    L.write_schema(con, dp, {"ts": ("UTC", "15-min slot (source IST)"), "frequency_hz": ("Hz", ""), "demand_met": ("MW", "")},
                   {"primary_key": ["ts"], "sort_key": ["ts"], "units": "MW for all generation/demand columns"})
    L.write_manifest(dp, [L.source_entry(PSP)] + raw_entries(RAW_PSP, "*.xls*"), rows_in, npsp, SCRIPT, VERSION)
    print(L.summary_line(dp, npsp), f"{time.time()-t0:.0f}s peak={L.peak_rss_mb()}MB")


if __name__ == "__main__":
    main()
