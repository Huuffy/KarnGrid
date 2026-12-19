"""NLDC SCADA exports (Mendeley y58jknpgs8) -> data/processed/ops/{nldc_scada_1min, nldc_hourly_2024_2025}.

Usage: .venv/Scripts/python -I tools/data/process/grid/nldc_scada.py

Monthly xlsx (Sep 2021 - Dec 2023): data in 'Sheet1', SCADA point ids in row 1, tag names in row 2
(TOTAL_THM_ONLY|P, TOTAL_NLDC_HYD|P, ..., NLDC_DEMAND|P, INTRA_SYSTEM_INTERTIA, ER_Total_Inertia, SYS_IN|P).
Resolution: 5 min (2021-22 files), 10 s (2023 files). Spreadsheet-derived columns ('Solar', 'Solar+Wind', 'Total')
and 'SPARE*' columns are dropped; the raw tags are rolled up to 1-min mean/min/max (long format: ts, tag).
'January 2024- June 2025.xlsx' is a clean hourly report (5 columns); its trailing Maximum/Timestamp/Average/Sum rows are dropped.
Timestamps are IST -> stored UTC.
"""
from __future__ import annotations

import datetime as dt
import re
import sys
import time
from pathlib import Path

import pyarrow as pa
import pyarrow.parquet as pq
from python_calamine import CalamineWorkbook

sys.path.insert(0, str(Path(__file__).resolve().parent))
import _lake as L  # noqa: E402

VERSION = "1.0.0"
SCRIPT = "tools/data/process/grid/nldc_scada.py"
SRC = L.RAW / "load_hourly_mendeley"
HOURLY = SRC / "January 2024- June 2025.xlsx"
DERIVED = {"solar", "solar+wind", "wind+solar", "total", ""}
TAG_META = {"TOTAL_THM_ONLY": "All-India thermal generation (MW)", "TOTAL_NLDC_HYD": "All-India hydro generation (MW)",
            "TOTAL_NLDC_GAS": "All-India gas generation (MW)", "TOTAL_NLDC_NPC": "All-India nuclear generation (MW)",
            "ALL_INDIA_WIND": "All-India wind generation (MW)", "ALL_IND_SOLAR": "All-India solar generation (MW)",
            "NLDC_DEMAND": "All-India demand met (MW)", "INTRA_SYSTEM_INTERTIA": "Intra-system inertia (GVA.s, as exported)",
            "ER_Total_Inertia": "Eastern Region inertia (GVA.s)", "SYS_IN": "All-India system inertia (GVA.s)"}


def to_dt(v) -> dt.datetime | None:
    if isinstance(v, dt.datetime):
        return v
    if isinstance(v, dt.date):
        return dt.datetime(v.year, v.month, v.day)
    if isinstance(v, str) and v.strip():
        for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M", "%Y-%m-%d", "%d-%m-%Y %H:%M", "%d-%m-%Y %H:%M:%S"):
            try:
                return dt.datetime.strptime(v.strip(), fmt)
            except ValueError:
                pass
    return None


def fnum(v):
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


def monthly_to_long(path: Path, out: Path) -> dict:
    rows = CalamineWorkbook.from_path(str(path)).get_sheet_by_name("Sheet1").to_python()
    tags = [str(t).strip() for t in rows[1]]
    keep = [(j, re.sub(r"\|P$", "", t)) for j, t in enumerate(tags) if j > 0 and t.lower() not in DERIVED and not t.upper().startswith("SPARE")]
    ts, tg, val = [], [], []
    bad = 0
    for r in rows[2:]:
        t = to_dt(r[0])
        if t is None:
            bad += 1
            continue
        for j, name in keep:
            ts.append(t)
            tg.append(name)
            val.append(fnum(r[j]) if j < len(r) else None)
    n_ts = len(rows) - 2 - bad
    del rows
    pq.write_table(pa.table({"ts_local": pa.array(ts, pa.timestamp("s")), "tag": pa.array(tg, pa.string()), "value": pa.array(val, pa.float64())}),
                   out, compression="zstd")
    return {"file": path.name, "timestamps": n_ts, "unparsed_rows": bad, "tags": [k for _, k in keep]}


def main() -> None:
    t0 = time.time()
    con = L.connect()
    tmp = L.PROCESSED / "_duckdb_tmp" / "scada_long"
    tmp.mkdir(parents=True, exist_ok=True)
    files = sorted(p for p in SRC.glob("*.xlsx") if p != HOURLY)
    info = []
    for p in files:
        out = tmp / (p.stem.replace(" ", "_") + ".parquet")
        info.append(monthly_to_long(p, out))
        print(" ", info[-1]["file"], info[-1]["timestamps"], f"peak={L.peak_rss_mb()}MB", flush=True)
    T_in = f"read_parquet('{tmp.as_posix()}/*.parquet')"
    raw_n, raw_ts = con.execute(f"SELECT count(*), count(DISTINCT ts_local) FROM {T_in}").fetchall()[0]
    res = con.execute(f"""SELECT strftime(date_trunc('month', ts_local), '%Y-%m') m, median(d) FROM (
        SELECT ts_local, date_diff('second', lag(ts_local) OVER (ORDER BY ts_local), ts_local) d FROM (SELECT DISTINCT ts_local FROM {T_in})) GROUP BY 1 ORDER BY 1""").fetchall()

    d = L.dataset_dir("ops", "nldc_scada_1min")
    sql = f"""SELECT timezone('Asia/Kolkata', time_bucket(INTERVAL 1 MINUTE, ts_local)) AS ts, tag,
                     avg(value)::FLOAT AS mean, min(value)::FLOAT AS min, max(value)::FLOAT AS max, count(value)::SMALLINT AS n_samples
              FROM {T_in} GROUP BY tag, time_bucket(INTERVAL 1 MINUTE, ts_local)"""
    n = L.write_sorted(con, sql, d, "tag, ts")
    T = f"read_parquet('{d.as_posix()}/*.parquet')"
    ch = L.Checks()
    tot = con.execute(f"SELECT sum(n_samples) FROM {T}").fetchall()[0][0]
    nn = con.execute(f"SELECT count(value) FROM {T_in}").fetchall()[0][0]
    ch.add("samples_conserved", tot == nn, rollup_samples=tot, raw_non_null=nn)
    lo, hi = con.execute(f"SELECT min(ts), max(ts) FROM {T}").fetchall()[0]
    ch.add("time_range_2021-09_to_2023-12", str(lo) >= "2021-08-31" and str(hi) < "2024-01-01", min=lo, max=hi)
    dem = con.execute(f"SELECT min(mean), max(mean), avg((mean NOT BETWEEN 80000 AND 260000)::INT)*100 FROM {T} WHERE tag='NLDC_DEMAND'").fetchall()[0]
    ch.add("demand_outside_80-260GW_le_0.5pct", dem[2] <= 0.5, min=dem[0], max=dem[1], pct_outside=round(dem[2], 4),
           note="real SCADA dropouts kept as-is (not clipped)")
    dec22 = next((i["timestamps"] for i in info if i["file"] == "December 2022.xlsx"), None)
    ch.add("dec_2022_rows_vs_08_267840", dec22 == 267840, rows=dec22)
    ch.write(d, {"raw_cells": raw_n, "raw_timestamps": raw_ts, "median_step_s_by_month": res, "files": info,
                 "tags": dict(con.execute(f"SELECT tag, count(*) FROM {T} GROUP BY 1").fetchall())})
    L.write_schema(con, d, {"ts": ("UTC", "1-min bucket start (source IST)"), "tag": (None, "SCADA tag (|P suffix removed): " + "; ".join(f"{k}={v}" for k, v in TAG_META.items())),
                            "mean": ("MW or GVA.s", "Mean of raw samples in minute"), "min": ("", ""), "max": ("", ""), "n_samples": (None, "Raw samples (10 s => 6, 5 min => 1 every 5th minute)")},
                   {"primary_key": ["tag", "ts"], "sort_key": ["tag", "ts"]})
    L.write_manifest(d, [L.source_entry(p) for p in files], raw_n, n, SCRIPT, VERSION, notes="Long format; derived spreadsheet columns dropped.")
    print(L.summary_line(d, n))

    # hourly 2024-25
    rows = CalamineWorkbook.from_path(str(HOURLY)).get_sheet_by_name("Report").to_python()
    recs = [(to_dt(r[0]), *[fnum(x) for x in r[1:5]]) for r in rows[1:]]
    good = [r for r in recs if r[0] is not None and r[0].year >= 2024 and all(x is not None for x in r[1:])]
    tbl = pa.table({"ts_local": pa.array([r[0] for r in good], pa.timestamp("s")), "demand_mw": [r[1] for r in good],
                    "wind_mw": [r[2] for r in good], "solar_mw": [r[3] for r in good], "total_generation_mw": [r[4] for r in good]})
    con.register("hr", tbl)
    dh = L.dataset_dir("ops", "nldc_hourly_2024_2025")
    nh = L.write_sorted(con, "SELECT timezone('Asia/Kolkata', ts_local) AS ts, * EXCLUDE (ts_local) FROM hr", dh, "ts")
    T = f"read_parquet('{dh.as_posix()}/*.parquet')"
    ch = L.Checks()
    ch.add("rows_vs_08_12991_minus_summary", nh == 12991 - 4 or nh >= 12980, rows=nh, dropped_rows=len(rows) - 1 - nh)
    dup = con.execute(f"SELECT count(*) FROM (SELECT ts FROM {T} GROUP BY 1 HAVING count(*)>1)").fetchall()[0][0]
    lo, hi, mx = con.execute(f"SELECT min(ts), max(ts), max(demand_mw) FROM {T}").fetchall()[0]
    ch.add("no_duplicate_ts", dup == 0, duplicates=dup)
    ch.add("time_range_2024-01_2025-06", str(lo) >= "2023-12-31" and str(hi) < "2025-07-01", min=lo, max=hi)
    ch.add("max_demand_le_printed_291851.75", mx <= 291851.75 and mx > 200000, max=mx,
           note="printed Maximum row is an intra-hour peak (timestamp 18-09-2024 09:02), hourly rows are lower")
    ch.write(dh, {"null_pct": L.null_pct(con, dh)})
    L.write_schema(con, dh, {"ts": ("UTC", "Hour (source IST)"), "demand_mw": ("MW", ""), "wind_mw": ("MW", ""), "solar_mw": ("MW", ""), "total_generation_mw": ("MW", "")},
                   {"primary_key": ["ts"], "sort_key": ["ts"]})
    L.write_manifest(dh, [L.source_entry(HOURLY)], len(rows) - 1, nh, SCRIPT, VERSION, notes="Trailing summary rows (Maximum/Timestamp/Average/Sum) dropped.")
    print(L.summary_line(dh, nh), f"{time.time()-t0:.0f}s peak={L.peak_rss_mb()}MB")
    for p in tmp.glob("*.parquet"):
        p.unlink()


if __name__ == "__main__":
    main()
