"""CEEW smart meters (Mathura & Bareilly, UP; 3-min) -> data/processed/meters/{smart_meter_3min, smart_meter_15min, smart_meter_outages}.

Usage: .venv/Scripts/python -I tools/data/process/grid/smart_meters.py

Dedupe decision (profiled 31 Oct 2026): the "CEEW - Smart meter data <city> <year>" files (BR 2020, BR 2021, MH 2019,
MH 2020) and the "SM Cleaned Data" files (BR2019, MH2021) cover DISJOINT city-years: 0 duplicate (meter, ts) keys
across all six. So all six 3-min files are kept. The two "SM Cleaned ... Aggregated" files are daily kWh derivatives
of the same data; they are used only to cross-check our daily sums and are not stored.
Outage = all of kWh, V, I, f exactly 0 (real supply interruption). Timestamps are IST -> stored UTC.
"""
from __future__ import annotations

import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import _lake as L  # noqa: E402

VERSION = "1.0.0"
SCRIPT = "tools/data/process/grid/smart_meters.py"
SRC = L.RAW / "kaggle_smart_meter_up"


def main() -> None:
    t0 = time.time()
    con = L.connect()
    files = sorted(p for p in SRC.glob("*.csv") if "Aggregated" not in p.name)
    aggs = sorted(SRC.glob("*Aggregated.csv"))
    flist = "[" + ",".join(f"'{p.as_posix()}'" for p in files) + "]"
    con.execute(f"""CREATE OR REPLACE TEMP VIEW raw AS
        SELECT meter, CASE WHEN meter LIKE 'BR%' THEN 'Bareilly' ELSE 'Mathura' END AS city,
               timezone('Asia/Kolkata', x_Timestamp::TIMESTAMP) AS ts,
               t_kWh::FLOAT AS kwh, "z_Avg Voltage (Volt)"::FLOAT AS v, "z_Avg Current (Amp)"::FLOAT AS i, "y_Freq (Hz)"::FLOAT AS f,
               (coalesce(t_kWh,0)=0 AND coalesce("z_Avg Voltage (Volt)",0)=0 AND coalesce("z_Avg Current (Amp)",0)=0 AND coalesce("y_Freq (Hz)",0)=0) AS is_outage,
               parse_filename(filename) AS source_file
        FROM read_csv({flist}, filename=true, union_by_name=true)""").fetchall()
    rows_in = con.execute("SELECT count(*) FROM raw").fetchall()[0][0]
    src = [L.source_entry(p) for p in files + aggs]

    # 3-min raw
    d3 = L.dataset_dir("meters", "smart_meter_3min")
    n3 = L.write_sorted(con, "SELECT *, year(ts AT TIME ZONE 'Asia/Kolkata') AS year FROM raw", d3, "meter, ts", partition_by="year")
    T3 = f"read_parquet('{d3.as_posix()}/**/*.parquet', hive_partitioning=true)"
    ch = L.Checks()
    ch.add("rows_equal_source", n3 == rows_in, rows=n3, source=rows_in)
    dup = con.execute(f"SELECT count(*) FROM (SELECT meter, ts FROM {T3} GROUP BY ALL HAVING count(*)>1)").fetchall()[0][0]
    ch.add("no_duplicate_meter_ts", dup == 0, duplicates=dup)
    lo, hi, meters, outp, vmin, vmax = con.execute(f"SELECT min(ts), max(ts), count(DISTINCT meter), avg(is_outage::INT)*100, "
                                                   f"min(v) FILTER (WHERE NOT is_outage), max(v) FROM {T3}").fetchall()[0]
    ch.add("time_range_2019_2021", str(lo) >= "2019" and str(hi) < "2022", min=lo, max=hi)
    odd = con.execute(f"SELECT avg((v NOT BETWEEN 150 AND 300)::INT)*100 FROM {T3} WHERE NOT is_outage").fetchall()[0][0]
    ch.add("voltage_outside_150_300V_le_0.5pct_of_non_outage", odd <= 0.5, pct=round(odd, 4), min_v_non_outage=vmin, max_v=vmax,
           note="real meter glitches kept as-is (not clipped)")
    # cross-check daily kWh vs the published aggregated files
    alist = "[" + ",".join(f"'{p.as_posix()}'" for p in aggs) + "]"
    cmp_ = con.execute(f"""WITH ours AS (SELECT meter, (ts AT TIME ZONE 'Asia/Kolkata')::DATE AS d, sum(kwh) k FROM {T3} GROUP BY ALL),
        theirs AS (SELECT meter, "Date"::DATE d, t_kWh k FROM read_csv({alist}, union_by_name=true))
        SELECT count(*), avg(abs(o.k - t.k)), quantile_cont(abs(o.k-t.k), 0.99) FROM ours o JOIN theirs t USING (meter, d)""").fetchall()[0]
    ch.add("daily_kwh_matches_published_aggregates", cmp_[0] > 0 and cmp_[1] < 0.05, joined_days=cmp_[0], mean_abs_diff_kwh=cmp_[1], p99_abs_diff=cmp_[2])
    ch.write(d3, {"meters": meters, "outage_pct": round(outp, 2), "by_file": dict(con.execute(f"SELECT source_file, count(*) FROM {T3} GROUP BY 1").fetchall()),
                  "null_pct": L.null_pct(con, d3)})
    meta = {"meter": (None, "CEEW meter id (BRxx Bareilly, MHxx Mathura)"), "ts": ("UTC", "Interval timestamp (source IST)"), "kwh": ("kWh", "Energy in 3-min interval"),
            "v": ("V", "Avg LT voltage"), "i": ("A", "Avg current"), "f": ("Hz", "Locally measured frequency"), "is_outage": (None, "All four readings 0 = supply outage")}
    L.write_schema(con, d3, meta, {"primary_key": ["meter", "ts"], "sort_key": ["meter", "ts"], "partition": "year (IST)"})
    L.write_manifest(d3, src, rows_in, n3, SCRIPT, VERSION, notes=__doc__.split("Dedupe decision")[1].split("Outage =")[0].strip())
    print(L.summary_line(d3, n3))

    # 15-min rollup
    d15 = L.dataset_dir("meters", "smart_meter_15min")
    sql = f"""SELECT meter, any_value(city) city, time_bucket(INTERVAL 15 MINUTE, ts) AS ts, count(*)::SMALLINT n_samples,
                 sum(kwh)::FLOAT kwh, (avg(v) FILTER (WHERE NOT is_outage))::FLOAT v_mean, (min(v) FILTER (WHERE NOT is_outage))::FLOAT v_min,
                 max(v)::FLOAT v_max, (avg(i) FILTER (WHERE NOT is_outage))::FLOAT i_mean, (avg(f) FILTER (WHERE NOT is_outage))::FLOAT f_mean,
                 count(*) FILTER (WHERE is_outage)::SMALLINT outage_samples FROM {T3} GROUP BY meter, time_bucket(INTERVAL 15 MINUTE, ts)"""
    n15 = L.write_sorted(con, sql, d15, "meter, ts")
    ch = L.Checks()
    tot = con.execute(f"SELECT (SELECT sum(kwh) FROM {T3}), (SELECT sum(kwh) FROM read_parquet('{d15.as_posix()}/*.parquet')), "
                      f"(SELECT sum(n_samples) FROM read_parquet('{d15.as_posix()}/*.parquet'))").fetchall()[0]
    ch.add("kwh_conserved", abs(tot[0] - tot[1]) < 1e-3 * max(tot[0], 1), raw=tot[0], rollup=tot[1])
    ch.add("samples_conserved", tot[2] == n3, samples=tot[2])
    ch.write(d15, {"null_pct": L.null_pct(con, d15)})
    L.write_schema(con, d15, {**meta, "ts": ("UTC", "15-min bucket start"), "n_samples": (None, "3-min samples in bucket (<=5)"),
                              "outage_samples": (None, "3-min samples flagged outage")}, {"primary_key": ["meter", "ts"], "sort_key": ["meter", "ts"]})
    L.write_manifest(d15, [L.source_entry(p) for p in files], n3, n15, SCRIPT, VERSION, notes="Rollup of meters/smart_meter_3min; v/i/f means exclude outage samples.")
    print(L.summary_line(d15, n15))

    # outage runs (gaps-and-islands on consecutive 3-min outage samples)
    do = L.dataset_dir("meters", "smart_meter_outages")
    sql = f"""WITH s AS (SELECT meter, city, ts, is_outage,
                   row_number() OVER (PARTITION BY meter ORDER BY ts) - row_number() OVER (PARTITION BY meter, is_outage ORDER BY ts) AS grp FROM {T3})
              SELECT meter, any_value(city) city, min(ts) start_ts, max(ts) + INTERVAL 3 MINUTE AS end_ts, count(*)::INT n_samples,
                     (date_diff('minute', min(ts), max(ts)) + 3)::INT duration_min FROM s WHERE is_outage GROUP BY meter, grp"""
    no = L.write_sorted(con, sql, do, "meter, start_ts")
    ch = L.Checks()
    s = con.execute(f"SELECT sum(n_samples), quantile_cont(duration_min,[0.5,0.9,0.99]), max(duration_min) FROM read_parquet('{do.as_posix()}/*.parquet')").fetchall()[0]
    nout = con.execute(f"SELECT count(*) FROM {T3} WHERE is_outage").fetchall()[0][0]
    ch.add("outage_samples_conserved", s[0] == nout, in_runs=s[0], flagged=nout)
    ch.write(do, {"runs": no, "duration_min_p50_p90_p99": s[1], "max_duration_min": s[2]})
    L.write_schema(con, do, {"start_ts": ("UTC", "First outage sample"), "end_ts": ("UTC", "Last outage sample + 3 min"),
                             "duration_min": ("min", "Span (gaps in logging inside a run count as outage)")}, {"primary_key": ["meter", "start_ts"], "sort_key": ["meter", "start_ts"]})
    L.write_manifest(do, [L.source_entry(p) for p in files], nout, no, SCRIPT, VERSION)
    print(L.summary_line(do, no), f"{time.time()-t0:.0f}s peak={L.peak_rss_mb()}MB")


if __name__ == "__main__":
    main()
