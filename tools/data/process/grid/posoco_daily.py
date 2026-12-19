"""Grid-India daily PSP compiled CSV (2013 -> 2026) -> data/processed/ops/{posoco_daily_long, posoco_daily_wide}.

Usage: .venv/Scripts/python -I tools/data/process/grid/posoco_daily.py
Columns are "<entity>: <metric>" (entity = India / region / state / bulk consumer). Long = (date, entity, metric, value)
with entity_type and unit; wide = one row per date with snake_case columns.
"""
from __future__ import annotations

import re
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import _lake as L  # noqa: E402

VERSION = "1.0.0"
SCRIPT = "tools/data/process/grid/posoco_daily.py"
SRC = L.RAW / "grid_india" / "POSOCO_data.csv"
UNITS = {"DemandMet": "MW", "PeakShortage": "MW", "MaximumDemand": "MW"}  # everything else is energy in MU
REGIONS = {"India": "national", "NR": "region", "WR": "region", "SR": "region", "ER": "region", "NER": "region"}


def snake(s: str) -> str:
    return re.sub(r"_+", "_", re.sub(r"[^0-9a-z]+", "_", s.lower())).strip("_")


def main() -> None:
    t0 = time.time()
    con = L.connect()
    con.execute(f"CREATE OR REPLACE TEMP TABLE p AS SELECT * FROM read_csv('{SRC.as_posix()}', header=true, all_varchar=true)").fetchall()
    cols = [c[0] for c in con.execute("DESCRIBE p").fetchall()]
    vcols = [c for c in cols if ": " in c]
    rows_in = con.execute("SELECT count(*) FROM p").fetchall()[0][0]
    date = "strptime(yyyymmdd, '%Y%m%d')::DATE"

    # wide
    dw = L.dataset_dir("ops", "posoco_daily_wide")
    sel = ", ".join(f'TRY_CAST("{c}" AS DOUBLE) AS "{snake(c)}"' for c in vcols)
    nw = L.write_sorted(con, f"SELECT {date} AS date, {sel} FROM p", dw, "date")
    # long
    dl = L.dataset_dir("ops", "posoco_daily_long")
    inlist = ", ".join(f'"{c}"' for c in vcols)
    sql = f"""SELECT {date} AS date, split_part(col, ': ', 1) AS entity, split_part(col, ': ', 2) AS metric, TRY_CAST(val AS DOUBLE) AS value
              FROM (UNPIVOT p ON {inlist} INTO NAME col VALUE val) WHERE TRY_CAST(val AS DOUBLE) IS NOT NULL"""
    con.execute(f"CREATE OR REPLACE TEMP TABLE lng AS {sql}").fetchall()
    case_t = "CASE " + " ".join(f"WHEN entity='{k}' THEN '{v}'" for k, v in REGIONS.items()) + \
             " WHEN metric='EnergyMet' AND (entity ILIKE '%ISTS%' OR entity IN ('RIL JAMNAGAR','AMNSIL','BALCO','Essar steel')) THEN 'bulk_consumer' ELSE 'state' END"
    case_u = "CASE " + " ".join(f"WHEN metric='{k}' THEN '{v}'" for k, v in UNITS.items()) + " ELSE 'MU' END"
    nl = L.write_sorted(con, f"SELECT date, {case_t} AS entity_type, entity, metric, value, {case_u} AS unit FROM lng", dl, "entity_type, entity, metric, date")

    for d, n, kind in ((dw, nw, "wide"), (dl, nl, "long")):
        T = f"read_parquet('{d.as_posix()}/*.parquet')"
        ch = L.Checks()
        lo, hi, nd = con.execute(f"SELECT min(date), max(date), count(DISTINCT date) FROM {T}").fetchall()[0]
        span = (hi - lo).days + 1
        ch.add("no_missing_days", nd == span, days=nd, span=span, min=lo, max=hi)
        ch.add("days_vs_08_5048", abs(nd - 5048) <= 60, days=nd, note="08 counted 5,048 days at an earlier date")
        if kind == "wide":
            ch.add("rows_equal_source", n == rows_in, rows=n)
            ch.add("india_demand_met_bounds", con.execute(f"SELECT min(india_demandmet) > 50000 AND max(india_demandmet) < 300000 FROM {T}").fetchall()[0][0])
            ch.write(d, {"columns": len(vcols) + 1, "null_pct": L.null_pct(con, d)})
            L.write_schema(con, d, {"date": (None, "Report date (IST)")}, {"primary_key": ["date"], "sort_key": ["date"],
                           "units": "*_demandmet, *_peakshortage, *_maximumdemand in MW; all other metrics in MU (million units = GWh)"})
        else:
            ch.add("long_cells_equal_wide_non_null", n == con.execute(f"SELECT count(*) FROM lng").fetchall()[0][0], rows=n)
            ch.write(d, {"by_entity_type": dict(con.execute(f"SELECT entity_type, count(DISTINCT entity) FROM {T} GROUP BY 1").fetchall())})
            L.write_schema(con, d, {"unit": (None, "MW or MU"), "entity_type": (None, "national | region | state | bulk_consumer")},
                           {"primary_key": ["entity", "metric", "date"], "sort_key": ["entity_type", "entity", "metric", "date"]})
        L.write_manifest(d, [L.source_entry(SRC)], rows_in, n, SCRIPT, VERSION, notes="DD/DNH/Essar null since 2022 (merged into DNHDDPDCL).")
        print(L.summary_line(d, n))
    print(f"{time.time()-t0:.0f}s peak={L.peak_rss_mb()}MB")


if __name__ == "__main__":
    main()
