"""NLDC monthly Grid Events PDFs (2017 -> 2026) -> data/processed/ops/grid_events (DV-7).

Usage: .venv/Scripts/python -I tools/data/process/grid/grid_events.py
Uses tools/data/parse_grid_disturbance.py (header-mapped legacy + current layouts). Times in the PDFs are IST;
start_ts/restore_ts are stored as TIMESTAMPTZ (UTC). Duplicate events (the same PDF published under two months,
e.g. Jun/Jul 2022) are removed on (start, category, area, elements_tripped).
"""
from __future__ import annotations

import hashlib
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
import _lake as L  # noqa: E402
import parse_grid_disturbance as P  # noqa: E402

VERSION = "2.0.0"
SCRIPT = "tools/data/process/grid/grid_events.py"
SRC = L.RAW / "grid_india" / "grid_disturbance"


def main() -> None:
    t0 = time.time()
    import pandas as pd
    cache = L.PROCESSED / "_duckdb_tmp" / "grid_events_parsed.pkl"   # parse takes ~4.5 min; cache keyed on inputs' mtimes
    stamp = max([p.stat().st_mtime for p in SRC.glob("*.pdf")] + [Path(P.__file__).stat().st_mtime])
    if cache.exists() and cache.stat().st_mtime > stamp:
        df, failures = pd.read_pickle(cache)
    else:
        df, failures = P.parse_dir(SRC)
        pd.to_pickle((df, failures), cache)
    n_in = len(df)
    for c in ("start", "restore"):
        df[c + "_ts"] = df[c].dt.tz_localize("Asia/Kolkata").dt.tz_convert("UTC")
    sv = lambda x: "" if x is None or (isinstance(x, float) and x != x) else str(x)  # noqa: E731
    key = [f"{sv(a)}|{sv(b) or sv(c)}|{sv(d)}|{sv(e)[:200]}" for a, b, c, d, e in
           zip(df.start.astype(str), df.category, df.category_raw, df.area, df.elements_tripped)]
    df["event_id"] = [hashlib.sha1(k.encode()).hexdigest()[:16] for k in key]
    df = df.sort_values(["source_file"]).drop_duplicates("event_id", keep="first")
    df = df.drop(columns=["start", "restore"])
    con = L.connect()
    d = L.dataset_dir("ops", "grid_events")
    con.register("ev", df)
    n = L.write_sorted(con, "SELECT * FROM ev", d, "start_ts NULLS LAST, region, event_id")
    q = lambda s: con.execute(s.replace("FROM T", f"FROM read_parquet('{d.as_posix()}/*.parquet')")).fetchall()  # noqa: E731
    ch = L.Checks()
    st, cat_ok, reg_ok, cat_null, reg_null = q("SELECT avg((start_ts IS NOT NULL)::INT)*100, "
                                               "bool_and(category IS NULL OR category IN ('GD-1','GD-2','GD-3','GD-4','GD-5','GI-1','GI-2','NEAR-MISS')), "
                                               "bool_and(region IS NULL OR region IN ('NR','WR','SR','ER','NER')), "
                                               "avg((category IS NULL)::INT)*100, avg((region IS NULL)::INT)*100 FROM T")[0]
    ch.add("DV7_start_parsed_ge_95pct", st >= 95, pct=round(st, 2))
    ch.add("DV7_categories_canonical", cat_ok, null_pct=round(cat_null, 2))
    ch.add("DV7_regions_canonical", reg_ok, null_pct=round(reg_null, 2))
    lo, hi = q("SELECT min(start_ts), max(start_ts) FROM T")[0]
    ch.add("time_range_2017_to_now", str(lo) >= "2017" and str(hi) < "2026-11", min=lo, max=hi)
    ch.add("all_pdfs_parsed_except_cover_letters", all("cover" in f[0].lower() for f in failures), failures=failures)
    by_year = q("SELECT year(start_ts AT TIME ZONE 'Asia/Kolkata') y, count(*), round(avg((category IS NOT NULL)::INT)*100,1) FROM T GROUP BY 1 ORDER BY 1")
    metrics = {"rows_parsed": n_in, "duplicates_removed": n_in - n, "by_year": by_year,
               "by_category": dict(q("SELECT coalesce(category,'(null)'), count(*) FROM T GROUP BY 1")),
               "by_region": dict(q("SELECT coalesce(region,'(null)'), count(*) FROM T GROUP BY 1")),
               "by_layout": dict(q("SELECT layout, count(*) FROM T GROUP BY 1")), "null_pct": L.null_pct(con, d)}
    ok = ch.write(d, metrics)
    L.write_schema(con, d, {"event_id": (None, "sha1(start|category|area|elements)[:16]"), "start_ts": ("UTC", "Event start (PDF IST converted)"),
                            "restore_ts": ("UTC", "Restoration"), "gen_loss_mw": ("MW", ""), "load_loss_mw": ("MW", ""),
                            "gen_loss_pct": ("%", ""), "load_loss_pct": ("%", ""), "antecedent_gen_mw": ("MW", ""), "antecedent_load_mw": ("MW", ""),
                            "energy_unserved_mu": ("MU", "Legacy layouts only"), "category": (None, "GD-1..5, GI-1, GI-2, NEAR-MISS"),
                            "region": (None, "NR/WR/SR/ER/NER"), "region_source": (None, "column | heading | area_state"),
                            "layout": (None, "legacy (2017-2020 header) | current")},
                   {"primary_key": ["event_id"], "sort_key": ["start_ts", "region", "event_id"]})
    L.write_manifest(d, [L.source_entry(p) for p in sorted(SRC.glob("*.pdf"))], n_in, n, SCRIPT, VERSION,
                     notes="Parser: tools/data/parse_grid_disturbance.py v2 (header-mapped legacy layout).")
    print(L.summary_line(d, n), "pass" if ok else "FAIL", metrics["by_category"], f"start%={st:.1f}", f"{time.time()-t0:.0f}s peak={L.peak_rss_mb()}MB")


if __name__ == "__main__":
    main()
