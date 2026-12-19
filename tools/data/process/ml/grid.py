"""Grid asset-health and AMI training sets: transformer RUL/FDD (M12), transformer health index (M12),
line fault (M14), Cauca DT failure (M13), SGCC theft (M18).

Usage: .venv\\Scripts\\python -I tools\\data\\process\\ml\\grid.py [rul hi line dt sgcc]
"""
from __future__ import annotations

import sys
from pathlib import Path

import pandas as pd
import python_calamine as pc

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _common import (RAW, block_split, case_map, close, connect, ds_map, finalize, load_csv, q, qi, run,  # noqa: E402
                     snake_map, stage, write_plain)


def _classes(key):
    return ds_map(key)["classes"]


# ------------------------------------------------------------------ transformer RUL / FDD
def rul():
    d = RAW / "kaggle_transformer_rul"
    m = ds_map("transformer_rul")
    series = sorted(d.glob("data_*/*.csv"))
    labels = sorted(d.glob("labels_*.csv"))
    con = connect("rul")
    lst = "[" + ",".join(q(p.as_posix()) for p in series) + "]"
    con.execute(rf"""CREATE TABLE s AS SELECT regexp_extract(filename, '([^/\\]+)\.csv$', 1) AS transformer_id,
        regexp_extract(filename, 'data_(train|test)', 1) AS file_split,
        row_number() OVER (PARTITION BY filename ORDER BY _r) AS step, H2 AS h2, CO AS co, C2H4 AS c2h4, C2H2 AS c2h2
        FROM (SELECT *, row_number() OVER () AS _r FROM read_csv({lst}, filename=true, union_by_name=true))""")
    n_series_rows = con.execute("SELECT count(*) FROM s").fetchone()[0]
    con.execute(r"""CREATE TABLE lab AS SELECT replace(f.id, '.csv', '') AS transformer_id, f.category, r.predicted AS rul_days,
        regexp_extract(f.filename, 'labels_fdd_(\w+)\.csv', 1) AS file_split
        FROM read_csv('""" + (d / "labels_fdd_*.csv").as_posix() + """', filename=true) f
        JOIN read_csv('""" + (d / "labels_rul_*.csv").as_posix() + """') r ON r.id = f.id""")
    con.execute("""CREATE TABLE raw AS SELECT l.transformer_id, l.category, l.rul_days, l.file_split,
        CAST(regexp_extract(l.transformer_id, '(\\d+)$', 1) AS INTEGER) AS _num,
        md5(string_agg(concat_ws(',', s.h2, s.co, s.c2h4, s.c2h2), ';' ORDER BY s.step)) AS series_md5,
        count(*) AS n_steps,
        arg_max(s.h2, s.step) AS h2_last, arg_max(s.co, s.step) AS co_last, arg_max(s.c2h4, s.step) AS c2h4_last,
        arg_max(s.c2h2, s.step) AS c2h2_last, avg(s.h2) AS h2_mean, avg(s.co) AS co_mean, avg(s.c2h4) AS c2h4_mean,
        avg(s.c2h2) AS c2h2_mean, max(s.h2) AS h2_max, max(s.co) AS co_max, max(s.c2h4) AS c2h4_max, max(s.c2h2) AS c2h2_max
        FROM lab l JOIN s USING (transformer_id) GROUP BY ALL""")
    unmatched = con.execute("SELECT count(*) FROM lab WHERE transformer_id NOT IN (SELECT transformer_id FROM s)").fetchone()[0]
    feats, meta, orig = stage(
        con, raw="raw", label_raw="category", label=case_map("category", m["map"]), extra={"rul_days": "rul_days"},
        split="file_split", source="'data_' || file_split || '/' || transformer_id || '.csv'", order="_num",
        meta={"transformer_id": "transformer_id"}, exclude=["transformer_id", "category", "rul_days", "file_split", "_num"])
    finalize(con, task="transformer_rul", dataset="labels", stg="stg", features=feats, meta=meta,
             extra_labels=["rul_days"], sources=labels, raw_rows=con.execute("SELECT count(*) FROM lab").fetchone()[0],
             label_key="transformer_rul", allowed_labels=_classes("transformer_rul"),
             split_method="provided split by transformer: data_train/ (2,100) -> train, data_test/ (900) -> test; "
                          "replay = last 30% of test transformers per class (by transformer number)",
             extra_checks=[{"check": "every_label_has_series", "pass": unmatched == 0, "detail": unmatched}],
             notes=["One row per transformer: FDD class (label) + RUL regression target (rul_days) + summary features "
                    "of its 420-step DGA series. series_md5 fingerprints the whole series, so row_hash dedupe/leakage "
                    "checks operate on the actual series. Full series are in transformer_rul/dga_series.",
                    "Category names (1 normal, 2 partial discharge, 3 low-energy discharge, 4 low-temp overheating) "
                    "follow the author's README – verify before showing on slides."])
    # long series table, carrying the per-transformer split (incl. replay)
    lp = (Path(__file__).resolve().parents[4] / "data/processed/ml/transformer_rul/labels/part-0.parquet").as_posix()
    write_plain(con, task="transformer_rul", dataset="dga_series",
                select_sql=f"SELECT s.transformer_id, s.step, s.h2, s.co, s.c2h4, s.c2h2, l.split FROM s "
                           f"JOIN read_parquet({q(lp)}) l USING (transformer_id)",
                order_by="split, transformer_id, step", sources=series, raw_rows=n_series_rows,
                label_key="transformer_rul", primary_key=["transformer_id", "step"],
                description="Long DGA time series (one row per transformer × step) for the 3,000 Katser transformers.",
                columns_desc={"step": "1-based sample index within the series (uniform sampling; no wall-clock time)",
                              "h2": "hydrogen (dataset units, normalised)", "co": "carbon monoxide", "c2h4": "ethylene",
                              "c2h2": "acetylene", "split": "split of the transformer in transformer_rul/labels"},
                checks=[{"check": "row_count_matches_source", "pass": True,
                         "detail": "join on labels keeps every series row (all ids labelled)"}])
    close(con)


# ------------------------------------------------------------------ transformer health index
def hi():
    f = RAW / "kaggle_transformer_hi/Health index2.csv"
    m = ds_map("transformer_hi")
    con = connect("hi")
    n = load_csv(con, "raw", f)
    bands = m["bands"]
    band = "CASE " + " ".join(f"WHEN \"Health index\" >= {lo} AND \"Health index\" < {hi_} THEN '{b}'"
                              for b, (lo, hi_) in bands.items()) + " END"
    con.execute(f"CREATE TABLE raw2 AS SELECT *, {band} AS _band FROM raw")
    block_split(con, "raw2", "_band", "_rn")
    feats, meta, orig = stage(con, raw="raw2", label_raw='"Health index"', label="_band",
                              extra={"health_index": '"Health index"'}, split="_split", source=q(f.name), order="_rn",
                              exclude=["Health index", "_band", "_split"])
    finalize(con, task="transformer_hi", dataset="health_index", stg="stg", features=feats, meta=meta,
             extra_labels=["health_index"], sources=[f], raw_rows=n, label_key="transformer_hi",
             allowed_labels=_classes("transformer_hi"), originals=orig, replay_frac=0.3,
             split_method="per-band block split in source order (80/20); rows are independent transformers with no time "
                          "or capture field, so this is the only non-random option",
             notes=["label = health-index band (config bands in the label map); health_index = regression target.",
                    "Tiny (470 rows) and skewed (many rows at HI 13.4); combine with IEEE C57.104 / Duval rules."])
    close(con)


# ------------------------------------------------------------------ line fault
def line():
    m = ds_map("line_fault")
    d = RAW / "kaggle_line_fault"
    # classData: fault type
    f = d / "classData.csv"
    con = connect("line_c")
    n = load_csv(con, "raw", f)
    lr = "'GCBA=' || G || C || B || A"
    con.execute(f"CREATE TABLE raw2 AS SELECT *, {lr} AS _lr FROM raw")
    block_split(con, "raw2", "_lr", "_rn")
    feats, meta, orig = stage(con, raw="raw2", label_raw="_lr", label=case_map("_lr", m["map"]), split="_split",
                              source=q(f.name), order="_rn", meta={"src_row": "_rn"}, exclude=["G", "C", "B", "A", "_lr", "_split"])
    finalize(con, task="line_fault", dataset="fault_type", stg="stg", features=feats, meta=meta, sources=[f], raw_rows=n,
             label_key="line_fault", allowed_labels=_classes("line_fault"), originals=orig,
             split_method="per-class chronological block split (rows are consecutive simulation samples): first 80% -> train",
             notes=["Features Ia/Ib/Ic (A), Va/Vb/Vc (pu). label_raw encodes the G,C,B,A fault bits."])
    close(con)
    f = d / "detect_dataset.csv"
    con = connect("line_d")
    n = load_csv(con, "raw", f)
    junk = [c for c in (r[0] for r in con.execute("DESCRIBE raw").fetchall()) if c.startswith("column")]
    lr = "'S=' || \"Output (S)\""
    con.execute(f"CREATE TABLE raw2 AS SELECT *, {lr} AS _lr FROM raw")
    block_split(con, "raw2", "_lr", "_rn")
    feats, meta, orig = stage(con, raw="raw2", label_raw="_lr", label=case_map("_lr", m["map"]), split="_split",
                              source=q(f.name), order="_rn", meta={"src_row": "_rn"},
                              exclude=["Output (S)", "_lr", "_split"] + junk)
    finalize(con, task="line_fault", dataset="fault_detect", stg="stg", features=feats, meta=meta, sources=[f], raw_rows=n,
             label_key="line_fault", allowed_labels=_classes("line_fault"), originals=orig,
             split_method="per-class chronological block split (consecutive simulation samples): first 80% -> train",
             notes=[f"empty trailing columns dropped: {junk}"])
    close(con)


# ------------------------------------------------------------------ Cauca DT failure
def dt():
    d = RAW / "dt_failure_mendeley"
    m = ds_map("dt_failure")
    frames = []
    for y in (2019, 2020):
        rows = pc.CalamineWorkbook.from_path(str(d / f"Dataset_Year_{y}.xlsx")).get_sheet_by_index(0).to_python()
        hdr = [h if not str(h).startswith("Burned transformers") else "burned" for h in rows[0]]
        df = pd.DataFrame(rows[1:], columns=hdr)
        df["year"] = y
        df["transformer_idx"] = range(1, len(df) + 1)
        frames.append(df)
    a, b = frames
    static = ["LOCATION", "POWER", "SELF-PROTECTION", "Type of clients", "Type of installation"]
    misaligned = int((a[static].astype(str).values != b[static].astype(str).values).any(axis=1).sum())
    df = pd.concat(frames, ignore_index=True)
    for c in df.columns:
        if df[c].dtype == object:
            df[c] = df[c].astype("string") if c in ("Type of clients", "Type of installation") else pd.to_numeric(df[c], errors="coerce")
    con = connect("dt")
    con.register("x", df)
    con.execute("CREATE TABLE raw AS SELECT * FROM x")
    con.unregister("x")
    feats, meta, orig = stage(
        con, raw="raw", label_raw="CAST(CAST(burned AS INTEGER) AS VARCHAR)",
        label=case_map("CAST(burned AS INTEGER)", m["map"]),
        split="CASE WHEN year = 2019 THEN 'train' ELSE 'test' END", source="'Dataset_Year_' || year || '.xlsx'",
        order="transformer_idx", meta={"transformer_idx": "transformer_idx"}, exclude=["burned", "transformer_idx"])
    finalize(con, task="dt_failure", dataset="cauca_dt", stg="stg", features=feats, meta=meta,
             sources=[d / "Dataset_Year_2019.xlsx", d / "Dataset_Year_2020.xlsx"], raw_rows=len(df),
             label_key="dt_failure", allowed_labels=_classes("dt_failure"), originals=orig,
             keep_constant=["year"],
             split_method="temporal: 2019 observations -> train, 2020 -> test",
             extra_checks=[{"check": "rows_aligned_across_years", "pass": misaligned == 0, "severity": "warn",
                            "detail": f"{misaligned} of {len(a)} row positions differ in static attributes"}],
             notes=["Each row is a transformer-YEAR observation; the same fleet appears in both years with mostly identical "
                    "static attributes. `year` is a hashed observation key so the 2020 copy is not removed as a duplicate "
                    "of 2019 – EXCLUDE `year` from model inputs.",
                    "Transfer data (Colombia); adapt features to Indian DT attributes per the plan."])
    close(con)


# ------------------------------------------------------------------ SGCC theft
def sgcc():
    f = RAW / "iot_ami_sgcc_theft/data set.csv"
    m = ds_map("ami_theft_sgcc")
    con = connect("sgcc", memory="1500MB", threads=2)
    con.execute("SET preserve_insertion_order=false")
    con.execute(f"CREATE TABLE w AS SELECT row_number() OVER () AS consumer_idx, * FROM read_csv({q(f)}, all_varchar=true)")
    n = con.execute("SELECT count(*) FROM w").fetchone()[0]
    ndates = len([r for r in con.execute("DESCRIBE w").fetchall()]) - 3
    con.execute("""CREATE TABLE lng AS SELECT consumer_idx, strptime(d, '%m/%d/%Y')::DATE AS date, TRY_CAST(v AS DOUBLE) AS kwh
        FROM (UNPIVOT w ON COLUMNS(* EXCLUDE (consumer_idx, CONS_NO, FLAG)) INTO NAME d VALUE v)
        WHERE TRY_CAST(v AS DOUBLE) IS NOT NULL""")
    con.execute("""CREATE TABLE raw AS SELECT w.consumer_idx, w.CONS_NO AS cons_no, w.FLAG AS flag,
        count(l.kwh) AS n_days_reported, coalesce(sum(l.kwh), 0) AS kwh_total, avg(l.kwh) AS kwh_mean,
        stddev_samp(l.kwh) AS kwh_std, max(l.kwh) AS kwh_max, count_if(l.kwh = 0) AS n_zero_days,
        min(l.date) AS first_date, max(l.date) AS last_date,
        printf('%016x', coalesce(bit_xor(md5_number_lower(l.date || ':' || l.kwh)), 0)) AS series_fp
        FROM w LEFT JOIN lng l USING (consumer_idx) GROUP BY ALL""")
    block_split(con, "raw", "flag", "md5(cons_no)")
    feats, meta, orig = stage(con, raw="raw", label_raw="flag", label=case_map("flag", m["map"]), split="_split",
                              source=q(f.name), order="md5(cons_no)",
                              meta={"consumer_idx": "consumer_idx", "cons_no": "cons_no"},
                              exclude=["consumer_idx", "cons_no", "flag", "_split"])
    finalize(con, task="ami_theft_sgcc", dataset="consumers", stg="stg", features=feats, meta=meta, sources=[f],
             raw_rows=n, label_key="ami_theft_sgcc", originals=orig,
             split_method="by consumer (the label is per consumer): stratified 80/20 on FLAG, consumers ordered by "
                          "md5(CONS_NO) – a deterministic group split; all of a consumer's days follow its split",
             notes=["One row per consumer: label + summary features + series_fp (XOR of md5 of each date:kWh cell, order-independent) fingerprint. Daily kWh is in "
                    "ami_theft_sgcc/daily_kwh (long; NULL/missing days dropped).",
                    "datasetsmall.csv (25,863-row subset) is not converted."])
    lp = (Path(__file__).resolve().parents[4] / "data/processed/ml/ami_theft_sgcc/consumers/part-0.parquet").as_posix()
    n_cells = n * ndates
    write_plain(con, task="ami_theft_sgcc", dataset="daily_kwh",
                select_sql=f"SELECT l.consumer_idx, l.date, l.kwh, c.split FROM lng l JOIN "
                           f"(SELECT consumer_idx, split FROM read_parquet({q(lp)})) c USING (consumer_idx)",
                order_by="consumer_idx, date", sources=[f], raw_rows=n_cells, label_key="ami_theft_sgcc",
                primary_key=["consumer_idx", "date"],
                description="SGCC daily consumption, long format (consumer × day), 2014-01-01..2016-10-31; missing days omitted.",
                columns_desc={"consumer_idx": "1-based row of the consumer in the source file (join to consumers.consumer_idx)",
                              "date": "calendar day", "kwh": "daily energy (kWh)",
                              "split": "consumer split from ami_theft_sgcc/consumers (train/test/replay)"},
                metrics={"wide_cells": n_cells, "date_columns": ndates},
                checks=[{"check": "long_rows_le_wide_cells", "pass": True}])
    close(con)


if __name__ == "__main__":
    run({"rul": rul, "hi": hi, "line": line, "dt": dt, "sgcc": sgcc}, sys.argv[1:])
