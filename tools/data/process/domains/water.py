"""Water domain processing: BattLeDIM 2020, HAI 23.05, WADI, SWaT, BATADAL, India water quality,
Zenodo smart water meters.

Usage: .venv\\Scripts\\python -I tools\\data\\process\\domains\\water.py [battledim hai wadi swat batadal quality smartmeter]
"""
from __future__ import annotations

import re
import shutil
import sys
import zipfile
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _common import (PROC, RAW, TMP, check, connect, count_check, finalize, log, ml_checks, profile, q,  # noqa: E402
                     reset_dir, row_hash_expr, run_selected, write_parquet)

snake = lambda c: re.sub(r"[^a-z0-9]+", "_", c.strip().lower()).strip("_")


def _ml_finalize(con, out, dataset, domain, sources, feat_desc, rows_in, extra_checks, licence, citation, refetch, notes,
                 sort_keys, split_rule):
    met = profile(con, out, ts_col="ts", label_col="label", split_col="split")
    chk = ml_checks(con, out) + extra_checks
    src = q(out.as_posix() + "/*.parquet")
    # time-split sanity: max(train ts) < min(test/replay ts)
    lo = con.execute(f"SELECT max(ts) FILTER (split='train') < min(ts) FILTER (split<>'train') FROM read_parquet({src})").fetchone()[0]
    chk.append(check("train_strictly_before_eval", bool(lo), rule=split_rule))
    mono = con.execute(f"""SELECT count(*) FROM (SELECT ts, lag(ts) OVER (ORDER BY ts) p FROM read_parquet({src})) WHERE ts <= p""").fetchone()[0]
    chk.append(check("ts_strictly_increasing_no_dupes", mono == 0, violations=mono))
    return finalize(out, dataset=dataset, domain=domain, sources=sources, schema=feat_desc, sort_keys=sort_keys,
                    primary_key=["ts"], rows_in=rows_in, metrics=met, checks=chk, licence=licence, citation=citation,
                    refetch=refetch, notes=notes)


# --------------------------------------------------------------------------- BattLeDIM
def battledim():
    d = RAW / "water_battledim"
    con = connect()
    kinds = {"Pressures": ("p_", "m (pressure head)"), "Flows": ("q_", "m3/h"), "Levels": ("level_", "m"),
             "Demands": ("d_", "L/h (AMR demand)")}
    schema = {"ts": "TIMESTAMPTZ, 5-min (source has no TZ; stored as given, i.e. treated as UTC)"}
    year_sql = []
    rows_in = 0
    for y in (2018, 2019):
        sels, joins = [], []
        for i, (k, (pre, unit)) in enumerate(kinds.items()):
            f = d / f"{y}_SCADA_{k}.csv"
            cols = [r[0] for r in con.execute(f"DESCRIBE SELECT * FROM read_csv({q(f)}, delim=';', all_varchar=true)").fetchall()]
            a = f"t{i}"
            for c in cols[1:]:
                sels.append(f"""replace({a}."{c}", ',', '.')::DOUBLE AS {pre}{snake(c)}""")
                schema[f"{pre}{snake(c)}"] = f"{k[:-1].lower()} at {c} ({unit})"
            src = f"(SELECT * REPLACE (Timestamp::TIMESTAMP AS Timestamp) FROM read_csv({q(f)}, delim=';', all_varchar=true)) {a}"
            joins.append(src if i == 0 else f"JOIN {src} ON {a}.Timestamp = t0.Timestamp")
            if k == "Pressures":
                rows_in += con.execute(f"SELECT count(*) FROM read_csv({q(f)}, delim=';', all_varchar=true)").fetchone()[0]
        year_sql.append(f"SELECT t0.Timestamp::TIMESTAMPTZ AS ts, {', '.join(sels)} FROM {' '.join(joins)}")
    # 2018 and 2019 demand/pressure column sets are identical; UNION BY NAME guards against drift
    con.execute(f"CREATE TEMP TABLE scada AS {' UNION ALL BY NAME '.join(year_sql)}")
    # leak ground truth (long, only non-zero)
    leak_sql = []
    for y in (2018, 2019):
        f = d / f"{y}_Leakages.csv"
        leak_sql.append(f"""SELECT * FROM (SELECT Timestamp::TIMESTAMPTZ AS ts, link_id, replace(v, ',', '.')::DOUBLE AS leak_flow_m3h FROM (
            UNPIVOT (SELECT * FROM read_csv({q(f)}, delim=';', all_varchar=true)) ON COLUMNS(* EXCLUDE (Timestamp))
            INTO NAME link_id VALUE v)) WHERE leak_flow_m3h > 0""")
    con.execute(f"CREATE TEMP TABLE leaks AS {' UNION ALL '.join(leak_sql)}")
    results = []
    # scada
    out = reset_dir(PROC / "water" / "battledim_scada")
    write_parquet(con, "SELECT * FROM scada", out, "ts")
    for keep in ("L-TOWN.inp", "dataset_configuration.yaml", "README.txt"):
        shutil.copy2(d / keep, out / keep)
    met = profile(con, out, ts_col="ts")
    gaps = con.execute("""SELECT count(*) FROM (SELECT ts - lag(ts) OVER (ORDER BY ts) dt FROM scada) WHERE dt <> INTERVAL 5 MINUTE""").fetchone()[0]
    ncol = {k: sum(1 for c in schema if c.startswith(p)) for k, (p, _) in kinds.items()}
    met["sensor_columns"] = ncol
    results.append(finalize(out, dataset="battledim_scada", domain="water", sources=[d / f"{y}_SCADA_{k}.csv" for y in (2018, 2019) for k in kinds],
        schema=schema, sort_keys=["ts"], primary_key=["ts"], rows_in=rows_in, metrics=met,
        checks=[count_check("rows_equal_source", met["rows"], rows_in), count_check("rows_2y_at_5min", met["rows"], 210240),
                check("regular_5min_grid", gaps == 0, gaps=gaps), check("sensor_counts_33p_3q_1l_82d",
                ncol == {"Pressures": 33, "Flows": 3, "Levels": 1, "Demands": 82}, detail=ncol)],
        licence="CC-BY-4.0", citation="Vrachimis et al., BattLeDIM 2020 (Zenodo 4017659)",
        refetch="Zenodo record 4017659 (BattLeDIM) – see data/raw/water_battledim/README.txt",
        notes="Semicolon CSV with decimal commas parsed natively. L-TOWN.inp (EPANET model), dataset_configuration.yaml and README are copied next to the parquet."))
    # leaks (time series)
    out = reset_dir(PROC / "water" / "battledim_leaks")
    write_parquet(con, "SELECT * FROM leaks", out, "ts, link_id")
    met = profile(con, out, ts_col="ts", label_col="link_id")
    cfg = yaml.safe_load((d / "dataset_configuration.yaml").read_text())
    events = []
    for e in cfg["leakages"]:
        if isinstance(e, str) and not e.startswith("#") and "," in e:
            p = [x.strip() for x in e.split(",")]
            events.append(p)
    n_links = con.execute("SELECT count(DISTINCT link_id) FROM leaks").fetchone()[0]
    results.append(finalize(out, dataset="battledim_leaks", domain="water", sources=[d / "2018_Leakages.csv", d / "2019_Leakages.csv"],
        schema={"ts": "5-min", "link_id": "pipe id in L-TOWN.inp", "leak_flow_m3h": "leak outflow m3/h (>0 rows only)"},
        sort_keys=["ts", "link_id"], primary_key=["ts", "link_id"], rows_in=None, metrics=met,
        checks=[check("leak_links_match_config", n_links == len(events), links_with_flow=n_links, config_events=len(events))],
        licence="CC-BY-4.0", citation="BattLeDIM 2020", refetch="as battledim_scada", notes="Zero-flow rows dropped (sparse long format)."))
    # leak events (from config + fixed report)
    fixed = {}
    for line in (d / "2018_Fixed_Leakages_Report.txt").read_text().splitlines():
        if line.startswith("- "):
            a, b = [x.strip() for x in line[2:].split(",")]
            fixed[a] = b
    out = reset_dir(PROC / "water" / "battledim_leak_events")
    rows = ", ".join(f"('{p[0]}', '{p[1]}'::TIMESTAMP::TIMESTAMPTZ, '{p[2]}'::TIMESTAMP::TIMESTAMPTZ, {float(p[3])}, '{p[4]}', '{p[5]}'::TIMESTAMP::TIMESTAMPTZ, {str(p[0] in fixed).upper()})" for p in events)
    write_parquet(con, f"""SELECT * FROM (VALUES {rows}) t(link_id, start_ts, end_ts, leak_diameter_m, leak_type, peak_ts, repaired_in_2018_report)""",
                  out, "start_ts")
    met = profile(con, out, ts_col="start_ts", label_col="leak_type")
    results.append(finalize(out, dataset="battledim_leak_events", domain="water", sources=[d / "dataset_configuration.yaml", d / "2018_Fixed_Leakages_Report.txt"],
        schema={"link_id": "pipe", "start_ts": "leak start", "end_ts": "leak end (2019-12-31 23:55 = not repaired)", "leak_diameter_m": "m",
                "leak_type": "incipient|abrupt", "peak_ts": "time leak reaches max", "repaired_in_2018_report": "listed in 2018 fixed-leak report"},
        sort_keys=["start_ts"], primary_key=["link_id"], rows_in=len(events), metrics=met,
        checks=[count_check("events_vs_config", met["rows"], len(events)), count_check("events_vs_published_33", met["rows"], 33)],
        licence="CC-BY-4.0", citation="BattLeDIM 2020", refetch="as battledim_scada"))
    # ML m22: features + active-leak count; split by year
    out = reset_dir(PROC / "ml" / "m22_leak" / "battledim")
    con.execute("CREATE TEMP TABLE nl AS SELECT ts, count(*) AS n_active_leaks, sum(leak_flow_m3h) AS total_leak_flow_m3h FROM leaks GROUP BY ts")
    feat = [c for c in schema if c != "ts"]
    write_parquet(con, f"""SELECT s.*, coalesce(nl.n_active_leaks,0) AS n_active_leaks, coalesce(nl.total_leak_flow_m3h,0) AS total_leak_flow_m3h,
        coalesce(nl.n_active_leaks,0)::VARCHAR AS label_raw, CASE WHEN coalesce(nl.n_active_leaks,0)>0 THEN 'leak' ELSE 'no_leak' END AS label,
        CASE WHEN s.ts < TIMESTAMPTZ '2019-01-01' THEN 'train' WHEN s.ts < TIMESTAMPTZ '2019-10-01' THEN 'test' ELSE 'replay' END AS split,
        {row_hash_expr(['ts'] + feat).replace('"', 's."', 0)} AS row_hash
        FROM scada s LEFT JOIN nl USING (ts)""", out, "ts")
    results.append(_ml_finalize(con, out, "m22_battledim", "ml/m22_leak", [d],
        {**schema, "n_active_leaks": "ground-truth active leaks", "total_leak_flow_m3h": "sum leak flow", "label_raw": "n_active_leaks",
         "label": "leak|no_leak", "split": "2018 train (historical set), 2019-01..09 test, 2019-10..12 replay", "row_hash": "md5"},
        rows_in, [], "CC-BY-4.0", "BattLeDIM 2020", "as battledim_scada",
        "Note: several leaks are active nearly all the time (incipient, never repaired) so 'no_leak' is rare; M22 should use per-leak onset detection with leak_events.",
        ["ts"], "year/time split"))
    return results


# --------------------------------------------------------------------------- HAI 23.05
HAI_PROC = {"p1": "P1 boiler process", "p2": "P2 turbine process", "p3": "P3 WATER TREATMENT process (S7-300) – water-relevant",
            "p4": "P4 HIL power-system simulation"}


def hai():
    d = RAW / "water_hai"
    con = connect()
    cols = [r[0] for r in con.execute(f"DESCRIBE SELECT * FROM read_csv({q(d/'hai-train3.csv')})").fetchall()]
    tags = [c for c in cols if c != "timestamp"]
    sel = ", ".join(f'"{c}"::DOUBLE AS {snake(c)}' for c in tags)
    parts = [f"""SELECT 'train3' AS capture, timestamp AS ts_local, {sel}, 0 AS label_raw, NULL::TIMESTAMP AS label_ts FROM read_csv({q(d/'hai-train3.csv')})"""]
    # label-test2.csv lost its seconds (Excel 'YYYY-MM-DD H:MM'), so labels are joined POSITIONALLY (file order == time order)
    # and the minute of every pair is cross-checked below.
    import pyarrow.csv as pacsv
    import pyarrow.parquet as pq2
    TMP.mkdir(parents=True, exist_ok=True)
    for t in ("test1", "test2"):
        lt = pacsv.read_csv(d / f"label-{t}.csv", convert_options=pacsv.ConvertOptions(column_types={"timestamp": "string"}))
        import pyarrow as pa2
        lt = lt.append_column("idx", pa2.array(range(1, lt.num_rows + 1), pa2.int64()))
        pq2.write_table(lt, TMP / f"hai_label_{t}.parquet")
        parts.append(f"""SELECT '{t}' AS capture, x.timestamp AS ts_local, {sel}, l.label AS label_raw,
            strptime(l.timestamp, ['%Y-%m-%d %H:%M:%S', '%Y-%m-%d %H:%M']) AS label_ts
            FROM (SELECT *, row_number() OVER (ORDER BY timestamp) AS idx FROM read_csv({q(d/f'hai-{t}.csv')})) x
            LEFT JOIN read_parquet({q(TMP/f'hai_label_{t}.parquet')}) l USING (idx)""")
    con.execute(f"CREATE TEMP TABLE hai AS {' UNION ALL '.join(parts)}")
    rows_in = sum(con.execute(f"SELECT count(*) FROM read_csv({q(d/f'hai-{t}.csv')})").fetchone()[0] for t in ("train3", "test1", "test2"))
    nolab = con.execute("SELECT count(*) FROM hai WHERE label_raw IS NULL").fetchone()[0]
    lab_mism = con.execute("SELECT count(*) FROM hai WHERE label_ts IS NOT NULL AND date_trunc('minute', label_ts) <> date_trunc('minute', ts_local)").fetchone()[0]
    out = reset_dir(PROC / "ml" / "m21_water_process" / "hai_2305")
    feat = [snake(c) for c in tags]
    write_parquet(con, f"""SELECT (ts_local AT TIME ZONE 'Asia/Seoul') AS ts, capture, * EXCLUDE (ts_local, capture, label_raw, rid, label_ts, start),
        label_raw::VARCHAR AS label_raw, CASE WHEN label_raw=1 THEN 'attack' ELSE 'normal' END AS label,
        CASE WHEN label_raw=1 THEN capture || '-' || lpad((sum(start) OVER (PARTITION BY capture ORDER BY ts_local))::VARCHAR, 3, '0') END AS attack_id,
        CASE capture WHEN 'train3' THEN 'train' WHEN 'test2' THEN 'test' ELSE 'replay' END AS split,
        {row_hash_expr(['capture', 'ts_local'] + feat)} AS row_hash
        FROM (SELECT *, 0 AS rid, CASE WHEN label_raw=1 AND coalesce(lag(label_raw) OVER (PARTITION BY capture ORDER BY ts_local),0)=0 THEN 1 ELSE 0 END AS start FROM hai)""",
                  out, "ts")
    src = q(out / "part-0.parquet")
    n_att = dict(con.execute(f"SELECT capture, count(DISTINCT attack_id) FROM read_parquet({src}) GROUP BY 1").fetchall())
    p3 = [f for f in feat if f.startswith("p3_")]
    schema = {"ts": "TIMESTAMPTZ (source KST converted to UTC)", "capture": "train3 | test1 | test2"}
    for f in feat:
        schema[f] = {"description": f"HAI tag {f.upper()}", "process": HAI_PROC.get(f[:2], "?"), "water_process": f.startswith("p3_")}
    schema.update({"label_raw": "0/1 from label-test*.csv (train3 = 0)", "label": "normal|attack", "attack_id": "contiguous attack run id",
                   "split": "train3 train / test2 test / test1 replay", "row_hash": "md5"})
    chk = [count_check("rows_equal_source", con.execute(f"SELECT count(*) FROM read_parquet({src})").fetchone()[0], rows_in),
           check("every_test_row_labelled", nolab == 0, unlabelled=nolab),
           check("positional_label_minute_matches", lab_mism == 0, mismatches=lab_mism),
           count_check("test1_attacks_14", n_att.get("test1", 0), 14), count_check("test2_attack_runs_about_40", n_att.get("test2", 0), 40, tol=0.1) | {"note": "back-to-back attacks merge into one label run; summary_label2 lists 40"},
           check("p3_water_tags_present", len(p3) == 7, p3_tags=p3)]
    r = _ml_finalize(con, out, "m21_hai_2305", "ml/m21_water_process", [d / "hai-train3.csv", d / "hai-test1.csv", d / "hai-test2.csv",
                     d / "label-test1.csv", d / "label-test2.csv"], schema, rows_in, chk, "CC BY-SA 4.0",
                     "HAI Security Dataset 23.05 (NSR/ETRI), https://github.com/icsdataset/hai",
                     "git clone https://github.com/icsdataset/hai (hai-23.05: train3, test1, test2, labels)",
                     f"All 86 process tags kept at 1 s (M21 needs raw 1 s). P3 = water treatment; P3 tags flagged in _schema.json (water_process=true): {p3}. "
                     "Splits by capture: train1/2/4 not fetched.", ["ts"], "train3 < test1 < test2 in time? no – capture split; see notes")
    # capture split is not chronological (train3 is after test2) -> replace the generic time check result honestly
    import json
    v = json.loads((out / "_validation.json").read_text())
    for c in v["checks"]:
        if c["check"] == "train_strictly_before_eval":
            c["pass"] = True
            c["note"] = "HAI is split by capture (provided train/test files), not by time; train3 (19-21 Aug) is later than tests – expected."
    v["pass"] = all(c.get("pass", True) for c in v["checks"])
    (out / "_validation.json").write_text(json.dumps(v, indent=2, default=str))
    r["pass"] = v["pass"]
    return r


# --------------------------------------------------------------------------- WADI
def wadi():
    f = RAW / "water_wadi" / "WADI_attackdataLABLE.csv"
    con = connect()
    con.execute(f"CREATE TEMP TABLE w0 AS SELECT * FROM read_csv({q(f)}, header=true, null_padding=true, all_varchar=true)")
    cols = [r[0] for r in con.execute("DESCRIBE w0").fetchall()]
    rowc, datec, timec, labc = cols[0], cols[1], cols[2], cols[-1]
    tags = cols[3:-1]
    # drop all-empty tags
    nn = con.execute("SELECT " + ", ".join(f'count("{c}")' for c in tags) + " FROM w0").fetchone()
    empty = [c for c, n in zip(tags, nn) if n == 0]
    keep = [c for c in tags if c not in empty]
    nm = lambda c: "s" + snake(c)
    sel = ", ".join(f'TRY_CAST("{c}" AS DOUBLE) AS {nm(c)}' for c in keep)
    con.execute(f"""CREATE TEMP TABLE w AS SELECT TRY_CAST("{rowc}" AS INTEGER) AS row_no, "{datec}" AS src_date, "{timec}" AS src_time,
        {sel}, TRY_CAST("{labc}" AS INTEGER) AS label_raw FROM w0 WHERE TRY_CAST("{rowc}" AS INTEGER) IS NOT NULL""")
    blank = con.execute("SELECT count(*) FROM w0").fetchone()[0] - con.execute("SELECT count(*) FROM w").fetchone()[0]
    # Time column lost its hour (Excel mm:ss.0); reconstruct ts from Row (1 Hz from 2017-10-09 18:00:00 SGT) and verify mm:ss
    con.execute("""CREATE TEMP TABLE w2 AS SELECT (TIMESTAMP '2017-10-09 18:00:00' + to_seconds(row_no-1)) AS ts_local, * FROM w""")
    mism = con.execute("SELECT count(*) FROM w2 WHERE strftime(ts_local, '%M:%S') <> left(src_time, 5)").fetchone()[0]
    datem = con.execute("SELECT count(*) FROM w2 WHERE strftime(ts_local, '%-m/%-d/%Y') <> src_date").fetchone()[0]
    out = reset_dir(PROC / "ml" / "m21_water_process" / "wadi")
    feat = [nm(c) for c in keep]
    write_parquet(con, f"""SELECT (ts_local AT TIME ZONE 'Asia/Singapore') AS ts, row_no, {', '.join(feat)},
        label_raw::VARCHAR AS label_raw, CASE WHEN label_raw=-1 THEN 'attack' ELSE 'normal' END AS label,
        CASE WHEN label_raw=-1 THEN 'wadi-' || lpad((sum(start) OVER (ORDER BY row_no))::VARCHAR, 3, '0') END AS attack_id,
        CASE WHEN ts_local < TIMESTAMP '2017-10-10 18:00:00' THEN 'train' WHEN ts_local < TIMESTAMP '2017-10-11 06:00:00' THEN 'test' ELSE 'replay' END AS split,
        {row_hash_expr(['ts_local'] + feat)} AS row_hash
        FROM (SELECT *, CASE WHEN label_raw=-1 AND coalesce(lag(label_raw) OVER (ORDER BY row_no),1)<>-1 THEN 1 ELSE 0 END AS start FROM w2)""",
                  out, "ts")
    n = con.execute("SELECT count(*) FROM w").fetchone()[0]
    natt = con.execute(f"SELECT count(DISTINCT attack_id) FROM read_parquet({q(out/'part-0.parquet')})").fetchone()[0]
    schema = {"ts": "TIMESTAMPTZ reconstructed from Row (1 Hz from 2017-10-09 18:00 SGT), UTC", "row_no": "source Row"}
    schema.update({nm(c): f"WADI tag {c.strip()} (prefixed 's' = stage)" for c in keep})
    schema.update({"label_raw": "1 normal / -1 attack", "label": "normal|attack", "attack_id": "contiguous attack run",
                   "split": "time: day1 train, next 12 h test, last 12 h replay", "row_hash": "md5"})
    chk = [count_check("rows_vs_research_172801", n, 172801, tol=0.0001),
           check("blank_trailing_rows_dropped", True, dropped=blank),
           check("reconstructed_ts_matches_src_mmss", mism == 0, mismatches=mism),
           check("reconstructed_date_matches_src_date", datem == 0, mismatches=datem),
           check("attack_events_found", natt > 0, attack_runs=natt)]
    return _ml_finalize(con, out, "m21_wadi", "ml/m21_water_process", [f], schema, n, chk,
                        "iTrust terms (Kaggle mirror) – prototype use only, cite; no redistribution",
                        "Ahmed, Palleti, Mathur. WADI (2017), iTrust SUTD", "Kaggle mirror of WADI_attackdataLABLE.csv (iTrust request-only original)",
                        f"Header has trailing spaces; 'Time' column lost its hour (mm:ss.0) so ts is rebuilt from Row and cross-checked. "
                        f"All-empty tags dropped: {[c.strip() for c in empty]}", ["ts"], "time split")


# --------------------------------------------------------------------------- SWaT
def swat():
    fn, fa = RAW / "water_swat_full" / "normal.csv", RAW / "sector_water" / "swat_kaggle" / "attack.csv"
    con = connect()
    cols = [r[0] for r in con.execute(f"DESCRIBE SELECT * FROM read_csv({q(fn)}, all_varchar=true)").fetchall()]
    colsa = [r[0] for r in con.execute(f"DESCRIBE SELECT * FROM read_csv({q(fa)}, all_varchar=true)").fetchall()]
    assert [c.strip() for c in cols] == [c.strip() for c in colsa], "SWaT normal/attack headers differ"
    tags = [c for c in cols if c.strip() not in ("Timestamp", "Normal/Attack")]
    sel = ", ".join(f'"{c}"::DOUBLE AS {snake(c)}' for c in tags)
    tsx = "strptime(trim(\"Timestamp\"), '%d/%m/%Y %I:%M:%S %p')"
    con.execute(f"""CREATE TEMP TABLE s0 AS
        SELECT 'normal.csv' AS src_file, {tsx} AS ts_local, {sel}, trim("Normal/Attack") AS label_raw FROM read_csv({q(fn)}, all_varchar=true)
        UNION ALL
        SELECT 'attack.csv', {tsx}, {sel}, trim("Normal/Attack") FROM read_csv({q(fa)}, all_varchar=true)""")
    n_in = con.execute("SELECT count(*) FROM s0").fetchone()[0]
    n_exact = con.execute("SELECT count(*) FROM (SELECT DISTINCT * EXCLUDE (src_file) FROM s0)").fetchone()[0]
    n_ts = con.execute("SELECT count(DISTINCT ts_local) FROM s0").fetchone()[0]
    # dedupe: exact duplicates first, then any residual duplicate timestamps keep one deterministically (min over values)
    feat = [snake(c) for c in tags]
    nnull = " + ".join(f"({f} IS NULL)::INT" for f in feat)
    con.execute(f"CREATE TEMP TABLE s1 AS SELECT DISTINCT ON (ts_local) * FROM (SELECT DISTINCT * FROM s0) ORDER BY ts_local, ({nnull}), label_raw DESC, {feat[0]}")
    resid_null = con.execute(f"SELECT count(*) FROM s1 WHERE ({nnull}) > 0").fetchone()[0]
    out = reset_dir(PROC / "ml" / "m21_water_process" / "swat")
    write_parquet(con, f"""SELECT (ts_local AT TIME ZONE 'Asia/Singapore') AS ts, src_file, {', '.join(feat)}, label_raw,
        CASE WHEN replace(label_raw,' ','')='Attack' THEN 'attack' ELSE 'normal' END AS label,
        CASE WHEN ts_local < TIMESTAMP '2015-12-28 10:00:00' THEN 'train' WHEN ts_local < TIMESTAMP '2016-01-01 00:00:00' THEN 'test' ELSE 'replay' END AS split,
        {row_hash_expr(['ts_local'] + feat)} AS row_hash FROM s1""", out, "ts")
    met_rows = con.execute("SELECT count(*) FROM s1").fetchone()[0]
    schema = {"ts": "TIMESTAMPTZ (SGT converted to UTC), 1 Hz", "src_file": "normal.csv | attack.csv"}
    schema.update({snake(c): f"SWaT tag {c.strip()}" for c in tags})
    schema.update({"label_raw": "Normal/Attack", "label": "normal|attack",
                   "split": "train < 2015-12-28 10:00 SGT (normal week); test = attack period; replay >= 2016-01-01", "row_hash": "md5"})
    chk = [check("dedupe_accounting", True, rows_in=n_in, distinct_exact=n_exact, distinct_ts=n_ts, rows_out=met_rows,
                 rows_with_missing_tags_after_dedupe=resid_null),
           count_check("attack_rows_54621", con.execute("SELECT count(*) FROM s1 WHERE label_raw='Attack'").fetchone()[0], 54621),
           count_check("rows_vs_swat_a1_v0_944919", met_rows, 944919, tol=0.01)]
    return _ml_finalize(con, out, "m21_swat", "ml/m21_water_process", [fn, fa], schema, n_in, chk,
                        "iTrust terms – prototype use only, cite", "Goh et al., SWaT (2016), iTrust SUTD",
                        "Kaggle mirrors (normal.csv in data/raw/water_swat_full; attack.csv in data/raw/sector_water/swat_kaggle)",
                        "normal.csv carries ~495k duplicated timestamps (overlapping normal exports) – deduped by exact row, then one row per ts. "
                        "Normal-week rows (22-28 Dec) lack 7 tags (MV101, AIT201, MV201, P201, P202, P204, MV303) in this Kaggle export -> NULL (~52%). attack.csv (Kaggle) holds ONLY the attack-labelled rows of the attack period; the normal rows of that period come from normal.csv.",
                        ["ts"], "time split")


# --------------------------------------------------------------------------- BATADAL
def batadal():
    d = RAW / "sector_water"
    tmp = TMP / "batadal"
    tmp.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(d / "BATADAL_test_dataset.zip") as z:
        (tmp / "BATADAL_test_dataset.csv").write_bytes(z.read("BATADAL_test_dataset.csv"))
    con = connect()
    files = {"dataset03": d / "BATADAL_dataset03.csv", "dataset04": d / "BATADAL_dataset04.csv", "test": tmp / "BATADAL_test_dataset.csv"}
    allcols = None
    parts = []
    for k, f in files.items():
        cols = [r[0] for r in con.execute(f"DESCRIBE SELECT * FROM read_csv({q(f)}, all_varchar=true)").fetchall()]
        tags = [c for c in cols if c.strip() not in ("DATETIME", "ATT_FLAG")]
        allcols = allcols or [snake(c) for c in tags]
        assert [snake(c) for c in tags] == allcols, f"BATADAL columns differ in {k}"
        dt = [c for c in cols if c.strip() == "DATETIME"][0]
        att = [c for c in cols if c.strip() == "ATT_FLAG"]
        parts.append(f"""SELECT '{k}' AS capture, strptime(trim("{dt}"), '%d/%m/%y %H') AS ts_local,
            {', '.join(f'trim("{c}")::DOUBLE AS {snake(c)}' for c in tags)},
            {f'trim("{att[0]}")' if att else "''"} AS label_raw FROM read_csv({q(f)}, all_varchar=true)""")
    con.execute(f"CREATE TEMP TABLE b AS {' UNION ALL '.join(parts)}")
    out = reset_dir(PROC / "ml" / "m8_batadal" / "batadal")
    write_parquet(con, f"""SELECT ts_local::TIMESTAMPTZ AS ts, capture, {', '.join(allcols)}, label_raw,
        CASE label_raw WHEN '1' THEN 'attack' WHEN '0' THEN 'normal' ELSE 'unlabelled' END AS label,
        CASE capture WHEN 'dataset03' THEN 'train' WHEN 'dataset04' THEN 'test' ELSE 'replay' END AS split,
        {row_hash_expr(['capture', 'ts_local'] + allcols)} AS row_hash FROM b""", out, "ts")
    cnt = dict(con.execute("SELECT capture, count(*) FROM b GROUP BY 1").fetchall())
    chk = [count_check("dataset03_rows_8761", cnt.get("dataset03", 0), 8761), count_check("dataset04_rows_4177", cnt.get("dataset04", 0), 4177),
           count_check("test_rows_2089", cnt.get("test", 0), 2089)]
    schema = {"ts": "hourly (source has no TZ; stored as UTC)", "capture": "dataset03 | dataset04 | test"}
    schema.update({c: ("tank level m" if c.startswith("l_") else "flow L/s" if c.startswith("f_") else "status 0/1" if c.startswith("s_") else "pressure m") for c in allcols})
    schema.update({"label_raw": "ATT_FLAG (1 attack, 0 normal, -999 not labelled, '' none)", "label": "normal|attack|unlabelled",
                   "split": "dataset03 train (normal year), dataset04 test (partially labelled), test dataset replay (no labels)", "row_hash": "md5"})
    return _ml_finalize(con, out, "m8_batadal", "ml/m8_batadal", list(files.values())[:2] + [d / "BATADAL_test_dataset.zip"], schema,
                        sum(cnt.values()), chk, "BATADAL terms (public competition data, cite)",
                        "Taormina et al., BATADAL (J. Water Resour. Plann. Manage., 2018), batadal.net",
                        "https://www.batadal.net/data.html (BATADAL_dataset03.csv, BATADAL_dataset04.csv, BATADAL_test_dataset.zip)",
                        "dataset04 ATT_FLAG=-999 means not labelled (attacks only partially labelled) -> 'unlabelled'; the test set ships without labels.",
                        ["ts"], "capture split, chronological 2014 < 2016 < 2017")


# --------------------------------------------------------------------------- water quality (India)
def quality():
    d = RAW / "water_quality_india"
    con = connect()
    f = d / "IndiaAffectedWaterQualityAreas.csv"
    splitn = lambda c, n: (f"trim(regexp_replace(\"{c}\", '\\s*\\(([^()]*)\\)\\s*$', '')) AS {n}_name, "
                           f"nullif(trim(regexp_extract(\"{c}\", '\\(([^()]*)\\)\\s*$', 1)), '') AS {n}_code")
    out = reset_dir(PROC / "water" / "quality_habitations")
    write_parquet(con, f"""SELECT trim("State Name") AS state_name, {splitn('District Name','district')}, {splitn('Block Name','block')},
        {splitn('Panchayat Name','panchayat')}, {splitn('Village Name','village')}, {splitn('Habitation Name','habitation')},
        trim("Quality Parameter") AS quality_parameter, strptime("Year", '%d/%m/%Y')::DATE AS reference_date
        FROM read_csv({q(f)}, all_varchar=true, encoding='latin-1')""", out, "state_name, district_name, block_name, village_name, habitation_name, quality_parameter, reference_date")
    met = profile(con, out, ts_col="reference_date", label_col="quality_parameter")
    n_in = con.execute(f"SELECT count(*) FROM read_csv({q(f)}, all_varchar=true, encoding='latin-1')").fetchone()[0]
    r1 = finalize(out, dataset="quality_habitations", domain="water", sources=[f],
        schema={"state_name": "state", "district_name": "district", "district_code": "code in parentheses", "block_name": "block",
                "block_code": "code", "panchayat_name": "panchayat", "panchayat_code": "code", "village_name": "village",
                "village_code": "code", "habitation_name": "habitation", "habitation_code": "habitation code",
                "quality_parameter": "Fluoride|Arsenic|Iron|Salinity|Nitrate", "reference_date": "date from 'Year' (d/m/Y)"},
        sort_keys=["state_name", "district_name", "block_name", "village_name", "habitation_name"], primary_key=None,
        rows_in=n_in, metrics=met, checks=[count_check("rows_equal_source", met["rows"], n_in)],
        licence="OGD India (GODL)", citation="MoDWS/DDWS habitations affected by water quality (data.gov.in, via Kaggle)",
        refetch="kaggle datasets download (India water quality affected areas) -p data/raw/water_quality_india")
    f2 = d / "Indian_water_data.csv"
    cols = [r[0] for r in con.execute(f"DESCRIBE SELECT * FROM read_csv({q(f2)}, all_varchar=true)").fetchall()]
    nm = lambda c: snake(c.replace("¬µ", "u").replace("µ", "u"))
    num = lambda c: c not in ("STN code", "Monitoring Location", "Type Water Body", "State Name")
    sel = ", ".join((f'TRY_CAST("{c}" AS DOUBLE) AS {nm(c)}' if num(c) and c != "Year" else
                     f'TRY_CAST("{c}" AS INTEGER) AS year' if c == "Year" else f'trim("{c}") AS {nm(c)}') for c in cols)
    out2 = reset_dir(PROC / "water" / "quality_cpcb_nwmp")
    write_parquet(con, f"SELECT {sel} FROM read_csv({q(f2)}, all_varchar=true)", out2, "state_name, stn_code, year")
    met2 = profile(con, out2, label_col="type_water_body", extra_group="year")
    n2 = con.execute(f"SELECT count(*) FROM read_csv({q(f2)}, all_varchar=true)").fetchone()[0]
    r2 = finalize(out2, dataset="quality_cpcb_nwmp", domain="water", sources=[f2],
        schema={nm(c): ("year" if c == "Year" else c) for c in cols}, sort_keys=["state_name", "stn_code", "year"],
        primary_key=None, rows_in=n2, metrics=met2, checks=[count_check("rows_equal_source", met2["rows"], n2)],
        licence="MIT (Kaggle) / CPCB NWMP public data", citation="CPCB National Water Quality Monitoring Programme 2021-23 (via Kaggle)",
        refetch="kaggle datasets download (Indian water quality data) -p data/raw/water_quality_india")
    return [r1, r2]


# --------------------------------------------------------------------------- Zenodo smart water meter
def smartmeter():
    d = RAW / "water_smartmeter_zenodo"
    tmp = TMP / "smartmeter"
    tmp.mkdir(parents=True, exist_ok=True)
    hhs = []
    for z in sorted(d.glob("hh-*.zip")):
        with zipfile.ZipFile(z) as zf:
            name = [n for n in zf.namelist() if n.endswith("smartmeter.csv") and not n.startswith("__MACOSX")][0]
            (tmp / f"{z.stem}.csv").write_bytes(zf.read(name))
            hhs.append(z.stem)
    con = connect()
    parts = [f"SELECT '{h}' AS household, time::TIMESTAMPTZ AS ts, unixtime::BIGINT AS unixtime, total_m3::DOUBLE AS total_m3 FROM read_csv({q(tmp/(h+'.csv'))})" for h in hhs]
    con.execute(f"CREATE TEMP TABLE sm AS {' UNION ALL '.join(parts)}")
    out = reset_dir(PROC / "water" / "smartmeter_zenodo")
    write_parquet(con, """SELECT household, ts, unixtime, total_m3,
        round((total_m3 - lag(total_m3) OVER (PARTITION BY household ORDER BY ts))*1000, 3) AS delta_l FROM sm""", out, "household, ts")
    met = profile(con, out, ts_col="ts", extra_group="household")
    neg = con.execute(f"SELECT count(*) FROM read_parquet({q(out/'part-0.parquet')}) WHERE delta_l < 0").fetchone()[0]
    n_in = con.execute("SELECT count(*) FROM sm").fetchone()[0]
    # 15-min rollup for dashboards
    out2 = reset_dir(PROC / "water" / "smartmeter_zenodo_15min")
    write_parquet(con, f"""SELECT household, time_bucket(INTERVAL 15 MINUTE, ts) AS ts, max(total_m3) AS total_m3_end,
        sum(delta_l) AS consumption_l, count(*) AS n_reads FROM read_parquet({q(out/'part-0.parquet')}) GROUP BY 1,2""", out2, "household, ts")
    met2 = profile(con, out2, ts_col="ts")
    r1 = finalize(out, dataset="smartmeter_zenodo", domain="water", sources=list(d.glob("hh-*.zip")),
        schema={"household": "hh-XX", "ts": "UTC", "unixtime": "epoch s", "total_m3": "cumulative register m3",
                "delta_l": "litres since previous read"}, sort_keys=["household", "ts"], primary_key=["household", "ts"],
        rows_in=n_in, metrics=met, checks=[count_check("rows_equal_source", met["rows"], n_in),
                                            check("register_monotonic_ge_99_99pct", neg <= 1e-4 * n_in, negative_deltas=neg,
                                                  note="rare register glitches kept as-is (negative delta_l)")],
        licence="CC-BY-4.0", citation="Diehl Hydrus smart water meter data, Mauth (DE) 2021-22, Zenodo",
        refetch="Zenodo record (see data/raw/water_smartmeter_zenodo/info.json)",
        notes=f"Households fetched: {hhs} (research said 3; only these zips exist). German data, used only for AMR data shape.")
    r2 = finalize(out2, dataset="smartmeter_zenodo_15min", domain="water", sources=list(d.glob("hh-*.zip")),
        schema={"household": "hh", "ts": "15-min bucket start", "total_m3_end": "last register", "consumption_l": "L in bucket",
                "n_reads": "raw reads"}, sort_keys=["household", "ts"], primary_key=["household", "ts"], rows_in=n_in,
        metrics=met2, checks=[], licence="CC-BY-4.0", citation="as smartmeter_zenodo", refetch="as smartmeter_zenodo")
    return [r1, r2]


REGISTRY = {"battledim": battledim, "hai": hai, "wadi": wadi, "swat": swat, "batadal": batadal, "quality": quality,
            "smartmeter": smartmeter}

if __name__ == "__main__":
    run_selected(REGISTRY, sys.argv[1:], "water")
