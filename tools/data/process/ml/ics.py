"""ICS / OT intrusion training sets: IEC-104 (M1), DNP3 (M2), MSU/ORNL power system (M4).

Usage: .venv\\Scripts\\python -I tools\\data\\process\\ml\\ics.py [iec104 dnp3 msu]
Inputs are the already-unpacked archives in data/interim/ics_* (data/raw/ics_*/*.7z are the originals).
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _common import (INTERIM, RAW, case_map, close, connect, ds_map, finalize, load_csv, log, q, run,  # noqa: E402
                     stage)

CIC_TS = "try_strptime(trim(CAST(Timestamp AS VARCHAR)), '%d/%m/%Y %I:%M:%S %p')"


# ------------------------------------------------------------------ IEC-104
def iec104():
    base = INTERIM / "ics_iec104/Balanced_IEC104_Train_Test_CSV_Files/iec104_train_test_csvs"
    m = ds_map("ics_iec104")
    primary_t = 15
    for kind, tag in (("cic", "cic"), ("custom", "apdu")):
        for primary in (True, False):
            timeouts = [primary_t] if primary else [30, 60, 90, 120, 180]
            files = sorted(f for t in timeouts for f in (base / f"tests_{kind}_{t}").glob("*.csv"))
            con = connect(f"iec104_{tag}_{'p' if primary else 'alt'}")
            n = load_csv(con, "raw", files)
            timeout_expr = r"CAST(regexp_extract(_file, 'tests_[a-z]+_(\d+)', 1) AS INTEGER)"
            meta, exclude, order, where, filt = {}, ["Label"], "_rn", None, {}
            if kind == "cic":
                where = f"{CIC_TS} IS NOT NULL"
                filt = {"malformed rows (shifted fields, unparseable Timestamp)":
                        con.execute(f"SELECT count(*) FROM raw WHERE {CIC_TS} IS NULL").fetchone()[0]}
                meta = {"ts": f"CAST({CIC_TS} AS TIMESTAMPTZ)", "flow_id": '"Flow ID"', "src_ip": '"Src IP"',
                        "src_port": '"Src Port"', "dst_ip": '"Dst IP"'}
                exclude += ["Flow ID", "Src IP", "Src Port", "Dst IP", "Timestamp"]
                order = f"coalesce({CIC_TS}, TIMESTAMP '1970-01-01') + to_microseconds(_rn)"
            fx = {} if primary else {"flow_timeout_s": timeout_expr}
            feats, meta_names, orig = stage(
                con, raw="raw", label_raw="Label", label=case_map("Label", m["map"]),
                extra={"label_fine": case_map("Label", m["fine"])},
                split=r"CASE WHEN contains(lower(regexp_extract(_file, '[^/\\]+$')), 'test') THEN 'test' ELSE 'train' END",
                source=r"regexp_extract(_file, '(tests_[a-z]+_\d+[/\\][^/\\]+)$', 1)", order=order,
                meta=meta, exclude=exclude, feature_exprs=fx, where=where)
            ds = f"iec104_{tag}_{primary_t}s" if primary else f"iec104_{tag}_alt_timeouts"
            finalize(con, task="ics_iec104", dataset=ds, stg="stg", features=feats, meta=meta_names,
                     extra_labels=["label_fine"], sources=files, raw_rows=n, label_key="ics_iec104", originals=orig, filtered=filt,
                     split_method="provided train/test files (balanced IEC-104 release)" +
                                  ("" if primary else "; flow_timeout_s column distinguishes 30/60/90/120/180 s"),
                     notes=[f"PRIMARY flow timeout = {primary_t} s (largest sample, lowest detection latency)." if primary else
                            "OPTIONAL alternative flow timeouts; use only for timeout-sensitivity experiments.",
                            "cic = CICFlowMeter features; apdu = authors' custom IEC-104 parser (APDU/ASDU type counts).",
                            "Original archive: data/raw/ics_iec104/balanced.7z (unpacked in data/interim/ics_iec104)."],
                     extra_manifest={"flow_timeout_s": timeouts, "feature_set": kind,
                                     "archive": "data/raw/ics_iec104/balanced.7z"})
            close(con)


# ------------------------------------------------------------------ DNP3
def dnp3():
    root = INTERIM / "ics_dnp3"
    m = ds_map("ics_dnp3")
    files = sorted(p for p in root.rglob("*.csv") if p.name.endswith(".pcap_FlowLABELED.csv")
                   and "Training_Testing" not in str(p))
    con = connect("dnp3")
    n = load_csv(con, "raw", files, "all_varchar=false")
    drop_vals = m.get("drop", [])
    n_drop = con.execute(f"SELECT count(*) FROM raw WHERE Label IN ({','.join(q(x) for x in drop_vals)})").fetchone()[0]
    cols = [c for c in (r[0] for r in con.execute("DESCRIBE raw").fetchall())]
    junk = [c for c in cols if c.startswith("Unnamed") or c in ("column0", "")]
    # capture = attack session folder; host = vantage point of the per-host pcap
    con.execute(rf"""CREATE TABLE raw2 AS SELECT *, regexp_extract(_file, 'ics_dnp3[/\\]([^/\\]+)', 1) AS _cap,
        regexp_extract(_file, '(Attacker_\d+|Master|Slave_\d+)', 1) AS _host, {CIC_TS} AS _ts FROM raw
        WHERE Label NOT IN ({','.join(q(x) for x in drop_vals)})""")
    # chronological split per capture session: flows starting in the first 70% of the session -> train
    con.execute("""CREATE TABLE cut AS SELECT _cap, min(_ts) + (max(_ts) - min(_ts)) * 0.7 AS t_cut FROM raw2 GROUP BY 1""")
    con.execute("CREATE TABLE raw3 AS SELECT r.*, c.t_cut FROM raw2 r JOIN cut c USING (_cap)")
    feats, meta_names, orig = stage(
        con, raw="raw3", label_raw="Label", label=case_map("Label", m["map"]),
        extra={"label_fine": case_map("Label", m["fine"])},
        split="CASE WHEN _ts <= t_cut THEN 'train' ELSE 'test' END",
        source=r"regexp_extract(_file, 'ics_dnp3[/\\](.*)$', 1)", order="_ts + to_microseconds(_rn)",
        meta={"ts": "CAST(_ts AS TIMESTAMPTZ)", "capture": "_cap", "capture_host": "_host", "flow_id": '"Flow ID"',
              "src_ip": '"Src IP"', "src_port": '"Src Port"', "dst_ip": '"Dst IP"'},
        exclude=["Label", "Flow ID", "Src IP", "Src Port", "Dst IP", "Timestamp", "_cap", "_host", "_ts", "t_cut"] + junk)
    per_cap = con.execute("SELECT capture, split, count(*) FROM stg GROUP BY ALL ORDER BY ALL").fetchall()
    finalize(con, task="ics_dnp3", dataset="dnp3_cic_120s", stg="stg", features=feats, meta=meta_names,
             extra_labels=["label_fine"], sources=files, raw_rows=n, filtered={"label 'No Label'": n_drop},
             label_key="ics_dnp3", originals=orig,
             split_method=("chronological per capture session: within each attack folder, flows whose start time is in the "
                           "first 70% of the session's time span -> train, later -> test. The per-host pcaps "
                           "(Attacker_01..03, Master, Slave_01..08) are concurrent views of the SAME session, so a host-file "
                           "split would put the same flow on both sides; a time cut shared by all host files avoids that."),
             notes=["CIC flows exist only at the 120 s timeout (71 files) plus 7 MITM_DoS files without a timeout folder; "
                    "120 s is therefore the primary (and only) CIC timeout. DNP3-parser flows (6 timeouts, 424 files) are "
                    "not converted here (optional; keep data/raw/ics_dnp3/dnp3.7z or re-fetch).",
                    "Dropped columns: " + ", ".join(junk) if junk else "no junk index columns",
                    "Authors' balanced train/test CSVs (Training_Testing_Balanced_CSV_Files) are a resample of the same flows and are not used."],
             extra_manifest={"rows_by_capture_split": per_cap, "archive": "data/raw/ics_dnp3/dnp3.7z"})
    close(con)


# ------------------------------------------------------------------ MSU / ORNL
def _arff_markers(path: Path) -> pd.DataFrame:
    first, mark = [], []
    data = False
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            s = line.strip()
            if not data:
                if s.lower().startswith("@data"):
                    data = True
                continue
            if not s or s.startswith("%"):
                continue
            parts = s.split(",")
            v = parts[0].strip()
            first.append(float("inf") if v.lower() in ("inf", "infinity") else (None if v in ("?", "") else float(v)))
            mark.append(int(parts[-1].strip().strip("'\"")))
    return pd.DataFrame({"idx": range(1, len(mark) + 1), "a_first": first, "scenario": mark})


def msu():
    base = INTERIM / "ics_msu"
    m = ds_map("ics_msu")
    triple = sorted((base / "triple").glob("data*.csv"), key=lambda p: int(re.findall(r"\d+", p.name)[0]))
    binary = sorted((base / "binaryAllNaturalPlusNormalVsAttacks").glob("data*.csv"), key=lambda p: int(re.findall(r"\d+", p.name)[0]))
    arffs = sorted((base / "multiclass").glob("*.arff"), key=lambda p: int(re.findall(r"\d+", p.name)[0]))
    con = connect("msu")
    n = load_csv(con, "t", triple, "nullstr=['?'], all_varchar=true")
    load_csv(con, "b", binary, "all_varchar=true")
    con.execute(r"CREATE TABLE t2 AS SELECT *, CAST(regexp_extract(_file, 'data(\d+)\.csv', 1) AS INTEGER) AS _fno, "
                r"row_number() OVER (PARTITION BY _file ORDER BY _rn) AS _idx FROM t")
    con.execute(r"CREATE TABLE b2 AS SELECT CAST(regexp_extract(_file, 'data(\d+)\.csv', 1) AS INTEGER) AS _fno, "
                'row_number() OVER (PARTITION BY _file ORDER BY _rn) AS _idx, marker AS _bin, "R1-PA1:VH" AS _b1 FROM b')
    frames = []
    for p in arffs:
        df = _arff_markers(p)
        df.insert(0, "fno", int(re.findall(r"\d+", p.name)[0]))
        frames.append(df)
    arff = pd.concat(frames, ignore_index=True)
    con.register("arff_df", arff)
    con.execute("CREATE TABLE arff AS SELECT * FROM arff_df")
    con.unregister("arff_df")
    # scenario -> group / canonical
    s2g = {s: g for g, v in m["scenario_map"].items() for s in v["scenarios"]}
    g2l = {g: v["label"] for g, v in m["scenario_map"].items()}
    con.execute("""CREATE TABLE j AS SELECT t2.*, a.scenario AS _scen, a.a_first AS _af, b2._bin, b2._b1 FROM t2
        LEFT JOIN arff a ON a.fno = t2._fno AND a.idx = t2._idx
        LEFT JOIN b2 ON b2._fno = t2._fno AND b2._idx = t2._idx""")
    align = con.execute("""SELECT count(*) total, count(_scen) matched_arff,
        count_if(abs(TRY_CAST("R1-PA1:VH" AS DOUBLE) - _af) > 1e-3) arff_value_mismatch,
        count(_bin) matched_binary, count_if("R1-PA1:VH" IS DISTINCT FROM _b1) binary_value_mismatch,
        count_if(NOT ((marker='Attack' AND _bin='Attack') OR (marker<>'Attack' AND _bin='Natural'))) binary_label_mismatch
        FROM j""").fetchone()
    group_expr = case_map("_scen", s2g)
    # scenario/triple consistency: attack scenarios must carry triple marker Attack, etc.
    incons = con.execute(f"""SELECT count(*) FROM j WHERE NOT (
        (marker='Attack' AND {group_expr} LIKE 'attack_%') OR (marker='Natural' AND {group_expr} LIKE 'natural_%')
        OR (marker='NoEvents' AND {group_expr}='no_event'))""").fetchone()[0]
    feat_cols = [c for c in (r[0] for r in con.execute("DESCRIBE t").fetchall()) if c not in ("marker", "_file", "_rn")]
    fx = {}
    from _common import snake_map, qi
    sm = snake_map(feat_cols)
    for c in feat_cols:
        fx[sm[c]] = f"TRY_CAST({qi(c)} AS DOUBLE)"
    feats, meta_names, orig = stage(
        con, raw="j", label_raw="marker", label=case_map(group_expr, g2l),
        extra={"label_fine": group_expr, "scenario": "_scen"},
        split="CASE WHEN _fno <= 11 THEN 'train' ELSE 'test' END",
        source="'triple/data' || _fno || '.csv'", order="_fno * 100000 + _idx",
        meta={"file_no": "_fno"}, exclude=list(j for j in (r[0] for r in con.execute("DESCRIBE j").fetchall())),
        feature_exprs=fx)
    orig = {sm[c]: c for c in feat_cols}
    checks = [
        {"check": "arff_rows_aligned_with_triple", "pass": align[0] == align[1] and align[2] == 0,
         "detail": {"rows": align[0], "matched": align[1], "first_value_mismatch": align[2]}},
        {"check": "binary_rows_aligned_with_triple", "pass": align[0] == align[3] and align[4] == 0 and align[5] == 0,
         "detail": {"matched": align[3], "value_mismatch": align[4], "label_mismatch": align[5]}},
        {"check": "scenario_consistent_with_triple_marker", "pass": incons == 0, "detail": incons},
    ]
    finalize(con, task="ics_msu", dataset="msu_power_system", stg="stg", features=feats, meta=meta_names,
             extra_labels=["label_fine", "scenario"], sources=triple + binary + arffs, raw_rows=n, label_key="ics_msu",
             originals=orig, extra_checks=checks,
             split_method="by capture file: data1–data11 -> train, data12–data15 -> test (each file is an independent 1% sample of all 37 scenarios)",
             notes=["One table carries all three published label granularities: label_raw = triple marker "
                    "(Attack/Natural/NoEvents; binary = Attack vs the rest), scenario = multiclass ARFF marker (1–41), "
                    "label_fine = scenario group. Binary and multiclass files hold the same rows in the same order "
                    "(verified, see checks), so they are not stored separately.",
                    "Natural faults and no-event rows map to canonical 'normal' (non-cyber); use label_raw/label_fine "
                    "for the M4 attack-vs-natural-fault model.",
                    "'inf' tokens in relay impedance columns are kept as +/-Infinity doubles."],
             extra_manifest={"archives": ["data/raw/ics_msu/triple.7z", "data/raw/ics_msu/binaryAllNaturalPlusNormalVsAttacks.7z",
                                          "data/raw/ics_msu/multiclass.7z"]})
    close(con)


if __name__ == "__main__":
    run({"iec104": iec104, "dnp3": dnp3, "msu": msu}, sys.argv[1:])
