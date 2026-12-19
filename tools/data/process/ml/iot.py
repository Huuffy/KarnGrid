"""IoT / IIoT / telecom network-flow intrusion training sets (M3, M3b, M3c, M6).

Usage: .venv\\Scripts\\python -I tools\\data\\process\\ml\\iot.py [edge ton 5g xiiotid wustl ciciot nbaiot iot23 mqtt diad]
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _common import (RAW, block_split, case_map, close, coerce_numeric, connect, ds_map, finalize, load_csv,  # noqa: E402
                     log, q, qi, run, snake, stage)

CIC_TS = "try_strptime(trim(CAST(Timestamp AS VARCHAR)), '%d/%m/%Y %I:%M:%S %p')"
BLOCK = ("per-class chronological block split: within each source class, the first 80% of rows in "
         "{order} -> train, the last 20% -> test")


def _present(con, table, names):
    cols = {r[0] for r in con.execute(f"DESCRIBE {table}").fetchall()}
    return [n for n in names if n in cols]


# ------------------------------------------------------------------ Edge-IIoTset (ML CSV)
def edge():
    f = RAW / "kaggle_edgeiiot/Edge-IIoTset dataset/Selected dataset for ML and DL/ML-EdgeIIoT-dataset.csv"
    m = ds_map("iot_edge")
    con = connect("edge")
    n = load_csv(con, "raw", f)
    meta_src = ["frame.time", "ip.src_host", "ip.dst_host", "arp.src.proto_ipv4", "arp.dst.proto_ipv4",
                "http.file_data", "http.request.full_uri", "http.request.uri.query", "tcp.options", "tcp.payload",
                "tcp.srcport", "icmp.transmit_timestamp", "mqtt.msg"]
    meta_src = _present(con, "raw", meta_src)
    conv = coerce_numeric(con, "raw", skip=meta_src + ["Attack_type"])
    block_split(con, "raw", "Attack_type", "_rn")
    feats, meta, orig = stage(
        con, raw="raw", label_raw="Attack_type", label=case_map("Attack_type", m["map"]), split="_split",
        source=q(f.name), order="_rn", meta={snake(c): f"CAST({qi(c)} AS VARCHAR)" for c in meta_src},
        exclude=meta_src + ["Attack_type", "Attack_label", "_split"])
    finalize(con, task="iot_edge", dataset="edge_iiotset_ml", stg="stg", features=feats, meta=meta, sources=[f],
             raw_rows=n, label_key="iot_edge", originals=orig, split_method=BLOCK.format(order="source file order"),
             notes=["The ML CSV carries no usable capture time (frame.time is shifted/garbled for many rows) and is "
                    "pre-shuffled by the authors, so the block split is effectively random within class; feature-space "
                    "dedupe + cross-split duplicate removal guard against leakage.",
                    "Identifier/payload columns the authors drop for ML (IPs, frame.time, payloads, URIs, tcp.options, "
                    "tcp.srcport, mqtt.msg) are kept as un-hashed meta columns.",
                    f"VARCHAR columns coerced to DOUBLE (non-numeric tokens -> NULL): {conv}",
                    "Attack_label (binary) dropped: it equals label != 'normal'."])
    close(con)


# ------------------------------------------------------------------ TON_IoT network
def ton():
    f = RAW / "sector_smart_city/train_test_network.csv"
    m = ds_map("iot_ton")
    con = connect("ton")
    n = load_csv(con, "raw", f)
    conv = coerce_numeric(con, "raw", skip=["type", "src_ip", "dst_ip"])
    block_split(con, "raw", "type", "_rn")
    feats, meta, orig = stage(
        con, raw="raw", label_raw="type", label=case_map("type", m["map"]), split="_split", source=q(f.name),
        order="_rn", meta={"src_ip": "src_ip", "src_port": "src_port", "dst_ip": "dst_ip"},
        exclude=["src_ip", "src_port", "dst_ip", "type", "label", "_split"])
    finalize(con, task="iot_ton", dataset="ton_iot_network", stg="stg", features=feats, meta=meta, sources=[f],
             raw_rows=n, label_key="iot_ton", originals=orig,
             split_method=BLOCK.format(order="source order (the file is grouped by class in capture order; no ts column)"),
             notes=["train_test_network.csv is the authors' 211k-row ML subset; it has no timestamp column.",
                    "'-' is kept as a literal category in string features (Zeek unset marker).",
                    f"VARCHAR columns coerced to DOUBLE: {conv}", "binary `label` column dropped (= label != normal)."])
    close(con)


# ------------------------------------------------------------------ 5G-NIDD
def g5():
    f = RAW / "telecom_5g_nidd/Combined.csv"
    m = ds_map("telecom_5g")
    con = connect("g5")
    n = load_csv(con, "raw", f)
    idx = [c for c in (r[0] for r in con.execute("DESCRIBE raw").fetchall()) if c in ("column00", "column0", "")][0]
    block_split(con, "raw", '"Attack Type", "Attack Tool"', f"{qi(idx)}")
    feats, meta, orig = stage(
        con, raw="raw", label_raw='"Attack Type"', label=case_map('"Attack Type"', m["map"]),
        extra={"attack_tool": 'CAST("Attack Tool" AS VARCHAR)'}, split="_split", source=q(f.name),
        order=qi(idx), meta={"src_index": qi(idx), "seq": "Seq"},
        exclude=[idx, "Seq", "Label", "Attack Type", "Attack Tool", "_split"])
    finalize(con, task="telecom_5g", dataset="nidd_5g", stg="stg", features=feats, meta=meta, extra_labels=["attack_tool"],
             sources=[f], raw_rows=n, label_key="telecom_5g", originals=orig, train_cap=300_000, replay_frac=0.5,
             split_method=BLOCK.format(order="Combined.csv row order (captures are concatenated in time order)") +
             "; partition = attack type × tool. Train is then capped at a 300k stratified subsample (deterministic, by row_hash); "
             "the test portion is halved into `test` (evaluation) and `replay` (simulator pool).",
             notes=["Argus `Seq` and the CSV index are kept as meta (not hashed).",
                    "Train rows beyond the 300k stratified cap are dropped (counted in _validation.json train_cap_dropped); "
                    "they are re-derivable from the raw file with this script."])
    close(con)


# ------------------------------------------------------------------ X-IIoTID
def xiiotid():
    f = RAW / "iot_xiiotid/X-IIoTID dataset.csv"
    m = ds_map("iot_xiiotid")
    con = connect("xiiotid")
    n = load_csv(con, "raw", f)
    conv = coerce_numeric(con, "raw", skip=["Date", "Scr_IP", "Des_IP", "class1", "class2", "class3"])
    block_split(con, "raw", "class1", "Timestamp, _rn")
    feats, meta, orig = stage(
        con, raw="raw", label_raw="class1", label=case_map("class1", m["map"]),
        extra={"label_stage": case_map("class2", m["stage_map"])}, split="_split", source=q(f.name),
        order="Timestamp", meta={"ts": "to_timestamp(Timestamp)", "date": "Date", "scr_ip": "Scr_IP",
                                 "scr_port": "Scr_port", "des_ip": "Des_IP"},
        exclude=["Date", "Timestamp", "Scr_IP", "Scr_port", "Des_IP", "class1", "class2", "class3", "_split"])
    bad = con.execute("SELECT count(*) FROM stg WHERE label_stage IS NULL").fetchone()[0]
    finalize(con, task="iot_xiiotid", dataset="x_iiotid", stg="stg", features=feats, meta=meta,
             extra_labels=["label_stage"], sources=[f], raw_rows=n, label_key="iot_xiiotid", originals=orig,
             split_method=BLOCK.format(order="Timestamp (epoch seconds)"),
             extra_checks=[{"check": "kill_chain_stage_mapped", "pass": bad == 0, "detail": bad}],
             notes=["label_stage = class2 kill-chain stage (M3b target), snake_cased via stage_map.",
                    "class3 (binary Attack/Normal) dropped: equals label != 'normal'.",
                    f"VARCHAR columns coerced to DOUBLE (non-numeric tokens such as '-' -> NULL): {conv}"])
    close(con)


# ------------------------------------------------------------------ WUSTL-IIoT-2021
def wustl():
    f = RAW / "iot_wustl_iiot2021/wustl_iiot_2021.csv"
    m = ds_map("iot_wustl")
    con = connect("wustl")
    n = load_csv(con, "raw", f)
    block_split(con, "raw", "Traffic", "StartTime, _rn")
    feats, meta, orig = stage(
        con, raw="raw", label_raw="Traffic", label=case_map("Traffic", m["map"]), split="_split", source=q(f.name),
        order="StartTime", meta={"ts": "CAST(StartTime AS TIMESTAMPTZ)", "ts_last": "CAST(LastTime AS TIMESTAMPTZ)",
                                 "src_addr": "SrcAddr", "dst_addr": "DstAddr", "sport": "Sport"},
        exclude=["StartTime", "LastTime", "SrcAddr", "DstAddr", "Sport", "Traffic", "Target", "_split"])
    finalize(con, task="iot_wustl", dataset="wustl_iiot_2021", stg="stg", features=feats, meta=meta, sources=[f],
             raw_rows=n, label_key="iot_wustl", originals=orig, split_method=BLOCK.format(order="StartTime"),
             notes=["Target (binary) dropped: equals label != 'normal'.",
                    "Heavily imbalanced (normal ≈ 93%); Backdoor/CommInj have only a few hundred flows."])
    close(con)


# ------------------------------------------------------------------ CICIoT2023 (partial mirror)
def ciciot():
    f = RAW / "iot_ciciot2023/IoT_Intrusion.csv"
    m = ds_map("iot_ciciot2023")
    con = connect("ciciot")
    n = load_csv(con, "raw", f)
    block_split(con, "raw", "label", "_rn")
    feats, meta, orig = stage(con, raw="raw", label_raw="label", label=case_map("label", m["map"]),
                              extra={"label_fine": "lower(replace(label, '-', '_'))"},
                              split="_split", source=q(f.name), order="_rn", exclude=["label", "_split"])
    finalize(con, task="iot_ciciot2023", dataset="ciciot2023_partial", stg="stg", features=feats, meta=meta,
             extra_labels=["label_fine"], sources=[f], raw_rows=n, label_key="iot_ciciot2023", originals=orig,
             split_method=BLOCK.format(order="source order (CIC's merged CSVs are pre-shuffled; no time column)"),
             notes=["PARTIAL mirror: first 1,048,575 rows of the merged CICIoT2023 CSVs (Excel row limit). 34 classes present.",
                    "Features are CIC's window-aggregated packet features; no IPs/timestamps exist in this release."])
    close(con)


# ------------------------------------------------------------------ N-BaIoT (device 2)
def nbaiot():
    files = sorted((RAW / "iot_nbaiot").glob("2.*.csv"))
    m = ds_map("iot_nbaiot")
    con = connect("nbaiot")
    n = load_csv(con, "raw", files)
    cls = r"regexp_extract(_file, '2\.([a-z.]+)\.csv$', 1)"
    con.execute(f"CREATE TABLE raw2 AS SELECT *, {cls} AS _cls, row_number() OVER (PARTITION BY _file ORDER BY _rn) AS _i FROM raw")
    block_split(con, "raw2", "_cls", "_i")
    feats, meta, orig = stage(
        con, raw="raw2", label_raw="_cls", label=case_map("_cls", m["map"]),
        extra={"label_fine": case_map("_cls", m["fine"])}, split="_split",
        source=r"regexp_extract(_file, '([^/\\]+)$', 1)", order="_i",
        meta={"device_id": "2", "device_name": "'Ecobee_Thermostat'", "src_row": "_i"},
        exclude=["_cls", "_i", "_split"])
    finalize(con, task="iot_nbaiot", dataset="nbaiot_device2", stg="stg", features=feats, meta=meta,
             extra_labels=["label_fine"], sources=files, raw_rows=n, label_key="iot_nbaiot", originals=orig,
             split_method=BLOCK.format(order="per-file packet order (each file is one continuous capture)"),
             notes=["Only device 2 (Ecobee thermostat) with benign + gafgyt.junk/scan + mirai.scan was fetched (full set 1.7 GB).",
                    "M3c trains on benign train rows only; attack rows are for evaluation."])
    close(con)


# ------------------------------------------------------------------ IoT-23 (Zeek conn.log.labeled)
IOT23_FIELDS = ["ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p", "proto", "service", "duration",
                "orig_bytes", "resp_bytes", "conn_state", "local_orig", "local_resp", "missed_bytes", "history",
                "orig_pkts", "orig_ip_bytes", "resp_pkts", "resp_ip_bytes", "tunnel_parents", "label", "detailed_label"]


def _read_zeek(path: Path) -> pd.DataFrame:
    rows, fields = [], None
    with open(path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.rstrip("\n")
            if line.startswith("#"):
                if line.startswith("#fields"):
                    fields = line.split("\t")[1:]
                continue
            parts = line.split("\t")
            if len(parts) == 21:  # last field = "tunnel_parents   label   detailed-label"
                tail = parts[-1].split()
                parts = parts[:-1] + (tail + ["-"] * 3)[:3]
            if len(parts) != 23:
                continue
            rows.append(parts)
    assert fields is not None
    df = pd.DataFrame(rows, columns=IOT23_FIELDS, dtype="string")
    df = df.replace({"-": pd.NA, "(empty)": pd.NA})
    df["capture"] = path.name.replace(".conn.log.labeled", "")
    df["src_row"] = range(1, len(df) + 1)
    return df


def iot23():
    files = sorted((RAW / "iot_iot23").glob("*.conn.log.labeled"))
    m = ds_map("iot_iot23")
    con = connect("iot23")
    n = 0
    for i, p in enumerate(files):
        df = _read_zeek(p)
        n += len(df)
        con.register("z", df)
        con.execute(("CREATE TABLE raw AS " if i == 0 else "INSERT INTO raw ") + "SELECT * FROM z")
        con.unregister("z")
    lr = "CASE WHEN lower(label) = 'benign' THEN 'Benign' ELSE coalesce(detailed_label, 'Malicious') END"
    con.execute(f"CREATE TABLE raw2 AS SELECT *, {lr} AS _lr FROM raw")
    block_split(con, "raw2", "capture, _lr", "TRY_CAST(ts AS DOUBLE), src_row")
    num = ["duration", "orig_bytes", "resp_bytes", "missed_bytes", "orig_pkts", "orig_ip_bytes", "resp_pkts", "resp_ip_bytes"]
    fx = {"resp_p": 'TRY_CAST("id.resp_p" AS INTEGER)', "proto": "proto", "service": "service",
          **{c: f"TRY_CAST({c} AS DOUBLE)" for c in num}, "conn_state": "conn_state",
          "local_orig": "local_orig", "local_resp": "local_resp", "history": "history"}
    feats, meta, orig = stage(
        con, raw="raw2", label_raw="_lr", label=case_map("_lr", m["map"]), split="_split", source="capture",
        order="TRY_CAST(ts AS DOUBLE)",
        meta={"ts": "to_timestamp(TRY_CAST(ts AS DOUBLE))", "capture": "capture", "uid": "uid",
              "orig_h": '"id.orig_h"', "orig_p": 'TRY_CAST("id.orig_p" AS INTEGER)', "resp_h": '"id.resp_h"'},
        exclude=[c for c in (r[0] for r in con.execute("DESCRIBE raw2").fetchall())], feature_exprs=fx)
    orig = {k: ("id.resp_p" if k == "resp_p" else k) for k in fx}
    finalize(con, task="iot_iot23", dataset="iot23_conn", stg="stg", features=feats, meta=meta, sources=files,
             raw_rows=n, label_key="iot_iot23", originals=orig,
             split_method=BLOCK.format(order="Zeek ts") + "; partition = capture × class (every capture contributes to both splits)",
             notes=["7 captures: Mirai 34-1 (DDoS, C&C, port scan), Hakai 8-1, Torii 20-1, Muhstik 3-1, 44-1, honeypots 4-1/5-1 (benign).",
                    "Zeek '-'/(empty) -> NULL. tunnel_parents dropped (always empty). label_raw = detailed-label for malicious rows."])
    close(con)


# ------------------------------------------------------------------ MQTTset (reduced)
def mqtt():
    full = RAW / "iot_mqttset/Data/FINAL_CSV/mqttdataset_reduced.csv"
    test = RAW / "iot_mqttset/Data/FINAL_CSV/test30_reduced.csv"
    m = ds_map("iot_mqtt")
    con = connect("mqtt")
    n_full = load_csv(con, "f", full, "all_varchar=true")
    n_test = load_csv(con, "t", test, "all_varchar=true")
    cols = [r[0] for r in con.execute("DESCRIBE f").fetchall() if r[0] not in ("_file", "_rn")]
    cl = ", ".join(qi(c) for c in cols)
    # provided split: test30 is a 30% subset of the full reduced set -> train = full EXCEPT ALL test30
    con.execute(f"CREATE TABLE tr AS SELECT {cl} FROM f EXCEPT ALL SELECT {cl} FROM t")
    n_tr = con.execute("SELECT count(*) FROM tr").fetchone()[0]
    con.execute(f"""CREATE TABLE raw AS SELECT {cl}, 'train' AS _split, 'FINAL_CSV/mqttdataset_reduced.csv minus test30' AS _src,
                    row_number() OVER () AS _rn FROM tr
                    UNION ALL SELECT {cl}, 'test', 'FINAL_CSV/test30_reduced.csv', 10000000 + _rn FROM t""")
    conv = coerce_numeric(con, "raw", skip=["target", "_split", "_src", "tcp.flags", "mqtt.conack.flags", "mqtt.conflags",
                                            "mqtt.hdrflags", "mqtt.msg", "mqtt.protoname"])
    feats, meta, orig = stage(con, raw="raw", label_raw="target", label=case_map("target", m["map"]),
                              extra={"label_fine": case_map("target", m["fine"])}, split="_split", source="_src",
                              order="_rn", exclude=["target", "_split", "_src"])
    finalize(con, task="iot_mqtt", dataset="mqttset_reduced", stg="stg", features=feats, meta=meta,
             extra_labels=["label_fine"], sources=[full, test], raw_rows=n_full, label_key="iot_mqtt", originals=orig,
             split_method="provided split: test = test30_reduced.csv; train = mqttdataset_reduced.csv EXCEPT ALL test30 "
                          "(the authors' train70 file is that difference)",
             extra_checks=[{"check": "full_equals_train_plus_test", "pass": n_full == n_tr + n_test,
                            "detail": {"full": n_full, "train": n_tr, "test30": n_test, "test30_rows_not_in_full": n_tr + n_test - n_full}, "severity": "warn"}],
             notes=["Hex/flag columns (tcp.flags, mqtt.*flags, mqtt.msg payload hex) are kept as strings.",
                    f"VARCHAR columns coerced to DOUBLE: {list(conv)}",
                    "Data/CSV/{bruteforce,flood,malformed,slowite}.csv (full packet captures of the attacks only) are not "
                    "converted: they are the un-reduced sources of the same rows."])
    close(con)


# ------------------------------------------------------------------ CIC IoT-DIAD 2024 (sample)
def diad():
    files = sorted((RAW / "iot_cic_diad2024/CIC-IoT-DIAD2024").rglob("*.csv"))
    m = ds_map("iot_diad")
    con = connect("diad")
    n = load_csv(con, "raw", files)
    folder = r"regexp_extract(_file, 'CIC-IoT-DIAD2024[/\\]([^/\\]+)[/\\]', 1)"
    con.execute(f"CREATE TABLE raw2 AS SELECT *, {folder} AS _cls, {CIC_TS} AS _ts FROM raw")
    nbad = con.execute("SELECT count(*) FROM raw2 WHERE _ts IS NULL").fetchone()[0]
    block_split(con, "raw2", "_cls", "_ts, _rn")
    feats, meta, orig = stage(
        con, raw="raw2", label_raw="_cls", label=case_map("_cls", m["map"]),
        extra={"label_fine": case_map("_cls", m["fine"])}, split="_split",
        source=r"regexp_extract(_file, '(CIC-IoT-DIAD2024[/\\].*)$', 1)", order="_ts",
        meta={"ts": "CAST(_ts AS TIMESTAMPTZ)", "flow_id": '"Flow ID"', "src_ip": '"Src IP"', "src_port": '"Src Port"',
              "dst_ip": '"Dst IP"'},
        exclude=["Flow ID", "Src IP", "Src Port", "Dst IP", "Timestamp", "Label", "_cls", "_ts", "_split"])
    finalize(con, task="iot_diad", dataset="cic_iot_diad2024_sample", stg="stg", features=feats, meta=meta,
             extra_labels=["label_fine"], sources=files, raw_rows=n, label_key="iot_diad", originals=orig,
             split_method=BLOCK.format(order="flow Timestamp"),
             notes=["SAMPLE only: Benign/BenignTraffic3 + BruteForce/DictionaryBruteForce flow CSVs. Label column in the "
                    "CSVs is 'NeedManualLabel'; the class is taken from the folder name.",
                    f"rows with unparseable Timestamp: {nbad}"])
    close(con)


if __name__ == "__main__":
    run({"edge": edge, "ton": ton, "5g": g5, "xiiotid": xiiotid, "wustl": wustl, "ciciot": ciciot,
         "nbaiot": nbaiot, "iot23": iot23, "mqtt": mqtt, "diad": diad}, sys.argv[1:])
