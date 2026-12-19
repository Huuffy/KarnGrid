"""Sector training sets: cloud host (BETH, M9), IoMT (WUSTL-EHMS, ECU-IoHT, M5), vehicle/metro CAN (CICIoV2024, M7).

Usage: .venv\\Scripts\\python -I tools\\data\\process\\ml\\sector.py [beth ehms ecu ciciov]
"""
from __future__ import annotations

import sys
import zipfile
from pathlib import Path

import pandas as pd
import python_calamine as pc

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _common import (RAW, TMP, block_split, case_map, close, connect, ds_map, finalize, load_csv, q, run,  # noqa: E402
                     snake_map, qi, stage)

BLOCK = ("per-class chronological block split: within each source class, the first 80% of rows in {order} -> train, "
         "the last 20% -> test")


def beth():
    d = RAW / "cloud_beth"
    files = {"train": d / "labelled_training_data.csv", "validation": d / "labelled_validation_data.csv",
             "test": d / "labelled_testing_data.csv"}
    m = ds_map("cloud_beth")
    con = connect("beth")
    n = load_csv(con, "raw", list(files.values()), "all_varchar=false")
    so = r"regexp_extract(_file, 'labelled_([a-z]+)_data', 1)"
    lr = "'sus=' || sus || ',evil=' || evil"
    feats, meta, orig = stage(
        con, raw="raw", label_raw=lr, label=case_map(lr, m["map"]),
        extra={"sus": "CAST(sus AS TINYINT)", "evil": "CAST(evil AS TINYINT)", "split_orig": so},
        split=f"CASE WHEN {so} = 'testing' THEN 'test' ELSE 'train' END",
        source=r"regexp_extract(_file, '([^/\\]+)$', 1)", order="timestamp",
        meta={"timestamp_s": "timestamp", "host_name": "hostName"},
        exclude=["timestamp", "hostName", "sus", "evil"])
    finalize(con, task="cloud_beth", dataset="beth_process", stg="stg", features=feats, meta=meta,
             extra_labels=["sus", "evil", "split_orig"], sources=list(files.values()), raw_rows=n,
             label_key="cloud_beth", originals=orig,
             split_method="provided BETH split: training + validation -> train (split_orig keeps 'training'/'validation' "
                          "for model selection), testing -> test",
             notes=["timestamp is seconds since host boot (not wall clock); kept as meta with hostName.",
                    "Train/validation contain no evil events by design (anomaly-detection setting); evil only in test.",
                    "The per-host labelled_2021may-*.csv process logs and *-dns.csv files are the un-split source logs and "
                    "are NOT converted (the provided train/val/test is used as instructed)."])
    close(con)


def ehms():
    f = RAW / "sector_healthcare/wustl-ehms-2020_with_attacks_categories.csv"
    m = ds_map("iomt_wustl_ehms")
    con = connect("ehms")
    n = load_csv(con, "raw", f)
    block_split(con, "raw", '"Attack Category"', "_rn")
    feats, meta, orig = stage(
        con, raw="raw", label_raw='"Attack Category"', label=case_map('"Attack Category"', m["map"]), split="_split",
        source=q(f.name), order="_rn",
        meta={"src_addr": "SrcAddr", "dst_addr": "DstAddr", "sport": "Sport", "src_mac": "SrcMac", "dst_mac": "DstMac",
              "packet_num": "Packet_num"},
        exclude=["SrcAddr", "DstAddr", "Sport", "SrcMac", "DstMac", "Packet_num", "Attack Category", "Label", "_split"])
    finalize(con, task="iomt_wustl_ehms", dataset="wustl_ehms_2020", stg="stg", features=feats, meta=meta, sources=[f],
             raw_rows=n, label_key="iomt_wustl_ehms", originals=orig,
             split_method=BLOCK.format(order="source (capture) order"),
             notes=["Network flow features + patient vitals (Temp, SpO2, Pulse_Rate, SYS, DIA, Heart_rate, Resp_Rate, ST).",
                    "Binary Label dropped (= label != normal)."])
    close(con)


def ecu():
    f = RAW / "sector_healthcare/ECU_IoHT.xlsx"
    m = ds_map("iomt_ecu_ioht")
    rows = pc.CalamineWorkbook.from_path(str(f)).get_sheet_by_index(0).to_python()
    df = pd.DataFrame(rows[1:], columns=rows[0])
    df = df.astype({"No.": "int64", "Time": "float64", "Length": "float64"})
    for c in ("Source", "Destination", "Protocol", "Info", "Type", "Type of attack"):
        df[c] = df[c].astype("string")
    con = connect("ecu")
    con.register("x", df)
    con.execute("CREATE TABLE raw AS SELECT *, row_number() OVER () AS _rn FROM x")
    con.unregister("x")
    n = len(df)
    block_split(con, "raw", '"Type of attack"', 'Time, "No."')
    feats, meta, orig = stage(
        con, raw="raw", label_raw='"Type of attack"', label=case_map('"Type of attack"', m["map"]), split="_split",
        source=q(f.name), order="Time", meta={"no": '"No."', "time_s": "Time"},
        exclude=["No.", "Time", "Type", "Type of attack", "_split", "_rn"])
    finalize(con, task="iomt_ecu_ioht", dataset="ecu_ioht", stg="stg", features=feats, meta=meta, sources=[f],
             raw_rows=n, label_key="iomt_ecu_ioht", originals=orig,
             split_method=BLOCK.format(order="packet capture Time"),
             notes=["Packet-level Wireshark export: features are Source, Destination (MAC/IP/host names), Protocol, Length. "
                    "Info (Wireshark summary text) is kept as a hashed string feature; repeated identical packets (e.g. Smurf ICMP) still dedupe heavily.",
                    "Type (Attack/Normal) dropped (= label != normal)."])
    close(con)


def ciciov():
    d = RAW / "sector_transport/ciciov2024"
    # Full Kaggle set (benign + DoS + 4 spoofing classes), downloaded unzipped.
    csvs = sorted(d.glob("decimal_*.csv"))
    zips = csvs  # recorded as sources in the manifest
    m = ds_map("can_ciciov")
    con = connect("ciciov")
    n = load_csv(con, "raw", csvs)
    block_split(con, "raw", "specific_class", "_rn")
    feats, meta, orig = stage(
        con, raw="raw", label_raw="specific_class", label=case_map("specific_class", m["map"]),
        extra={"label_fine": case_map("specific_class", m["fine"])}, split="_split",
        source=r"regexp_extract(_file, '([^/\\]+)$', 1)", order="_rn",
        exclude=["label", "category", "specific_class", "_split"])
    finalize(con, task="can_ciciov", dataset="ciciov2024_decimal", stg="stg", features=feats, meta=meta, sources=zips,
             raw_rows=n, label_key="can_ciciov", originals=orig, replay_frac=0.3,
             split_method=BLOCK.format(order="CAN frame order"),
             notes=["Full decimal set: benign + DoS + spoofing GAS/RPM/SPEED/STEERING_WHEEL.",
                    "CAN frames repeat heavily, so feature-space dedupe removes most rows (ID + 8 payload bytes)."])
    close(con)


if __name__ == "__main__":
    run({"beth": beth, "ehms": ehms, "ecu": ecu, "ciciov": ciciov}, sys.argv[1:])
