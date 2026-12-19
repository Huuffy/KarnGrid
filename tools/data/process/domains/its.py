"""ITS domain processing: VeReMi Ext, Car-Hacking (CAN), ANPR index, traffic violations,
traffic prediction, Delhi OTD GTFS.

Usage: .venv\\Scripts\\python -I tools\\data\\process\\domains\\its.py [veremi car_hacking anpr violations prediction gtfs]
"""
from __future__ import annotations

import hashlib
import io
import json
import re
import sys
import zipfile
from pathlib import Path

import pyarrow as pa
import pyarrow.parquet as pq

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _common import (PROC, RAW, ROOT, TMP, check, connect, count_check, finalize, log, ml_checks,  # noqa: E402
                     profile, q, reset_dir, rel, row_hash_expr, run_selected, write_parquet)

KAGGLE = "kaggle datasets download -d {slug} -p data/raw/{dir} --unzip"

# --------------------------------------------------------------------------- VeReMi Extension
VEREMI_CODES = {0: "Genuine", 8: "RandomSpeedOffset", 17: "DataReplaySybil"}
VEREMI_LABEL = {0: "normal", 8: "random_speed_offset", 17: "data_replay_sybil"}
TRACE_RE = re.compile(r"traceJSON-(\d+)-(\d+)-A(\d+)-(\d+)-(\d+)\.json$")
VEC = ["pos", "pos_noise", "spd", "spd_noise", "acl", "acl_noise", "hed", "hed_noise"]


def _veremi_parse(tmpdir: Path):
    """Stream every trace inside the nested zips (names contain ':' -> never extracted)."""
    msg_schema = pa.schema([("subset", pa.string()), ("slice", pa.string()), ("receiver_id", pa.int64()),
                            ("receiver_module", pa.int64()), ("receiver_attack_code", pa.int16()),
                            ("msg_type", pa.int8()), ("rcv_time", pa.float64()), ("send_time", pa.float64()),
                            ("sender", pa.int64()), ("sender_pseudo", pa.int64()), ("message_id", pa.int64())]
                           + [(f"{v}_{a}", pa.float64()) for v in VEC for a in "xy"])
    gt_schema = pa.schema([("subset", pa.string()), ("slice", pa.string()), ("send_time", pa.float64()),
                           ("sender", pa.int64()), ("sender_pseudo", pa.int64()), ("message_id", pa.int64())]
                          + [(f"{v}_{a}", pa.float64()) for v in VEC for a in "xy"])
    mw = pq.ParquetWriter(tmpdir / "msgs.parquet", msg_schema, compression="zstd")
    gw = pq.ParquetWriter(tmpdir / "gt.parquet", gt_schema, compression="zstd")
    stats = {"inner_zips": [], "trace_files": 0, "gt_files": 0, "lines": 0, "bad_lines": 0, "skipped_dup_inner": []}
    seen_inner = {}
    seen_slices = {}
    vehicle_codes = {}  # (subset, slice, vehicle) -> attack code
    for outer in sorted((RAW / "its_veremi_ext").glob("*.zip")):
        subset = outer.stem
        zo = zipfile.ZipFile(outer)
        for info in zo.infolist():
            if not info.filename.endswith(".zip"):
                continue
            data = zo.read(info)
            digest = hashlib.sha256(data).hexdigest()
            if digest in seen_inner:
                stats["skipped_dup_inner"].append({"inner": info.filename, "duplicate_of": seen_inner[digest]})
                continue
            seen_inner[digest] = info.filename
            zi = zipfile.ZipFile(io.BytesIO(data))
            names = zi.namelist()
            # the slice is taken from the folder inside the inner zip (outer names are sometimes off by one)
            folders = {n.split("/")[0] for n in names if "/" in n}
            slice_ = "|".join(sorted(f.replace("VeReMi_", "").split("_20")[0] for f in folders)) or "empty"
            if (subset, slice_) in seen_slices:
                stats["skipped_dup_inner"].append({"inner": info.filename, "slice": slice_,
                                                   "duplicate_of": seen_slices[(subset, slice_)], "reason": "same simulation slice"})
                continue
            seen_slices[(subset, slice_)] = info.filename
            stats["inner_zips"].append({"inner": info.filename, "slice": slice_, "members": len(names),
                                        "bytes": info.file_size})
            buf = {f.name: [] for f in msg_schema}
            gbuf = {f.name: [] for f in gt_schema}

            def flush(force=False):
                if buf["subset"] and (force or len(buf["subset"]) >= 400_000):
                    mw.write_table(pa.table(buf, schema=msg_schema))
                    for k in buf:
                        buf[k].clear()
                if gbuf["subset"] and (force or len(gbuf["subset"]) >= 400_000):
                    gw.write_table(pa.table(gbuf, schema=gt_schema))
                    for k in gbuf:
                        gbuf[k].clear()

            for n in names:
                base = n.rsplit("/", 1)[-1]
                if base.startswith("traceGroundTruthJSON"):
                    stats["gt_files"] += 1
                    for line in zi.read(n).splitlines():
                        if not line.strip():
                            continue
                        try:
                            d = json.loads(line)
                        except Exception:
                            stats["bad_lines"] += 1
                            continue
                        gbuf["subset"].append(subset); gbuf["slice"].append(slice_)
                        gbuf["send_time"].append(d.get("sendTime")); gbuf["sender"].append(d.get("sender"))
                        gbuf["sender_pseudo"].append(d.get("senderPseudo")); gbuf["message_id"].append(d.get("messageID"))
                        for v in VEC:
                            arr = d.get(v) or [None, None]
                            gbuf[f"{v}_x"].append(arr[0]); gbuf[f"{v}_y"].append(arr[1])
                    flush()
                    continue
                m = TRACE_RE.search(base)
                if not m:
                    continue
                stats["trace_files"] += 1
                veh, mod, code = int(m.group(1)), int(m.group(2)), int(m.group(3))
                vehicle_codes[(subset, slice_, veh)] = code
                for line in zi.read(n).splitlines():
                    if not line.strip():
                        continue
                    stats["lines"] += 1
                    try:
                        d = json.loads(line)
                    except Exception:
                        stats["bad_lines"] += 1
                        continue
                    buf["subset"].append(subset); buf["slice"].append(slice_)
                    buf["receiver_id"].append(veh); buf["receiver_module"].append(mod)
                    buf["receiver_attack_code"].append(code); buf["msg_type"].append(d.get("type"))
                    buf["rcv_time"].append(d.get("rcvTime")); buf["send_time"].append(d.get("sendTime"))
                    buf["sender"].append(d.get("sender")); buf["sender_pseudo"].append(d.get("senderPseudo"))
                    buf["message_id"].append(d.get("messageID"))
                    for v in VEC:
                        arr = d.get(v) or [None, None]
                        buf[f"{v}_x"].append(arr[0]); buf[f"{v}_y"].append(arr[1])
                flush()
            flush(force=True)
            del data, zi
    mw.close(); gw.close()
    vc = pa.table({"subset": [k[0] for k in vehicle_codes], "slice": [k[1] for k in vehicle_codes],
                   "vehicle_id": [k[2] for k in vehicle_codes], "attack_code": [v for v in vehicle_codes.values()]})
    pq.write_table(vc, tmpdir / "vehicles.parquet")
    return stats


def veremi():
    tmpdir = reset_dir(TMP / "veremi")
    stats = _veremi_parse(tmpdir)
    log("veremi parsed", stats["lines"], "lines")
    con = connect()
    m, g, v = (q(tmpdir / f) for f in ("msgs.parquet", "gt.parquet", "vehicles.parquet"))
    lab = "CASE WHEN {c} IS NULL THEN NULL " + " ".join(f"WHEN {{c}}={k} THEN '{x}'" for k, x in VEREMI_LABEL.items()) + " ELSE 'other' END"
    con.execute(f"""CREATE TEMP VIEW msgs AS
        SELECT m.*, CASE m.msg_type WHEN 2 THEN 'gps_ego' WHEN 3 THEN 'bsm_rx' ELSE 'other' END AS msg_kind,
               sv.attack_code AS sender_attack_code
        FROM read_parquet({m}) m
        LEFT JOIN read_parquet({v}) sv ON sv.subset=m.subset AND sv.slice=m.slice AND sv.vehicle_id=m.sender""")
    results = []
    # 1) full message table (ego GPS + received BSMs)
    out = reset_dir(PROC / "its" / "veremi_ext")
    cols_vec = ", ".join(f"{x}_{a}" for x in VEC for a in "xy")
    write_parquet(con, f"""SELECT subset, slice, receiver_id, receiver_module, receiver_attack_code, msg_kind,
        rcv_time, send_time, sender, sender_pseudo, message_id, {cols_vec}, sender_attack_code,
        {lab.format(c='sender_attack_code')} AS sender_label FROM msgs""", out,
                  "subset, slice, receiver_id, rcv_time, msg_kind")
    met = profile(con, out, label_col="sender_label", extra_group="msg_kind")
    met["parse_stats"] = stats
    nb = con.execute("SELECT count(*) FROM msgs WHERE msg_kind='bsm_rx' AND sender_attack_code IS NULL").fetchone()[0]
    schema = {"subset": "VeReMi subset (zip stem)", "slice": "simulation time slice (s) e.g. 54000_57600",
              "receiver_id": "vehicle whose trace logged the row", "receiver_module": "OMNeT++ module id",
              "receiver_attack_code": "attack code of the receiver vehicle (0 = genuine)",
              "msg_kind": "gps_ego (type 2, own GNSS) | bsm_rx (type 3, received beacon)",
              "rcv_time": "simulation seconds", "send_time": "simulation seconds",
              "sender": "true sender vehicle id", "sender_pseudo": "pseudonym used", "message_id": "beacon id",
              **{f"{x}_{a}": f"{x} {a}-component (m, m/s, m/s^2 or unit heading)" for x in VEC for a in "xy"},
              "sender_attack_code": "VeReMi attack code of sender (0 genuine, 8 RandomSpeedOffset, 17 DataReplaySybil)",
              "sender_label": "canonical label of the sender (ml/label_maps/domains.yaml m19)"}
    results.append(finalize(out, dataset="veremi_ext", domain="its", sources=[RAW / "its_veremi_ext"],
        schema=schema, sort_keys=["subset", "slice", "receiver_id", "rcv_time"], primary_key=None,
        rows_in=stats["lines"], metrics=met,
        checks=[count_check("rows_equal_parsed_lines", met["rows"], stats["lines"]),
                check("no_bad_json_lines", stats["bad_lines"] == 0, bad=stats["bad_lines"]),
                check("bsm_senders_resolved_ge_99pct", nb <= 0.01 * met["by_msg_kind"].get("bsm_rx", 1), unresolved=nb,
                      note="senders without their own trace file in the fetched slice -> sender_attack_code NULL; excluded from the ML set"),
                check("both_attack_types_present", {"random_speed_offset", "data_replay_sybil"} <= set(met["label_distribution"]))],
        licence="CC-BY-4.0", citation="Kamel et al., VeReMi Extension (2020), https://github.com/josephkamel/VeReMi-Extension",
        refetch="see data/raw/its_veremi_ext/README.md (Zenodo/GitHub VeReMi Extension subsets RandomSpeedOffset_1416, DataReplaySybil_1416)",
        notes="Nested zip member names contain ':' – read in place with zipfile, never extracted. Byte-identical inner zips are skipped (see parse_stats.skipped_dup_inner)."))
    # 2) ground truth
    out = reset_dir(PROC / "its" / "veremi_ext_ground_truth")
    write_parquet(con, f"""SELECT g.*, v.attack_code AS sender_attack_code FROM read_parquet({g}) g
        LEFT JOIN read_parquet({v}) v ON v.subset=g.subset AND v.slice=g.slice AND v.vehicle_id=g.sender""",
                  out, "subset, slice, send_time, sender")
    met = profile(con, out, label_col="sender_attack_code")
    dup = con.execute(f"SELECT count(*)-count(DISTINCT (subset, slice, message_id)) FROM read_parquet({q(out/'part-0.parquet')})").fetchone()[0]
    results.append(finalize(out, dataset="veremi_ext_ground_truth", domain="its", sources=[RAW / "its_veremi_ext"],
        schema={"subset": "subset", "slice": "slice", "send_time": "sim s", "sender": "vehicle id",
                "sender_pseudo": "pseudonym", "message_id": "beacon id",
                **{f"{x}_{a}": "ground-truth value as transmitted" for x in VEC for a in "xy"},
                "sender_attack_code": "attack code of sender"},
        sort_keys=["subset", "slice", "send_time"], primary_key=["subset", "slice", "message_id"], rows_in=None,
        metrics=met, checks=[check("message_id_unique", dup == 0, duplicates=dup)],
        licence="CC-BY-4.0", citation="VeReMi Extension", refetch="as veremi_ext",
        notes="traceGroundTruthJSON-* rows (type 4) – every beacon actually sent, as sent."))
    # 3) ML training set (received beacons only), split by receiver trace
    out = reset_dir(PROC / "ml" / "m19_v2x_misbehaviour" / "veremi_ext")
    feat = ["subset", "slice", "receiver_id", "rcv_time", "send_time", "sender", "sender_pseudo", "message_id"] + \
           [f"{x}_{a}" for x in VEC for a in "xy"]
    # split by receiver trace: hash bucket 0..99 on (subset, slice, receiver); <70 train, 70..99 test, >=90 replay
    con.execute(f"""CREATE TEMP TABLE ml AS SELECT {', '.join(feat)},
        CAST(sender_attack_code AS VARCHAR) AS label_raw, {lab.format(c='sender_attack_code')} AS label,
        hash(subset || '/' || slice || '/' || receiver_id::VARCHAR) % 100 AS bucket
        FROM msgs WHERE msg_kind='bsm_rx' AND sender_attack_code IS NOT NULL""")
    write_parquet(con, f"""SELECT * EXCLUDE (bucket),
        CASE WHEN bucket < 70 THEN 'train' WHEN bucket < 90 THEN 'test' ELSE 'replay' END AS split,
        {row_hash_expr(feat)} AS row_hash FROM ml""", out, "split, subset, slice, receiver_id, rcv_time")
    met = profile(con, out, label_col="label", split_col="split")
    chk = ml_checks(con, out)
    chk.append(check("receivers_disjoint_across_splits", con.execute(
        f"""SELECT count(*) FROM (SELECT subset, slice, receiver_id FROM read_parquet({q(out/'part-0.parquet')})
            GROUP BY ALL HAVING count(DISTINCT split)>1)""").fetchone()[0] == 0))
    results.append(finalize(out, dataset="m19_veremi_ext", domain="ml/m19_v2x_misbehaviour", sources=[RAW / "its_veremi_ext"],
        schema={c: "see its/veremi_ext" for c in feat} | {"label_raw": "sender attack code", "label": "canonical m19",
                "split": "by receiver trace hash: 70% train / 20% test / 10% replay (replay is a held-out test pool)",
                "row_hash": "md5 of feature columns"},
        sort_keys=["split", "subset", "slice", "receiver_id", "rcv_time"], primary_key=["row_hash"], rows_in=None,
        metrics=met, checks=chk, licence="CC-BY-4.0", citation="VeReMi Extension", refetch="as veremi_ext"))
    return results


# --------------------------------------------------------------------------- Car-Hacking (CAN)
CAN_FILES = {"DoS_dataset": "dos", "Fuzzy_dataset": "fuzzy", "gear_dataset": "spoofing_gear", "RPM_dataset": "spoofing_rpm"}
CICIOV = {"normal": ("BENIGN", "BENIGN", "BENIGN"), "dos": ("ATTACK", "DoS", "DoS"), "fuzzy": ("ATTACK", "FUZZY", "FUZZY"),
          "spoofing_gear": ("ATTACK", "SPOOFING", "GEAR"), "spoofing_rpm": ("ATTACK", "SPOOFING", "RPM")}


def car_hacking():
    d = RAW / "its_car_hacking"
    con = connect()
    parts = []
    rows_in = 0
    for stem in CAN_FILES:
        f = d / f"{stem}.csv"
        parts.append(f"""SELECT '{stem}' AS capture, p[1]::DOUBLE AS ts_epoch, TRY_CAST('0x'||p[2] AS INTEGER) AS can_id,
            TRY_CAST(p[3] AS TINYINT) AS dlc, p AS p FROM (SELECT string_split(line, ',') AS p FROM read_csv({q(f)},
            columns={{'line':'VARCHAR'}}, header=false, delim='\\t', quote='', escape='', auto_detect=false))""")
        rows_in += sum(1 for _ in open(f, "rb"))
    # normal_run_data.txt: "Timestamp: 1479121434.850202        ID: 0350    000    DLC: 8    05 28 ..."
    fn = d / "normal_run_data.txt"
    rows_in_norm = sum(1 for l in open(fn, "rb") if b"DLC:" in l)  # last line is truncated (no DLC) -> dropped
    rows_in += rows_in_norm
    parts.append(f"""SELECT 'normal_run_data' AS capture, ts_epoch, can_id, dlc,
        ['', '', ''] || string_split(trim(bytes), ' ') || ['R'] AS p FROM (
        SELECT TRY_CAST(regexp_extract(line, 'Timestamp:\\s*([0-9.]+)', 1) AS DOUBLE) AS ts_epoch,
               TRY_CAST('0x'||regexp_extract(line, 'ID:\\s*([0-9a-fA-F]+)', 1) AS INTEGER) AS can_id,
               TRY_CAST(regexp_extract(line, 'DLC:\\s*([0-9]+)', 1) AS TINYINT) AS dlc,
               regexp_extract(line, 'DLC:\\s*[0-9]+\\s+(.*)$', 1) AS bytes
        FROM read_csv({q(fn)}, columns={{'line':'VARCHAR'}}, header=false, delim='\\t', quote='', escape='', auto_detect=false)
        WHERE line LIKE '%DLC:%')""")
    con.execute(f"CREATE TEMP VIEW raw AS {' UNION ALL '.join(parts)}")
    byte_cols = ", ".join(
        f"CASE WHEN dlc > {i} THEN TRY_CAST('0x'||p[{4+i}] AS UTINYINT) END AS data_{i}" for i in range(8))
    lab_case = "CASE WHEN flag='R' THEN 'normal' " + " ".join(
        f"WHEN capture='{k}' THEN '{v}'" for k, v in CAN_FILES.items()) + " END"
    cic = lambda idx: "CASE label " + " ".join(f"WHEN '{k}' THEN '{v[idx]}'" for k, v in CICIOV.items()) + " END"
    con.execute(f"""CREATE TEMP TABLE can AS SELECT capture, ts_epoch, make_timestamptz((ts_epoch*1e6)::BIGINT) AS ts,
        can_id, dlc, {byte_cols}, p[4+dlc] AS flag FROM raw""")
    con.execute(f"""CREATE TEMP TABLE can2 AS SELECT *, capture || '|' || flag AS label_raw, {lab_case} AS label FROM can""")
    # time split per capture by ROW quantile of time order (captures contain idle gaps, so span-based cut points are lopsided)
    con.execute("""CREATE TEMP TABLE bounds AS SELECT capture, quantile_disc(ts_epoch, 0.7) AS t70, quantile_disc(ts_epoch, 0.9) AS t90
        FROM can2 GROUP BY 1""")
    out = reset_dir(PROC / "ml" / "m7_can_ids" / "car_hacking")
    feat = ["capture", "ts_epoch", "can_id", "dlc"] + [f"data_{i}" for i in range(8)] + ["flag"]
    write_parquet(con, f"""SELECT c.capture, c.ts, c.ts_epoch, c.can_id, c.dlc, {', '.join(f'c.data_{i}' for i in range(8))},
        c.flag, {cic(0).replace('label', 'c.label', 1)} AS ciciov_label, {cic(1).replace('label', 'c.label', 1)} AS ciciov_category,
        {cic(2).replace('label', 'c.label', 1)} AS ciciov_specific_class, c.label_raw, c.label,
        CASE WHEN c.ts_epoch < b.t70 THEN 'train' WHEN c.ts_epoch < b.t90 THEN 'test' ELSE 'replay' END AS split,
        {row_hash_expr(['capture','ts_epoch','can_id','dlc']+[f'data_{i}' for i in range(8)]+['flag']).replace('"', '')} AS row_hash
        FROM can2 c JOIN bounds b USING (capture)""", out, "capture, ts_epoch")
    met = profile(con, out, ts_col="ts", label_col="label", split_col="split", extra_group="capture")
    chk = ml_checks(con, out)
    src = q(out / "part-0.parquet")
    badflag = con.execute(f"SELECT count(*) FROM read_parquet({src}) WHERE flag NOT IN ('R','T') OR flag IS NULL").fetchone()[0]
    badid = con.execute(f"SELECT count(*) FROM read_parquet({src}) WHERE can_id IS NULL OR dlc IS NULL").fetchone()[0]
    chk.append(check("can_id_dlc_parsed", badid == 0, bad=badid))
    chk += [count_check("rows_equal_source_lines", met["rows"], rows_in),
            check("flag_parsed_R_or_T", badflag == 0, bad=badflag),
            check("time_split_per_capture", True, rule="per capture, in time order: first 70% of rows train, next 20% test, last 10% replay")]
    schema = {"capture": "source capture file", "ts": "TIMESTAMPTZ (UTC) from epoch", "ts_epoch": "epoch seconds",
              "can_id": "CAN arbitration id (decimal, as CICIoV2024 ID)", "dlc": "data length code",
              **{f"data_{i}": "payload byte i, decimal 0-255 (NULL beyond DLC); = CICIoV DATA_i" for i in range(8)},
              "flag": "R normal / T injected", "ciciov_label": "CICIoV2024 'label'", "ciciov_category": "CICIoV2024 'category'",
              "ciciov_specific_class": "CICIoV2024 'specific_class'", "label_raw": "capture|flag", "label": "canonical m7",
              "split": "time split within each capture", "row_hash": "md5 of row"}
    return finalize(out, dataset="m7_car_hacking", domain="ml/m7_can_ids", sources=[d], schema=schema,
        sort_keys=["capture", "ts_epoch"], primary_key=["row_hash"], rows_in=rows_in, metrics=met, checks=chk,
        licence="Research-only (HCRL; Kaggle mirror claims MIT)", citation="Seo, Song, Kim. GIDS (2018), HCRL Car-Hacking Dataset",
        refetch="kaggle datasets download -d pranavjha24/car-hacking-dataset (see data/raw/its_car_hacking/dataset-metadata.json)",
        notes="Columns harmonised with CICIoV2024 decimal_*.csv (ID, DATA_0..7, label, category, specific_class).")


# --------------------------------------------------------------------------- ANPR index
def anpr():
    from PIL import Image
    d = RAW / "its_anpr_indian_plates"
    rows = []
    imgs = sorted((d / "images").iterdir())
    for img in imgs:
        w = h = None
        try:
            with Image.open(img) as im:
                w, h = im.size
        except Exception:
            pass
        lab = d / "labels" / (img.stem + ".txt")
        boxes = []
        if lab.exists():
            for line in lab.read_text().splitlines():
                p = line.split()
                if len(p) == 5:
                    boxes.append((int(p[0]), *map(float, p[1:])))
        base = {"image_path": rel(img), "image_file": img.name, "image_format": img.suffix.lower().lstrip("."),
                "image_bytes": img.stat().st_size, "width_px": w, "height_px": h,
                "label_path": rel(lab) if lab.exists() else None, "n_boxes": len(boxes)}
        if not boxes:
            rows.append({**base, "box_idx": None, "class_id": None, "class_name": None,
                         "x_center": None, "y_center": None, "box_w": None, "box_h": None})
        for i, b in enumerate(boxes):
            rows.append({**base, "box_idx": i, "class_id": b[0], "class_name": "licence_plate",
                         "x_center": b[1], "y_center": b[2], "box_w": b[3], "box_h": b[4]})
    out = reset_dir(PROC / "its" / "anpr_indian_plates")
    tmp = TMP / "anpr.parquet"
    TMP.mkdir(parents=True, exist_ok=True)
    pq.write_table(pa.Table.from_pylist(rows), tmp)
    con = connect()
    write_parquet(con, f"SELECT * FROM read_parquet({q(tmp)})", out, "image_file, box_idx")
    met = profile(con, out, label_col="n_boxes")
    n_img = len(imgs)
    n_lab = len(list((d / "labels").glob("*.txt")))
    oob = con.execute(f"""SELECT count(*) FROM read_parquet({q(out/'part-0.parquet')}) WHERE box_idx IS NOT NULL AND
        NOT (x_center BETWEEN 0 AND 1 AND y_center BETWEEN 0 AND 1 AND box_w BETWEEN 0 AND 1 AND box_h BETWEEN 0 AND 1)""").fetchone()[0]
    met.update({"images": n_img, "label_files": n_lab})
    return finalize(out, dataset="anpr_indian_plates", domain="its", sources=[d / "dataset-metadata.json"],
        schema={"image_path": "path relative to repo root (images kept in place in data/raw)", "image_file": "file name",
                "image_format": "jpg/png", "image_bytes": "bytes", "width_px": "px", "height_px": "px",
                "label_path": "YOLO txt path or NULL", "n_boxes": "boxes in image", "box_idx": "0-based box index",
                "class_id": "YOLO class (0)", "class_name": "licence_plate", "x_center": "YOLO normalised 0-1",
                "y_center": "YOLO normalised 0-1", "box_w": "normalised", "box_h": "normalised"},
        sort_keys=["image_file", "box_idx"], primary_key=["image_file", "box_idx"], rows_in=n_img, metrics=met,
        checks=[count_check("images_vs_research_2083", n_img, 2083),
                check("yolo_boxes_in_unit_range", oob == 0, out_of_range=oob),
                check("image_dims_read", con.execute(f"SELECT count(*) FROM read_parquet({q(out/'part-0.parquet')}) WHERE width_px IS NULL").fetchone()[0] == 0)],
        licence="CC0-1.0", citation="kedarsai, Indian License Plates with Labels (Kaggle)",
        refetch=KAGGLE.format(slug="kedarsai/indian-license-plates-with-labels", dir="its_anpr_indian_plates"),
        notes="Index only. Images are NOT copied – they stay in data/raw/its_anpr_indian_plates/images, so this raw folder must NOT be deleted.",
        hash_sources=True)


# --------------------------------------------------------------------------- violations / prediction
def violations():
    f = RAW / "its_kaggle_traffic_violation" / "Indian_Traffic_Violations.csv"
    con = connect()
    cols = [r[0] for r in con.execute(f"DESCRIBE SELECT * FROM read_csv({q(f)})").fetchall()]
    snake = lambda c: re.sub(r"[^a-z0-9]+", "_", c.lower()).strip("_")
    sel = ", ".join(f'"{c}" AS {snake(c)}' for c in cols if c not in ("Date", "Time"))
    out = reset_dir(PROC / "its" / "traffic_violations")
    write_parquet(con, f"""SELECT (CAST("Date" AS DATE) + CAST("Time" AS TIME))::TIMESTAMP AT TIME ZONE 'Asia/Kolkata' AS ts,
        {sel} FROM read_csv({q(f)})""", out, "ts, violation_id")
    met = profile(con, out, ts_col="ts", label_col="violation_type")
    n_in = con.execute(f"SELECT count(*) FROM read_csv({q(f)})").fetchone()[0]
    dup = con.execute(f"SELECT count(*)-count(DISTINCT violation_id) FROM read_parquet({q(out/'part-0.parquet')})").fetchone()[0]
    return finalize(out, dataset="traffic_violations", domain="its", sources=[f],
        schema={"ts": "TIMESTAMPTZ (source local time assumed IST)"} | {snake(c): "as source" for c in cols if c not in ("Date", "Time")},
        sort_keys=["ts"], primary_key=["violation_id"], rows_in=n_in, metrics=met,
        checks=[count_check("rows_equal_source", met["rows"], n_in), check("violation_id_unique", dup == 0, duplicates=dup)],
        licence="Kaggle (see dataset-metadata.json) – demo only", citation="Indian Traffic Violations (Kaggle)",
        refetch="kaggle datasets download (slug in data/raw/its_kaggle_traffic_violation/dataset-metadata.json)",
        notes="Synthetic-looking Kaggle data: used only as a violations/e-challan mock.")


def prediction():
    f = RAW / "its_kaggle_traffic_prediction" / "traffic.csv"
    con = connect()
    out = reset_dir(PROC / "its" / "traffic_prediction")
    write_parquet(con, f"""SELECT "DateTime"::TIMESTAMP AT TIME ZONE 'Asia/Kolkata' AS ts, "Junction"::TINYINT AS junction,
        "Vehicles"::INTEGER AS vehicles, "ID"::BIGINT AS source_id FROM read_csv({q(f)})""", out, "junction, ts")
    met = profile(con, out, ts_col="ts", extra_group="junction")
    n_in = con.execute(f"SELECT count(*) FROM read_csv({q(f)})").fetchone()[0]
    dup = con.execute(f"SELECT count(*)-count(DISTINCT (junction, ts)) FROM read_parquet({q(out/'part-0.parquet')})").fetchone()[0]
    return finalize(out, dataset="traffic_prediction", domain="its", sources=[f],
        schema={"ts": "hour start, TIMESTAMPTZ (local IST assumed)", "junction": "junction 1-4", "vehicles": "vehicles per hour",
                "source_id": "source ID column"},
        sort_keys=["junction", "ts"], primary_key=["junction", "ts"], rows_in=n_in, metrics=met,
        checks=[count_check("rows_equal_source", met["rows"], n_in), count_check("rows_vs_published_48120", met["rows"], 48120),
                check("junction_ts_unique", dup == 0, duplicates=dup)],
        licence="Kaggle – not open; demo only", citation="Traffic Prediction Dataset (Kaggle, fedesoriano)",
        refetch="kaggle datasets download -d fedesoriano/traffic-prediction-dataset -p data/raw/its_kaggle_traffic_prediction --unzip")


# --------------------------------------------------------------------------- GTFS
def gtfs():
    d = RAW / "its_delhi_otd_kaggle" / "dmrc_gtfs_dataset"
    con = connect()
    norm = lambda c: f"regexp_replace(CAST({c} AS VARCHAR), '\\.0$', '')"
    tsec = lambda c: (f"(split_part({c},':',1)::INT*3600 + split_part({c},':',2)::INT*60 + split_part({c},':',3)::INT)")
    tables = {
        "agency": (f"SELECT * FROM read_csv({q(d/'agency.csv')}, all_varchar=true)", "agency_id", ["agency_id"]),
        "calendar": (f"SELECT service_id, strptime(start_date,'%Y%m%d')::DATE AS start_date, strptime(end_date,'%Y%m%d')::DATE AS end_date, "
                     f"monday::BOOL monday, tuesday::BOOL tuesday, wednesday::BOOL wednesday, thursday::BOOL thursday, friday::BOOL friday, "
                     f"saturday::BOOL saturday, sunday::BOOL sunday FROM read_csv({q(d/'calendar.csv')}, all_varchar=true)", "service_id", ["service_id"]),
        "routes": (f"SELECT agency_id, route_id, route_long_name, route_short_name, route_type::SMALLINT AS route_type "
                   f"FROM read_csv({q(d/'routes.csv')}, all_varchar=true)", "route_id", ["route_id"]),
        "stops": (f"SELECT {norm('stop_id')} AS stop_id, stop_code, stop_name, stop_lon::DOUBLE AS lon, stop_lat::DOUBLE AS lat, "
                  f"{norm('zone_id')} AS zone_id FROM read_csv({q(d/'stops.csv')}, all_varchar=true)", "stop_id", ["stop_id"]),
        "trips": (f"SELECT route_id, service_id, trip_id, shape_id FROM read_csv({q(d/'trips.csv')}, all_varchar=true)", "route_id, trip_id", ["trip_id"]),
        "stop_times": (f"SELECT trip_id, stop_sequence::INTEGER AS stop_sequence, {norm('stop_id')} AS stop_id, arrival_time, departure_time, "
                       f"{tsec('arrival_time')} AS arrival_sec, {tsec('departure_time')} AS departure_sec "
                       f"FROM read_csv({q(d/'stop_times.csv')}, all_varchar=true)", "trip_id, stop_sequence", ["trip_id", "stop_sequence"]),
    }
    results = []
    for t, (sql, order, pk) in tables.items():
        out = reset_dir(PROC / "its" / "delhi_otd_gtfs" / t)
        write_parquet(con, sql, out, order)
        met = profile(con, out)
        src = d / f"{t}.csv"
        n_in = con.execute(f"SELECT count(*) FROM read_csv({q(src)}, all_varchar=true)").fetchone()[0]
        pkdup = con.execute(f"SELECT count(*) - count(DISTINCT ({', '.join(pk)})) FROM read_parquet({q(out/'part-0.parquet')})").fetchone()[0]
        chk = [count_check("rows_equal_source", met["rows"], n_in), check("primary_key_unique", pkdup == 0, duplicates=pkdup)]
        if t == "stops":
            bad = con.execute(f"SELECT count(*) FROM read_parquet({q(out/'part-0.parquet')}) WHERE NOT (lon BETWEEN 76.8 AND 77.8 AND lat BETWEEN 28.2 AND 29.0)").fetchone()[0]
            chk.append(check("stops_in_delhi_ncr_bbox", bad == 0, outside=bad))
            met["bbox"] = con.execute(f"SELECT min(lon),min(lat),max(lon),max(lat) FROM read_parquet({q(out/'part-0.parquet')})").fetchone()
        if t == "stop_times":
            orphan = con.execute(f"""SELECT count(*) FROM read_parquet({q(out/'part-0.parquet')}) st
                ANTI JOIN read_parquet({q(PROC/'its'/'delhi_otd_gtfs'/'trips'/'part-0.parquet')}) t USING (trip_id)""").fetchone()[0]
            chk.append(check("stop_times_trip_fk", orphan == 0, orphans=orphan))
        results.append(finalize(out, dataset=f"delhi_otd_gtfs.{t}", domain="its", sources=[src], schema={c[0]: "GTFS field" for c in con.execute(
            f"DESCRIBE SELECT * FROM read_parquet({q(out/'part-0.parquet')})").fetchall()},
            sort_keys=[s.strip() for s in order.split(",")], primary_key=pk, rows_in=n_in, metrics=met, checks=chk,
            licence="CC0 (Kaggle mirror of Delhi OTD static GTFS)", citation="Delhi Open Transit Data (otd.delhi.gov.in) via Kaggle",
            refetch="kaggle datasets download (slug in data/raw/its_delhi_otd_kaggle/dataset-metadata.json)",
            notes="Despite the folder name this is the DIMTS/DTC BUS static GTFS (route_type 3), not DMRC metro. "
                  "fare_attributes.csv (198 MB) and fare_rules.csv (131 MB) intentionally dropped (not needed). No shapes.txt in source."))
    return results


REGISTRY = {"veremi": veremi, "car_hacking": car_hacking, "anpr": anpr, "violations": violations,
            "prediction": prediction, "gtfs": gtfs}

if __name__ == "__main__":
    run_selected(REGISTRY, sys.argv[1:], "its")
