"""CICIoV2024 → windowed CAN features (the usable M7 training set).

Per-frame rows collapse under dedupe (CAN repeats the same ID+payload), and CAN attacks show up as
changes in frame-mix/rate, so we aggregate consecutive frames per source file into fixed windows.
No timestamps exist in the decimal CSVs, so windows are by frame order.

Usage: .venv\\Scripts\\python -I -X utf8 tools\\data\\process\\ml\\ciciov_windows.py [--window 50]
Output: data/processed/ml/can_ciciov/ciciov2024_windows/ (+ _schema/_manifest/_validation)
"""
import argparse
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

import duckdb

ROOT = Path(__file__).resolve().parents[4]
import sys as _sys
_sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from _rawroot import logical_rel, raw_root  # noqa: E402
RAW = raw_root() / "sector_transport" / "ciciov2024"
OUT = ROOT / "data/processed/ml/can_ciciov/ciciov2024_windows"
LABELS = {"BENIGN": "normal", "DoS": "dos_ddos", "RPM": "tamper_fdi", "GAS": "tamper_fdi",
          "SPEED": "tamper_fdi", "STEERING_WHEEL": "tamper_fdi"}


def sha256(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--window", type=int, default=50)
    w = ap.parse_args().window
    OUT.mkdir(parents=True, exist_ok=True)
    files = sorted(RAW.glob("decimal_*.csv"))
    con = duckdb.connect()
    con.execute("SET memory_limit='1500MB'; SET threads=3;")
    src = ",".join(f"'{p.as_posix()}'" for p in files)
    label_case = " ".join(f"WHEN '{k}' THEN '{v}'" for k, v in LABELS.items())
    con.execute(f"""
        CREATE TABLE frames AS
        SELECT regexp_extract(filename, '([^/\\\\]+)$', 1) AS source, specific_class AS label_raw,
               ID AS can_id, (DATA_0+DATA_1+DATA_2+DATA_3+DATA_4+DATA_5+DATA_6+DATA_7) AS payload_sum,
               row_number() OVER (PARTITION BY filename ORDER BY (SELECT 1)) - 1 AS rn
        FROM read_csv_auto([{src}], filename=true)""")
    con.execute(f"""
        CREATE TABLE win AS
        WITH f AS (SELECT *, rn // {w} AS win_id FROM frames),
        ids AS (SELECT source, win_id, can_id, count(*) c FROM f GROUP BY ALL),
        ent AS (SELECT source, win_id, -sum((c::DOUBLE/t) * ln(c::DOUBLE/t)) AS id_entropy, max(c)::DOUBLE / any_value(t) AS top_id_share
                FROM (SELECT *, sum(c) OVER (PARTITION BY source, win_id) t FROM ids) GROUP BY ALL)
        SELECT f.source, f.win_id, any_value(f.label_raw) AS label_raw,
               count(*) AS n_frames, count(DISTINCT f.can_id) AS n_unique_ids,
               e.id_entropy, e.top_id_share,
               avg(f.payload_sum) AS payload_mean, stddev_samp(f.payload_sum) AS payload_std,
               min(f.can_id) AS id_min, max(f.can_id) AS id_max,
               sum(CASE WHEN f.payload_sum = 0 THEN 1 ELSE 0 END)::DOUBLE / count(*) AS zero_payload_share
        FROM f JOIN ent e USING (source, win_id)
        GROUP BY f.source, f.win_id, e.id_entropy, e.top_id_share
        HAVING count(*) = {w}""")
    # Time-ordered split per source: first 70% train, next 20% test, last 10% replay (replay drawn from test side).
    con.execute(f"""
        CREATE TABLE out AS
        SELECT *, CASE label_raw {label_case} ELSE 'other_attack' END AS label,
               CASE WHEN q < 0.7 THEN 'train' WHEN q < 0.9 THEN 'test' ELSE 'replay' END AS split,
               substr(md5(concat_ws('|', source, win_id)), 1, 16) AS row_hash
        FROM (SELECT *, (win_id::DOUBLE) / max(win_id) OVER (PARTITION BY source) AS q FROM win)
        ORDER BY split, label, source, win_id""")
    con.execute(f"COPY (SELECT * EXCLUDE (q) FROM out) TO '{(OUT / 'part-0.parquet').as_posix()}' "
                "(FORMAT parquet, COMPRESSION zstd, COMPRESSION_LEVEL 9, ROW_GROUP_SIZE 131072)")
    dist = con.execute("SELECT label_raw, split, count(*) FROM out GROUP BY ALL ORDER BY 1, 2").fetchall()
    n = con.execute("SELECT count(*) FROM out").fetchone()[0]
    overlap = con.execute("SELECT count(*) FROM (SELECT row_hash FROM out GROUP BY row_hash HAVING count(DISTINCT split) > 1)").fetchone()[0]
    per_class = {}
    for lab, split, c in dist:
        per_class.setdefault(lab, {})[split] = c
    min_train = min(v.get("train", 0) for v in per_class.values())
    checks = [
        {"check": "rows_written", "pass": n > 0, "detail": n},
        {"check": "no_row_hash_overlap_between_splits", "pass": overlap == 0, "detail": overlap},
        {"check": "all_6_classes_present", "pass": len(per_class) == 6, "detail": sorted(per_class)},
        {"check": "every_class_has_>=50_train_windows", "pass": min_train >= 50, "detail": min_train},
        {"check": "every_class_in_test_or_replay", "pass": all(v.get("test", 0) + v.get("replay", 0) > 0 for v in per_class.values())},
    ]
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    (OUT / "_validation.json").write_text(json.dumps({"dataset": "ml/can_ciciov/ciciov2024_windows", "created_at": now,
        "pass": all(c["pass"] for c in checks), "checks": checks, "class_split": per_class}, indent=2), encoding="utf-8")
    (OUT / "_schema.json").write_text(json.dumps({"window_frames": w, "sort": ["split", "label", "source", "win_id"],
        "features": ["n_frames", "n_unique_ids", "id_entropy", "top_id_share", "payload_mean", "payload_std",
                     "id_min", "id_max", "zero_payload_share"],
        "meta": ["source", "win_id", "label_raw", "label", "split", "row_hash"]}, indent=2), encoding="utf-8")
    (OUT / "_manifest.json").write_text(json.dumps({"created_at": now, "transform": "ciciov_windows.py v1",
        "sources": [{"path": logical_rel(p), "sha256": sha256(p), "bytes": p.stat().st_size} for p in files],
        "rows_out": n, "licence": "CIC (cite); Kaggle mirror pushpakattarde/ciciov2024decimalcsv",
        "refetch": "kaggle datasets download -d pushpakattarde/ciciov2024decimalcsv -p data/raw/sector_transport/ciciov2024 --unzip"},
        indent=2), encoding="utf-8")
    print(f"windows={n} overlap={overlap} pass={all(c['pass'] for c in checks)}")
    for lab, v in sorted(per_class.items()):
        print(f"  {lab:15} {v}")


if __name__ == "__main__":
    main()
