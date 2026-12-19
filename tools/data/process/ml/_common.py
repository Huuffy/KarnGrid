"""Shared helpers for the ICS / IoT / sector ML training-set builders.

Conventions:
  data/processed/ml/<task>/<dataset>/part-0.parquet   ZSTD 9, 128k row groups, sorted (split, label, order)
  _schema.json / _manifest.json / _validation.json
  columns: [meta...] + features + label_raw + label (+ extra label cols) + split{train,test,replay}
           + source + row_hash

Row identity / dedupe rule (applied identically to every dataset):
  row_hash = first 16 hex chars of md5( features (after constant-column drop) ‖ label_raw ),
             each value cast to VARCHAR, NULL -> '\\N', joined with U+001F.
  Meta columns (timestamps, IPs, ephemeral ports, flow ids, capture names) are NOT hashed, so two
  flows that differ only in their timestamp/IP are exact duplicates in feature space and are collapsed.
  When a duplicate occurs in both train and test, the train copy is kept (test copy dropped), so
  row_hash never overlaps across splits.
  `replay` = the chronologically last `replay_frac` of the test rows of each label (drawn only from
  test). The provided/official test set is therefore `split IN ('test','replay')`.

Run scripts as `.venv\\Scripts\\python -I tools\\data\\process\\ml\\<script>.py [dataset ...]`.
All builders are idempotent (output folder is rebuilt from source each run).
"""
from __future__ import annotations

import datetime as _dt
import hashlib
import json
import re
import shutil
import sys
import time
from pathlib import Path

import duckdb
import yaml

ROOT = Path(__file__).resolve().parents[4]
import sys as _sys
_sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from _rawroot import interim_root as _interim_root, logical_rel, raw_root as _raw_root  # noqa: E402  (archive fallback, config/policy.toml [data])
RAW = _raw_root()
INTERIM = _interim_root()
PROC = ROOT / "data" / "processed" / "ml"
TMP = ROOT / "data" / "interim" / "_tmp_ml"
LABEL_MAP_PATH = ROOT / "ml" / "label_maps" / "ics_iot.yaml"
TRANSFORM_VERSION = "ml-ics-iot-1.0.0"
PARQUET_OPTS = "FORMAT parquet, COMPRESSION zstd, COMPRESSION_LEVEL 9, ROW_GROUP_SIZE 131072"
CANONICAL = ["normal", "recon_scan", "dos_ddos", "botnet", "brute_force", "injection_command",
             "mitm_spoof", "malware_backdoor_c2", "ransomware", "data_exfil", "tamper_fdi",
             "protocol_abuse", "other_attack"]

try:
    sys.stdout.reconfigure(encoding="utf-8")
except Exception:  # pragma: no cover
    pass


def log(*a):
    print(time.strftime("%H:%M:%S"), *a, flush=True)


def q(p) -> str:
    """SQL string literal for a path or string."""
    s = p.as_posix() if isinstance(p, Path) else str(p)
    return "'" + s.replace("'", "''") + "'"


def qi(name: str) -> str:
    """SQL quoted identifier."""
    return '"' + name.replace('"', '""') + '"'


def snake(name: str) -> str:
    s = name.strip().replace("﻿", "")
    s = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", s)
    s = re.sub(r"[^0-9A-Za-z]+", "_", s).strip("_").lower()
    s = re.sub(r"_+", "_", s)
    if not s:
        s = "col"
    if s[0].isdigit():
        s = "c_" + s
    return s


def snake_map(cols: list[str]) -> dict[str, str]:
    """original -> unique snake_case name."""
    out, seen = {}, {}
    for c in cols:
        s = snake(c)
        if s in seen:
            seen[s] += 1
            s = f"{s}_{seen[s]}"
        else:
            seen[s] = 0
        out[c] = s
    return out


_DBS: dict[int, Path] = {}


def connect(name: str, memory="1500MB", threads=3) -> duckdb.DuckDBPyConnection:
    """File-backed scratch DB (so staging tables can spill); deleted by close()."""
    TMP.mkdir(parents=True, exist_ok=True)
    db = TMP / f"{name}.duckdb"
    for p in (db, Path(str(db) + ".wal")):
        if p.exists():
            p.unlink()
    con = duckdb.connect(str(db))
    con.execute(f"SET memory_limit='{memory}'; SET threads={threads};")
    con.execute(f"SET temp_directory={q(TMP / ('spill_' + name))};")
    con.execute("SET preserve_insertion_order=true;")
    con.execute("SET TimeZone='UTC';")
    _DBS[id(con)] = db
    return con


def close(con):
    db = _DBS.pop(id(con), None)
    con.close()
    if db:
        for p in (db, Path(str(db) + ".wal")):
            if p.exists():
                p.unlink()
        sp = TMP / ("spill_" + db.stem)
        if sp.exists():
            shutil.rmtree(sp, ignore_errors=True)


_SHA: dict[str, str] = {}


def sha256(path: Path) -> str:
    k = str(path)
    if k not in _SHA:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 22), b""):
                h.update(chunk)
        _SHA[k] = h.hexdigest()
    return _SHA[k]


def rel(p: Path) -> str:
    try:
        return logical_rel(p)
    except ValueError:
        return Path(p).as_posix()


def file_bytes(paths) -> int:
    tot = 0
    for p in paths:
        p = Path(p)
        if p.is_dir():
            tot += sum(f.stat().st_size for f in p.rglob("*") if f.is_file())
        elif p.exists():
            tot += p.stat().st_size
    return tot


# ---------------------------------------------------------------- label map
_LM = None


def label_map() -> dict:
    global _LM
    if _LM is None:
        _LM = yaml.safe_load(LABEL_MAP_PATH.read_text(encoding="utf-8"))
    return _LM


def case_map(expr: str, mapping: dict, default: str | None = None) -> str:
    """SQL CASE mapping str(expr) through `mapping` (keys compared as VARCHAR)."""
    parts = [f"WHEN {q(str(k))} THEN {q(str(v))}" for k, v in mapping.items()]
    d = q(default) if default is not None else "NULL"
    return f"(CASE CAST({expr} AS VARCHAR) {' '.join(parts)} ELSE {d} END)"


def ds_map(key: str) -> dict:
    m = label_map()["datasets"][key]
    return m


# ---------------------------------------------------------------- staging
def load_csv(con, table: str, files, opts: str = "") -> int:
    """Materialise CSV(s) into `table` with original column names + _file + _rn (source row order)."""
    files = [Path(f).as_posix() for f in ([files] if isinstance(files, (str, Path)) else files)]
    lst = "[" + ", ".join(q(f) for f in files) + "]"
    con.execute(f"DROP TABLE IF EXISTS {table}")
    con.execute(f"CREATE TABLE {table} AS SELECT * EXCLUDE (filename), filename AS _file, row_number() OVER () AS _rn "
                f"FROM read_csv({lst}, union_by_name=true, filename=true, sample_size=-1{', ' + opts if opts else ''})")
    return con.execute(f"SELECT count(*) FROM {table}").fetchone()[0]


def columns(con, table: str) -> list[str]:
    return [r[0] for r in con.execute(f"DESCRIBE {table}").fetchall()]


def stage(con, *, raw: str, label_raw: str, label: str, split: str, source: str, order: str,
          meta: dict[str, str] | None = None, extra: dict[str, str] | None = None, exclude: list[str] | None = None,
          where: str | None = None, feature_exprs: dict[str, str] | None = None, stg: str = "stg"):
    """Create `stg` from `raw`: every raw column not in `exclude` (and not _file/_rn) becomes a snake_case
    feature, plus meta/extra/label/split/source/_ord expressions. Returns (features, meta_names, originals)."""
    meta = meta or {}
    extra = extra or {}
    exclude = set(exclude or []) | {"_file", "_rn"}
    raw_cols = [c for c in columns(con, raw) if c not in exclude]
    sm = snake_map(raw_cols)
    reserved = set(meta) | set(extra) | {"label_raw", "label", "split", "source", "_ord", "row_hash"}
    items, feats, originals = [], [], {}
    for c in raw_cols:
        n = sm[c]
        if n in reserved:
            n = "f_" + n
        items.append(f"{qi(c)} AS {qi(n)}")
        feats.append(n)
        originals[n] = c
    for n, e in (feature_exprs or {}).items():
        items.append(f"{e} AS {qi(n)}")
        feats.append(n)
    sel = ", ".join([f"{e} AS {qi(n)}" for n, e in meta.items()] + items +
                    [f"CAST({label_raw} AS VARCHAR) AS label_raw", f"{label} AS label"] +
                    [f"{e} AS {qi(n)}" for n, e in extra.items()] +
                    [f"{split} AS split", f"{source} AS source", f"{order} AS _ord"])
    con.execute(f"DROP TABLE IF EXISTS {stg}")
    con.execute(f"CREATE TABLE {stg} AS SELECT {sel} FROM {raw}{' WHERE ' + where if where else ''}")
    return feats, list(meta), originals


def coerce_numeric(con, table: str, skip: list[str] | None = None, min_share: float = 0.95) -> dict:
    """Rewrite VARCHAR columns that are >= min_share numeric as DOUBLE (other tokens -> NULL).
    Returns {column: n_tokens_nulled}."""
    skip = set(skip or []) | {"_file", "_rn"}
    desc = con.execute(f"DESCRIBE {table}").fetchall()
    vc = [r[0] for r in desc if r[1] == "VARCHAR" and r[0] not in skip]
    conv = {}
    for i in range(0, len(vc), 100):
        ch = vc[i:i + 100]
        ex = ", ".join(f"count({qi(c)}), count(TRY_CAST({qi(c)} AS DOUBLE))" for c in ch)
        vals = con.execute(f"SELECT {ex} FROM {table}").fetchone()
        for j, c in enumerate(ch):
            nn, ok = vals[2 * j], vals[2 * j + 1]
            if nn and ok / nn >= min_share:
                conv[c] = nn - ok
    if conv:
        sel = ", ".join(f"TRY_CAST({qi(r[0])} AS DOUBLE) AS {qi(r[0])}" if r[0] in conv else qi(r[0]) for r in desc)
        con.execute(f"CREATE TABLE _coerce AS SELECT {sel} FROM {table}")
        con.execute(f"DROP TABLE {table}; ALTER TABLE _coerce RENAME TO {table}")
    return conv


def block_split(con, table: str, part_expr: str, order_expr: str, frac: float = 0.8):
    """Add `_split` to `table`: within each partition (normally the source class, or capture×class), the first
    `frac` of rows in source/chronological order -> train, the rest -> test."""
    con.execute("DROP TABLE IF EXISTS _sp")
    con.execute(f"""CREATE TABLE _sp AS SELECT r, CASE WHEN pr < {frac} THEN 'train' ELSE 'test' END AS _split FROM (
        SELECT rowid r, percent_rank() OVER (PARTITION BY {part_expr} ORDER BY {order_expr}, rowid) pr FROM {table})""")
    con.execute(f"CREATE TABLE _bs AS SELECT t.*, s._split FROM {table} t JOIN _sp s ON t.rowid = s.r")
    con.execute(f"DROP TABLE {table}; DROP TABLE _sp; ALTER TABLE _bs RENAME TO {table}")


# ---------------------------------------------------------------- finalize
def finalize(con, *, task: str, dataset: str, stg: str, features: list[str], meta: list[str],
             extra_labels: list[str] | None = None, sources: list[Path], raw_rows: int,
             filtered: dict | None = None, split_method: str, replay_frac: float = 0.3,
             allowed_labels: list[str] | None = None, label_key: str, descriptions: dict | None = None,
             originals: dict | None = None, notes: list[str] | None = None, train_cap: int | None = None,
             keep_constant: list[str] | None = None, extra_manifest: dict | None = None,
             extra_checks: list[dict] | None = None) -> dict:
    """Hash, dedupe, replay-select, write Parquet + _schema/_manifest/_validation for a staged table.

    `stg` must contain: features, meta, label_raw, label, extra_labels, split ('train'|'test'),
    source, _ord (sortable; chronological order where the source has time).
    """
    t0 = time.time()
    extra_labels = extra_labels or []
    allowed = set(allowed_labels or CANONICAL)
    out_dir = PROC / task / dataset
    log(f"[{task}/{dataset}] finalize: staged rows", con.execute(f"SELECT count(*) FROM {stg}").fetchone()[0])

    # 1. label sanity
    bad = con.execute(f"SELECT label_raw::VARCHAR, label, count(*) FROM {stg} WHERE label IS NULL "
                      f"OR label NOT IN ({','.join(q(x) for x in allowed)}) GROUP BY ALL").fetchall()
    if bad:
        raise SystemExit(f"unmapped/invalid labels in {task}/{dataset}: {bad[:20]}")
    sp = con.execute(f"SELECT DISTINCT split FROM {stg}").fetchall()
    if not {r[0] for r in sp} <= {"train", "test"}:
        raise SystemExit(f"bad staged split values {sp}")

    # 2. constant columns (in the staged data; dedupe cannot change constancy)
    keep_constant = set(keep_constant or [])
    const = []
    for i in range(0, len(features), 150):
        chunk = features[i:i + 150]
        exprs = [f"(min({qi(c)}) IS NOT DISTINCT FROM max({qi(c)}))" for c in chunk]
        vals = con.execute(f"SELECT {', '.join(exprs)} FROM {stg}").fetchone()
        const += [c for c, v in zip(chunk, vals) if v and c not in keep_constant]
    feats = [c for c in features if c not in const]
    log(f"  constant columns dropped: {len(const)}")

    # 3. hashes
    def cat(cols):
        return "concat_ws(chr(31), " + ", ".join(f"coalesce(CAST({qi(c)} AS VARCHAR), '\\N')" for c in cols) + ")"
    con.execute("DROP TABLE IF EXISTS _h")
    con.execute(f"CREATE TABLE _h AS SELECT *, substr(md5({cat(feats + ['label_raw'])}),1,16) AS row_hash, "
                f"substr(md5({cat(feats)}),1,16) AS _fh FROM {stg}")
    n_in = con.execute("SELECT count(*) FROM _h").fetchone()[0]
    cross_dups = con.execute("SELECT count(*) FROM (SELECT row_hash FROM _h GROUP BY 1 "
                             "HAVING count(DISTINCT split) > 1)").fetchone()[0]
    # 4. dedupe: keep first train occurrence, else first occurrence
    con.execute("DROP TABLE IF EXISTS _keep")
    con.execute("CREATE TABLE _keep AS SELECT coalesce(min(rowid) FILTER (WHERE split='train'), min(rowid)) AS r "
                "FROM _h GROUP BY row_hash")
    con.execute("DROP TABLE IF EXISTS _d")
    con.execute("CREATE TABLE _d AS SELECT * FROM _h WHERE rowid IN (SELECT r FROM _keep)")
    con.execute("DROP TABLE _h; DROP TABLE _keep")
    n_dedup = con.execute("SELECT count(*) FROM _d").fetchone()[0]
    log(f"  dedupe {n_in} -> {n_dedup} ({100 * (1 - n_dedup / max(n_in, 1)):.1f}% removed); cross-split dup hashes {cross_dups}")

    # 4b. optional stratified train cap (deterministic by row_hash order)
    capped = 0
    if train_cap:
        n_tr = con.execute("SELECT count(*) FROM _d WHERE split='train'").fetchone()[0]
        if n_tr > train_cap:
            frac = train_cap / n_tr
            con.execute(f"""CREATE TABLE _cap AS SELECT r FROM (
                SELECT rowid r, row_number() OVER (PARTITION BY label_raw ORDER BY row_hash) rn,
                       count(*) OVER (PARTITION BY label_raw) n FROM _d WHERE split='train')
                WHERE rn > greatest(1, ceil(n * {frac}))""")
            capped = con.execute("SELECT count(*) FROM _cap").fetchone()[0]
            con.execute("CREATE TABLE _d2 AS SELECT * FROM _d WHERE rowid NOT IN (SELECT r FROM _cap)")
            con.execute("DROP TABLE _d; DROP TABLE _cap; ALTER TABLE _d2 RENAME TO _d")
            log(f"  train cap {train_cap}: dropped {capped} surplus train rows (stratified by label_raw)")

    # 5. replay from test
    con.execute("DROP TABLE IF EXISTS _rp")
    if replay_frac > 0:
        con.execute(f"""CREATE TABLE _rp AS SELECT r FROM (
            SELECT rowid r, percent_rank() OVER (PARTITION BY label ORDER BY _ord, row_hash) pr,
                   count(*) OVER (PARTITION BY label) n
            FROM _d WHERE split='test') WHERE n >= 2 AND pr >= {1 - replay_frac}""")
    else:
        con.execute("CREATE TABLE _rp (r BIGINT)")

    # 6. conflicts (same features, different label_raw)
    conflicts = con.execute("SELECT count(*), coalesce(sum(n),0) FROM (SELECT _fh, count(*) n FROM _d GROUP BY 1 "
                            "HAVING count(DISTINCT label_raw) > 1)").fetchone()
    conflicts_x = con.execute("SELECT count(*) FROM (SELECT _fh FROM _d GROUP BY 1 HAVING count(DISTINCT label_raw)>1 "
                              "AND count(DISTINCT split) > 1)").fetchone()[0]

    # 7. write
    if out_dir.exists():
        shutil.rmtree(out_dir)
    out_dir.mkdir(parents=True)
    cols = meta + feats + ["label_raw", "label"] + extra_labels
    sel = ", ".join(qi(c) for c in cols)
    con.execute(f"""COPY (SELECT {sel},
            CASE WHEN rowid IN (SELECT r FROM _rp) THEN 'replay' ELSE split END AS split,
            source, row_hash
        FROM _d ORDER BY split, label, _ord, row_hash) TO {q(out_dir / 'part-0.parquet')} ({PARQUET_OPTS})""")
    con.execute("DROP TABLE _d; DROP TABLE _rp")

    # 8. validate from the written parquet
    src = f"read_parquet({q(out_dir / '*.parquet')})"
    schema = con.execute(f"DESCRIBE SELECT * FROM {src}").fetchall()
    n_out = con.execute(f"SELECT count(*) FROM {src}").fetchone()[0]
    by_split = dict(con.execute(f"SELECT split, count(*) FROM {src} GROUP BY 1 ORDER BY 1").fetchall())
    by_label = dict(con.execute(f"SELECT label, count(*) FROM {src} GROUP BY 1 ORDER BY 2 DESC").fetchall())
    by_raw = dict(con.execute(f"SELECT label_raw::VARCHAR, count(*) FROM {src} GROUP BY 1 ORDER BY 2 DESC LIMIT 200").fetchall())
    split_label = {}
    for s, l, n in con.execute(f"SELECT split, label, count(*) FROM {src} GROUP BY 1,2 ORDER BY 1,2").fetchall():
        split_label.setdefault(s, {})[l] = n
    extra_dist = {}
    for c in extra_labels:
        extra_dist[c] = dict(con.execute(f"SELECT {qi(c)}::VARCHAR, count(*) FROM {src} GROUP BY 1 ORDER BY 2 DESC LIMIT 200").fetchall())
    overlap = con.execute(f"SELECT count(*) FROM (SELECT row_hash FROM {src} GROUP BY 1 HAVING count(DISTINCT split) > 1)").fetchone()[0]
    uniq = con.execute(f"SELECT count(DISTINCT row_hash) = count(*) FROM {src}").fetchone()[0]
    names = [r[0] for r in schema]
    nulls = {}
    for i in range(0, len(names), 150):
        ch = names[i:i + 150]
        vals = con.execute("SELECT " + ", ".join(f"round(100.0*count_if({qi(c)} IS NULL)/greatest(count(*),1),3)" for c in ch) + f" FROM {src}").fetchone()
        nulls.update({c: v for c, v in zip(ch, vals) if v})
    pq_bytes = file_bytes(out_dir.glob("*.parquet"))
    src_bytes = file_bytes(sources)
    test_labels = set(split_label.get("test", {})) | set(split_label.get("replay", {}))
    train_labels = set(split_label.get("train", {}))
    checks = [
        {"check": "rows_written_match", "pass": n_out == n_dedup - capped, "detail": {"written": n_out, "expected": n_dedup - capped}},
        {"check": "no_row_hash_overlap_between_splits", "pass": overlap == 0, "detail": overlap},
        {"check": "row_hash_unique", "pass": bool(uniq)},
        {"check": "labels_in_allowed_set", "pass": set(by_label) <= allowed, "detail": sorted(set(by_label) - allowed)},
        {"check": "label_not_null", "pass": nulls.get("label", 0) == 0},
        {"check": "split_values", "pass": set(by_split) <= {"train", "test", "replay"}, "detail": by_split},
        {"check": "train_and_test_present", "pass": by_split.get("train", 0) > 0 and (by_split.get("test", 0) + by_split.get("replay", 0)) > 0},
        {"check": "replay_drawn_only_from_test", "pass": True, "detail": "by construction: replay rows are a subset of the staged test split"},
        {"check": "test_classes_seen_in_train", "pass": test_labels <= train_labels, "detail": sorted(test_labels - train_labels), "severity": "warn"},
    ] + (extra_checks or [])
    passed = all(c["pass"] for c in checks if c.get("severity") != "warn")
    validation = {
        "dataset": f"ml/{task}/{dataset}", "created_at": _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds"),
        "pass": passed, "checks": checks,
        "metrics": {
            "source_rows": raw_rows, "filtered_out": filtered or {}, "staged_rows": n_in,
            "rows_after_dedupe": n_dedup, "duplicates_removed": n_in - n_dedup,
            "dedupe_ratio": round(1 - n_dedup / max(n_in, 1), 4),
            "cross_split_duplicate_hashes_resolved_to_train": cross_dups,
            "train_cap_dropped": capped, "rows_out": n_out,
            "split_distribution": by_split, "label_distribution": by_label,
            "label_raw_distribution": by_raw, "split_label_distribution": split_label,
            "extra_label_distribution": extra_dist,
            "feature_label_conflicts": {"feature_vectors_with_multiple_labels": conflicts[0], "rows_involved": int(conflicts[1]),
                                        "of_which_span_splits": conflicts_x},
            "null_pct_nonzero": nulls, "max_null_pct": max(nulls.values()) if nulls else 0.0,
            "n_features": len(feats), "constant_columns_dropped": const,
            "parquet_bytes": pq_bytes, "source_bytes": src_bytes,
            "compression_ratio_vs_source": round(src_bytes / max(pq_bytes, 1), 2),
        },
    }
    descriptions = descriptions or {}
    originals = originals or {}
    roles = {**{c: "meta" for c in meta}, **{c: "feature" for c in feats}, "label_raw": "label_raw", "label": "label",
             **{c: "label_extra" for c in extra_labels}, "split": "split", "source": "source", "row_hash": "row_hash"}
    std_desc = {
        "label_raw": "source label exactly as published", "label": f"canonical class ({LABEL_MAP_PATH.relative_to(ROOT).as_posix()})",
        "split": "train | test | replay (replay ⊂ provided/derived test; official test = test ∪ replay)",
        "source": "source file (relative to the raw/interim dataset folder)",
        "row_hash": "md5(features ‖ label_raw)[:16]; dedupe + leakage key",
    }
    sch = {
        "dataset": f"ml/{task}/{dataset}",
        "columns": [{"name": n, "type": t, "role": roles.get(n, "other"), "source_column": originals.get(n),
                     "description": descriptions.get(n) or std_desc.get(n)} for n, t, *_ in schema],
        "feature_columns": feats, "meta_columns": meta, "label_columns": ["label_raw", "label"] + extra_labels,
        "primary_key": ["row_hash"], "sort_keys": ["split", "label", "<source order/time>", "row_hash"],
        "row_hash_definition": "substr(md5(concat_ws(chr(31), coalesce(CAST(f AS VARCHAR),'\\N') for f in feature_columns + [label_raw])),1,16)",
        "label_map": {"file": LABEL_MAP_PATH.relative_to(ROOT).as_posix(), "key": label_key},
        "constant_columns_dropped": const,
    }
    lm = label_map()["datasets"].get(label_key, {})
    manifest = {
        "dataset": f"ml/{task}/{dataset}", "transform_version": TRANSFORM_VERSION,
        "created_at": validation["created_at"], "script": rel(Path(sys.argv[0])),
        "sources": [{"path": rel(p), "bytes": p.stat().st_size, "sha256": sha256(p)} for p in sources if p.is_file()],
        "rows_in": raw_rows, "rows_out": n_out, "split_method": split_method,
        "replay": f"last {int(replay_frac * 100)}% (chronological/source order) of each label's test rows" if replay_frac else "none",
        "dedupe": "exact duplicates in feature space (features + label_raw), train copy preferred",
        "licence": lm.get("licence"), "citation": lm.get("citation"), "refetch": lm.get("refetch"),
        "raw_paths": lm.get("raw_paths"), "notes": notes or [],
        **(extra_manifest or {}),
    }
    for name, obj in (("_schema.json", sch), ("_manifest.json", manifest), ("_validation.json", validation)):
        (out_dir / name).write_text(json.dumps(obj, indent=2, default=str, ensure_ascii=False), encoding="utf-8")
    log(f"  wrote {n_out} rows, {len(feats)} features, {pq_bytes/1e6:.2f} MB (src {src_bytes/1e6:.1f} MB), "
        f"splits {by_split}, pass={passed} in {time.time() - t0:.0f}s")
    return validation


def write_plain(con, *, task: str, dataset: str, select_sql: str, order_by: str, sources: list[Path],
                raw_rows: int, label_key: str, description: str, columns_desc: dict | None = None,
                checks: list[dict] | None = None, metrics: dict | None = None, notes: list[str] | None = None,
                primary_key: list[str] | None = None) -> dict:
    """Write a non-row-ML companion table (long time series, label tables) with the same metadata files."""
    out_dir = PROC / task / dataset
    if out_dir.exists():
        shutil.rmtree(out_dir)
    out_dir.mkdir(parents=True)
    con.execute(f"COPY ({select_sql} ORDER BY {order_by}) TO {q(out_dir / 'part-0.parquet')} ({PARQUET_OPTS})")
    src = f"read_parquet({q(out_dir / '*.parquet')})"
    schema = con.execute(f"DESCRIBE SELECT * FROM {src}").fetchall()
    n = con.execute(f"SELECT count(*) FROM {src}").fetchone()[0]
    names = [r[0] for r in schema]
    vals = con.execute("SELECT " + ", ".join(f"round(100.0*count_if({qi(c)} IS NULL)/greatest(count(*),1),3)" for c in names) + f" FROM {src}").fetchone()
    nulls = {c: v for c, v in zip(names, vals) if v}
    pq_bytes = file_bytes(out_dir.glob("*.parquet"))
    src_bytes = file_bytes(sources)
    checks = checks or []
    now = _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds")
    validation = {"dataset": f"ml/{task}/{dataset}", "created_at": now, "pass": all(c["pass"] for c in checks if c.get("severity") != "warn"),
                  "checks": checks, "metrics": {"source_rows": raw_rows, "rows_out": n, "null_pct_nonzero": nulls,
                                                "parquet_bytes": pq_bytes, "source_bytes": src_bytes,
                                                "compression_ratio_vs_source": round(src_bytes / max(pq_bytes, 1), 2), **(metrics or {})}}
    columns_desc = columns_desc or {}
    sch = {"dataset": f"ml/{task}/{dataset}", "description": description,
           "columns": [{"name": a, "type": b, "description": columns_desc.get(a)} for a, b, *_ in schema],
           "primary_key": primary_key, "sort_keys": [s.strip() for s in order_by.split(",")]}
    lm = label_map()["datasets"].get(label_key, {})
    manifest = {"dataset": f"ml/{task}/{dataset}", "transform_version": TRANSFORM_VERSION, "created_at": now,
                "script": rel(Path(sys.argv[0])),
                "sources": [{"path": rel(p), "bytes": p.stat().st_size, "sha256": sha256(p)} for p in sources if p.is_file()]
                if len(sources) < 50 else {"count": len(sources), "bytes": src_bytes,
                                           "sha256_of_sorted_file_hashes": hashlib.sha256("".join(sha256(p) for p in sorted(sources)).encode()).hexdigest()},
                "rows_in": raw_rows, "rows_out": n, "licence": lm.get("licence"), "citation": lm.get("citation"),
                "refetch": lm.get("refetch"), "raw_paths": lm.get("raw_paths"), "notes": notes or []}
    for name, obj in (("_schema.json", sch), ("_manifest.json", manifest), ("_validation.json", validation)):
        (out_dir / name).write_text(json.dumps(obj, indent=2, default=str, ensure_ascii=False), encoding="utf-8")
    log(f"[{task}/{dataset}] wrote {n} rows, {pq_bytes/1e6:.2f} MB, pass={validation['pass']}")
    return validation


def run(builders: dict, argv: list[str]):
    names = argv or list(builders)
    failed = []
    for n in names:
        try:
            builders[n]()
        except Exception as e:  # keep going with other datasets
            import traceback
            traceback.print_exc()
            failed.append((n, repr(e)))
    if failed:
        log("FAILED:", failed)
        sys.exit(1)
