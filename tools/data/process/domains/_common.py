"""Shared helpers for the four core-domain processing scripts (ITS, water, AMI, municipal).

Conventions:
  data/processed/<domain>/<dataset>/part-*.parquet  (ZSTD 9, ~128k row groups, sorted)
  _schema.json / _manifest.json / _validation.json
ML datasets: features + label_raw + label + split{train,test,replay} + row_hash.

Run every script with `.venv\\Scripts\\python -I tools\\data\\process\\domains\\<x>.py [dataset ...]`.
All scripts are idempotent: output folders are rebuilt from raw each run.
"""
from __future__ import annotations

import datetime as _dt
import hashlib
import json
import os
import shutil
import sys
import time
from pathlib import Path

import duckdb

ROOT = Path(__file__).resolve().parents[4]
import sys as _sys
_sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from _rawroot import interim_root as _interim_root, logical_rel, raw_root as _raw_root  # noqa: E402  (archive fallback, config/policy.toml [data])
RAW = _raw_root()
PROC = ROOT / "data" / "processed"
TMP = ROOT / "data" / "interim" / "_tmp_domains"
LABEL_MAPS = ROOT / "ml" / "label_maps" / "domains.yaml"
TRANSFORM_VERSION = "domains-1.0.0"
PARQUET_OPTS = "FORMAT parquet, COMPRESSION zstd, COMPRESSION_LEVEL 9, ROW_GROUP_SIZE 131072"

try:
    sys.stdout.reconfigure(encoding="utf-8")
except Exception:  # pragma: no cover
    pass


def log(*a):
    print(time.strftime("%H:%M:%S"), *a, flush=True)


def connect(memory="1500MB", threads=3) -> duckdb.DuckDBPyConnection:
    TMP.mkdir(parents=True, exist_ok=True)
    con = duckdb.connect()
    con.execute(f"SET memory_limit='{memory}'; SET threads={threads};")
    con.execute(f"SET temp_directory='{TMP.as_posix()}';")
    con.execute("SET preserve_insertion_order=false;")
    con.execute("SET TimeZone='UTC';")
    return con


def q(p: Path | str) -> str:
    """Quote a path as a SQL string literal (posix slashes)."""
    return "'" + Path(p).as_posix().replace("'", "''") + "'"


def reset_dir(d: Path) -> Path:
    if d.exists():
        shutil.rmtree(d)
    d.mkdir(parents=True, exist_ok=True)
    return d


def write_parquet(con, select_sql: str, out_dir: Path, order_by: str | None, name="part-0.parquet") -> Path:
    """COPY a SELECT to <out_dir>/part-0.parquet, sorted by order_by. Caller resets out_dir."""
    out_dir.mkdir(parents=True, exist_ok=True)
    out = out_dir / name
    order = f" ORDER BY {order_by}" if order_by else ""
    con.execute(f"COPY ({select_sql}{order}) TO {q(out)} ({PARQUET_OPTS})")
    return out


_SHA_CACHE: dict[str, str] = {}


def sha256(path: Path) -> str:
    key = str(path)
    if key in _SHA_CACHE:
        return _SHA_CACHE[key]
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 22), b""):
            h.update(chunk)
    _SHA_CACHE[key] = h.hexdigest()
    return _SHA_CACHE[key]


def rel(p: Path) -> str:
    return logical_rel(p)


def dir_bytes(paths) -> int:
    tot = 0
    for p in paths:
        p = Path(p)
        if p.is_dir():
            tot += sum(f.stat().st_size for f in p.rglob("*") if f.is_file())
        elif p.exists():
            tot += p.stat().st_size
    return tot


def profile(con, out_dir: Path, ts_col: str | None = None, label_col: str | None = None,
            split_col: str | None = None, extra_group: str | None = None) -> dict:
    """Row count, null %, time range/monotonic, label/split distribution from the written parquet."""
    src = f"read_parquet({q(out_dir.as_posix() + '/*.parquet')})"
    cols = con.execute(f"DESCRIBE SELECT * FROM {src}").fetchall()
    n = con.execute(f"SELECT count(*) FROM {src}").fetchone()[0]
    m = {"rows": n, "columns": len(cols)}
    if n:
        # null % in one pass (cap the column list to keep SQL size sane)
        exprs = [f'round(100.0*count_if("{c[0]}" IS NULL)/count(*),3)' for c in cols]
        nulls = {}
        for i in range(0, len(exprs), 200):
            vals = con.execute(f"SELECT {', '.join(exprs[i:i+200])} FROM {src}").fetchone()
            for c, v in zip(cols[i:i+200], vals):
                if v:
                    nulls[c[0]] = v
        m["null_pct_nonzero"] = nulls
        m["max_null_pct"] = max(nulls.values()) if nulls else 0.0
    if ts_col and n:
        mn, mx = con.execute(f"SELECT min({ts_col})::VARCHAR, max({ts_col})::VARCHAR FROM {src}").fetchone()
        m["time_range"] = [mn, mx]
    if label_col and n:
        m["label_distribution"] = dict(con.execute(
            f"SELECT {label_col}::VARCHAR, count(*) FROM {src} GROUP BY 1 ORDER BY 2 DESC LIMIT 60").fetchall())
    if split_col and n:
        m["split_distribution"] = dict(con.execute(
            f"SELECT {split_col}, count(*) FROM {src} GROUP BY 1 ORDER BY 1").fetchall())
        if label_col:
            m["split_label"] = [list(r) for r in con.execute(
                f"SELECT {split_col}, {label_col}::VARCHAR, count(*) FROM {src} GROUP BY 1,2 ORDER BY 1,2").fetchall()]
    if extra_group and n:
        m[f"by_{extra_group}"] = dict(con.execute(
            f"SELECT {extra_group}::VARCHAR, count(*) FROM {src} GROUP BY 1 ORDER BY 1 LIMIT 100").fetchall())
    m["parquet_bytes"] = dir_bytes(out_dir.glob("*.parquet"))
    return m


def ml_checks(con, out_dir: Path, time_col: str | None = None) -> list[dict]:
    """Standard ML gates: required columns, no row_hash overlap train vs test/replay, unique row_hash,
    and (if time_col) train strictly earlier than test per group is NOT assumed – just reported."""
    src = f"read_parquet({q(out_dir.as_posix() + '/*.parquet')})"
    names = {r[0] for r in con.execute(f"DESCRIBE SELECT * FROM {src}").fetchall()}
    checks = [{"check": "ml_columns_present", "pass": {"label_raw", "label", "split", "row_hash"} <= names,
               "detail": sorted({"label_raw", "label", "split", "row_hash"} - names)}]
    if "row_hash" in names and "split" in names:
        overlap = con.execute(
            f"""SELECT count(*) FROM (SELECT row_hash FROM {src} GROUP BY row_hash
                HAVING count(DISTINCT CASE WHEN split='train' THEN 'train' ELSE 'eval' END) > 1)""").fetchone()[0]
        dup = con.execute(f"SELECT count(*) - count(DISTINCT row_hash) FROM {src}").fetchone()[0]
        bad_split = con.execute(
            f"SELECT count(*) FROM {src} WHERE split NOT IN ('train','test','replay') OR split IS NULL").fetchone()[0]
        nolabel = con.execute(f"SELECT count(*) FROM {src} WHERE label IS NULL").fetchone()[0]
        checks += [
            {"check": "no_row_hash_overlap_train_vs_test_replay", "pass": overlap == 0, "overlap": overlap},
            {"check": "row_hash_unique", "pass": dup == 0, "duplicates": dup},
            {"check": "split_values_valid", "pass": bad_split == 0, "bad": bad_split},
            {"check": "label_not_null", "pass": nolabel == 0, "nulls": nolabel},
        ]
        nsplit = dict(con.execute(f"SELECT split, count(*) FROM {src} GROUP BY 1").fetchall())
        checks.append({"check": "train_and_test_nonempty", "pass": nsplit.get("train", 0) > 0 and
                       (nsplit.get("test", 0) + nsplit.get("replay", 0)) > 0, "detail": nsplit})
    return checks


def finalize(out_dir: Path, *, dataset: str, domain: str, sources: list[Path], schema: dict,
             sort_keys: list[str], primary_key: list[str] | None, rows_in: int | None, metrics: dict,
             checks: list[dict], licence: str, citation: str, refetch: str, notes: str = "",
             description: str = "", hash_sources: bool = True) -> dict:
    """Write _schema.json, _manifest.json, _validation.json."""
    out_dir.mkdir(parents=True, exist_ok=True)
    now = _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds")
    files = []
    for s in sources:
        s = Path(s)
        if s.is_dir():
            files.append({"path": rel(s), "bytes": dir_bytes([s]), "sha256": None, "kind": "dir",
                          "n_files": sum(1 for f in s.rglob("*") if f.is_file())})
        elif s.exists():
            files.append({"path": rel(s), "bytes": s.stat().st_size,
                          "sha256": sha256(s) if hash_sources else None})
    src_bytes = sum(f["bytes"] for f in files)
    pq_bytes = metrics.get("parquet_bytes") or dir_bytes(out_dir.glob("*.parquet"))
    (out_dir / "_schema.json").write_text(json.dumps({
        "dataset": dataset, "domain": domain, "description": description,
        "primary_key": primary_key, "sort_keys": sort_keys, "columns": schema,
    }, indent=2, ensure_ascii=False), encoding="utf-8")
    (out_dir / "_manifest.json").write_text(json.dumps({
        "dataset": dataset, "domain": domain, "sources": files, "source_bytes": src_bytes,
        "rows_in": rows_in, "rows_out": metrics.get("rows"), "parquet_bytes": pq_bytes,
        "compression_ratio_vs_source": round(src_bytes / pq_bytes, 2) if pq_bytes else None,
        "transform": f"tools/data/process/domains ({TRANSFORM_VERSION})", "transform_version": TRANSFORM_VERSION,
        "created_at": now, "licence": licence, "citation": citation, "refetch_command": refetch, "notes": notes,
    }, indent=2, ensure_ascii=False), encoding="utf-8")
    passed = all(c.get("pass", True) for c in checks)
    (out_dir / "_validation.json").write_text(json.dumps({
        "dataset": dataset, "validated_at": now, "pass": passed, "checks": checks, "metrics": metrics,
    }, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
    log(f"[{dataset}] rows={metrics.get('rows')} parquet={pq_bytes/1e6:.2f}MB src={src_bytes/1e6:.1f}MB pass={passed}")
    return {"dataset": dataset, "out": rel(out_dir), "rows": metrics.get("rows"), "parquet_bytes": pq_bytes,
            "source_bytes": src_bytes, "pass": passed}


def check(name: str, ok: bool, **detail) -> dict:
    return {"check": name, "pass": bool(ok), **detail}


def count_check(name: str, actual: int, expected: int, tol: float = 0.0) -> dict:
    ok = abs(actual - expected) <= tol * max(expected, 1)
    return {"check": name, "pass": ok, "actual": actual, "expected": expected, "tolerance": tol}


def row_hash_expr(cols: list[str]) -> str:
    parts = ", ".join(f"coalesce(CAST(\"{c}\" AS VARCHAR), '\\N')" for c in cols)
    return f"md5(concat_ws('|', {parts}))"


def write_summary(results: list[dict], name: str):
    p = PROC / f"_summary_domains_{name}.json"
    old = {}
    if p.exists():
        try:
            old = {r["dataset"]: r for r in json.loads(p.read_text(encoding="utf-8"))}
        except Exception:
            old = {}
    for r in results:
        old[r["dataset"]] = r
    p.write_text(json.dumps(list(old.values()), indent=2), encoding="utf-8")


def run_selected(registry: dict, argv: list[str], summary_name: str):
    names = argv or list(registry)
    results = []
    for n in names:
        t0 = time.time()
        log(f"=== {n}")
        try:
            r = registry[n]()
            for x in (r if isinstance(r, list) else [r]):
                x["seconds"] = round(time.time() - t0, 1)
                results.append(x)
        except Exception as e:  # keep going, record failure
            import traceback
            traceback.print_exc()
            results.append({"dataset": n, "error": f"{type(e).__name__}: {e}", "pass": False})
        write_summary(results, summary_name)
    for r in results:
        log(r)
    return results
