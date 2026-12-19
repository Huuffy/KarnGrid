"""Shared helpers for the cyber/intel/catalog/ref lake writers.

Conventions:
  data/processed/<domain>/<dataset>/part-0.parquet  (ZSTD 9, ~128k-row groups, sorted)
  _schema.json, _manifest.json, _validation.json

Run every script with `.venv\\Scripts\\python -I`. Because -I drops the script directory from
sys.path, each script inserts its own folder before importing this module.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
from pathlib import Path

import duckdb

ROOT = Path(__file__).resolve().parents[4]
import sys as _sys
_sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from _rawroot import interim_root as _interim_root, logical_rel, raw_root as _raw_root  # noqa: E402  (archive fallback, config/policy.toml [data])
RAW = _raw_root()
SEED = ROOT / "data" / "seed"
PROC = ROOT / "data" / "processed"

_SHA_CACHE: dict[str, tuple[str, int]] = {}


def connect() -> duckdb.DuckDBPyConnection:
    con = duckdb.connect()
    con.execute("SET memory_limit='1500MB'").fetchall()
    con.execute("SET threads=3").fetchall()
    tmp = PROC / "_tmp_duckdb"
    tmp.mkdir(parents=True, exist_ok=True)
    con.execute(f"SET temp_directory='{tmp.as_posix()}'").fetchall()
    return con


def rel(p: Path | str) -> str:
    return logical_rel(p)


def sha256_path(p: Path) -> tuple[str, int]:
    """sha256 + bytes of a file; for a directory, sha256 over sorted (relpath, file-sha) lines."""
    key = str(p)
    if key in _SHA_CACHE:
        return _SHA_CACHE[key]
    if p.is_file():
        h = hashlib.sha256()
        with open(p, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
        out = (h.hexdigest(), p.stat().st_size)
    else:
        h = hashlib.sha256()
        total = 0
        files = sorted(x for x in p.rglob("*") if x.is_file() and ".git" not in x.parts)
        for x in files:
            s, n = sha256_path(x)
            total += n
            h.update(f"{x.relative_to(p).as_posix()}\t{s}\n".encode())
        out = (h.hexdigest(), total)
    _SHA_CACHE[key] = out
    return out


def write_dataset(
    con: duckdb.DuckDBPyConnection,
    domain: str,
    name: str,
    sql: str,
    *,
    sort_by: list[str],
    pk: list[str] | None,
    columns: dict[str, str | tuple[str, str]],
    sources: list[dict],
    rows_in: int | None,
    transform: str,
    licence: str,
    citation: str,
    checks: list[dict] | None = None,
    description: str = "",
) -> dict:
    """Materialise `sql` as a sorted ZSTD Parquet dataset plus its three sidecar JSONs.

    columns: col -> description or (description, unit)
    sources: [{path, refetch, ...}]  (sha256/bytes are added here)
    checks:  [{name, sql (scalar over view `t`), op in {'>=','<=','==','>'} , value}] or
             [{name, sql, info: True}] for metrics only.
    """
    out = PROC / domain / name
    out.mkdir(parents=True, exist_ok=True)
    for old in out.glob("part-*.parquet"):
        old.unlink()
    part = out / "part-0.parquet"
    order = ", ".join(sort_by)
    con.execute(
        f"COPY (SELECT * FROM ({sql}) ORDER BY {order}) TO '{part.as_posix()}' "
        "(FORMAT parquet, COMPRESSION zstd, COMPRESSION_LEVEL 9, ROW_GROUP_SIZE 131072)"
    ).fetchall()
    con.execute(f"CREATE OR REPLACE TEMP VIEW t AS SELECT * FROM read_parquet('{part.as_posix()}')").fetchall()
    desc = con.execute("DESCRIBE t").fetchall()
    n = con.execute("SELECT count(*) FROM t").fetchall()[0][0]

    # ---- schema
    schema_cols = []
    for c, typ, *_ in desc:
        d = columns.get(c, "")
        unit = None
        if isinstance(d, tuple):
            d, unit = d
        schema_cols.append({"name": c, "type": typ, "unit": unit, "description": d})
    missing_doc = [c["name"] for c in schema_cols if not c["description"]]
    (out / "_schema.json").write_text(json.dumps({
        "dataset": f"{domain}/{name}", "description": description,
        "primary_key": pk, "sort_key": sort_by, "columns": schema_cols,
    }, indent=2), encoding="utf-8")

    # ---- validation
    results = []
    results.append({"name": "row_count", "value": n, "rows_in": rows_in, "pass": n > 0})
    if pk:
        k = ", ".join(pk)
        dup = con.execute(f"SELECT count(*) FROM (SELECT {k} FROM t GROUP BY {k} HAVING count(*)>1)").fetchall()[0][0]
        nullpk = con.execute("SELECT count(*) FROM t WHERE " + " OR ".join(f"{c} IS NULL" for c in pk)).fetchall()[0][0]
        results.append({"name": "pk_unique", "value": dup, "pass": dup == 0})
        results.append({"name": "pk_not_null", "value": nullpk, "pass": nullpk == 0})
    if n:
        nulls = {}
        for c, *_ in desc:
            nulls[c] = round(con.execute(f'SELECT 100.0*count(*) FILTER (WHERE "{c}" IS NULL)/count(*) FROM t').fetchall()[0][0], 3)
        results.append({"name": "null_pct", "value": nulls, "pass": True, "info": True})
    for ch in checks or []:
        v = con.execute(ch["sql"]).fetchall()[0][0]
        if ch.get("info"):
            results.append({"name": ch["name"], "value": _jsonable(v), "pass": True, "info": True})
            continue
        op, ref = ch["op"], ch["value"]
        ok = {">=": v is not None and v >= ref, "<=": v is not None and v <= ref, "==": v == ref,
              ">": v is not None and v > ref}[op]
        results.append({"name": ch["name"], "value": _jsonable(v), "expect": f"{op} {ref}", "pass": bool(ok)})
    passed = all(r["pass"] for r in results)

    # ---- manifest
    srcs = []
    for s in sources:
        p = ROOT / s["path"]
        entry = dict(s)
        if p.exists():
            entry["sha256"], entry["bytes"] = sha256_path(p)
        srcs.append(entry)
    now = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
    (out / "_manifest.json").write_text(json.dumps({
        "dataset": f"{domain}/{name}", "sources": srcs, "rows_in": rows_in, "rows_out": n,
        "transform": transform, "created_at": now, "licence": licence, "citation": citation,
        "files": [{"path": rel(part), "bytes": part.stat().st_size}],
    }, indent=2), encoding="utf-8")
    (out / "_validation.json").write_text(json.dumps({
        "dataset": f"{domain}/{name}", "validated_at": now, "pass": passed, "checks": results,
        "undocumented_columns": missing_doc,
    }, indent=2, default=str), encoding="utf-8")
    status = "PASS" if passed else "FAIL"
    print(f"  [{status}] {domain}/{name}: {n:,} rows, {part.stat().st_size/1024:,.0f} KiB")
    if not passed:
        for r in results:
            if not r["pass"]:
                print("     failed:", r["name"], r.get("value"), r.get("expect"))
    return {"dataset": f"{domain}/{name}", "rows": n, "bytes": part.stat().st_size, "pass": passed}


def _jsonable(v):
    if isinstance(v, (int, float, str, bool)) or v is None:
        return v
    return str(v)


def write_json(path: Path, obj) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, indent=2, default=str), encoding="utf-8")


def arrow_from_rows(rows: list[dict], schema):
    import pyarrow as pa
    return pa.Table.from_pylist(rows, schema=schema)



