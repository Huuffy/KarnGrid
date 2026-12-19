"""Build store/karna.duckdb: one view per lake dataset over data/processed.

- A dataset is any folder under data/processed with a _validation.json (same rule as build_catalog.py).
- View name: the dataset path relative to data/processed with "/" -> "__" (e.g. ml/iot_xiiotid/x_iiotid ->
  ml__iot_xiiotid__x_iiotid). Hive partitioning is enabled for datasets with key=value folders.
- _datasets table: name, path, rows, bytes, n_files, partitioned, validation pass, provenance and use
  (from config/data_usage.yaml).
- Idempotent: the database file is rebuilt from scratch on every run (views only; no data is copied).

Usage: .venv/Scripts/python tools/data/build_store.py [--check]   (--check smoke-queries every view)
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import duckdb
import yaml

ROOT = Path(__file__).resolve().parents[2]
LAKE = ROOT / "data" / "processed"
STORE = ROOT / "store" / "karna.duckdb"
REGISTRY = ROOT / "config" / "data_usage.yaml"


def datasets() -> list[Path]:
    return sorted({p.parent for p in LAKE.glob("**/_validation.json")})


def main() -> int:
    reg = yaml.safe_load(REGISTRY.read_text(encoding="utf-8"))["datasets"]
    STORE.parent.mkdir(parents=True, exist_ok=True)
    tmp = STORE.with_suffix(".duckdb.tmp")
    for f in (tmp, tmp.with_name(tmp.name + ".wal")):
        f.unlink(missing_ok=True)
    con = duckdb.connect(str(tmp))
    try:
        con.execute("INSTALL spatial; LOAD spatial;")
        spatial = True
    except Exception as e:  # offline or unavailable: views still work, spatial SQL does not
        print("spatial extension unavailable:", str(e).splitlines()[0])
        spatial = False

    rows_out, failures = [], []
    for ds in datasets():
        rel = ds.relative_to(LAKE).as_posix()
        name = rel.replace("/", "__").replace("-", "_")
        files = sorted(ds.glob("**/*.parquet"))
        if not files:
            failures.append((rel, "no parquet files"))
            continue
        hive = any("=" in p.relative_to(ds).as_posix() for p in files)
        glob = (ds / "**" / "*.parquet").as_posix() if hive or any(p.parent != ds for p in files) else (ds / "*.parquet").as_posix()
        src = f"read_parquet('{glob}'{', hive_partitioning=true' if hive else ''}, union_by_name=true)"
        con.execute(f'CREATE OR REPLACE VIEW "{name}" AS SELECT * FROM {src}')
        valid = json.loads((ds / "_validation.json").read_text(encoding="utf-8")).get("pass")
        meta = reg.get(rel, {})
        rows_out.append((name, rel, sum(p.stat().st_size for p in files), len(files), hive, bool(valid),
                         meta.get("prov"), meta.get("use"), ", ".join(meta.get("consumers", []))))

    con.execute("""CREATE OR REPLACE TABLE _datasets (name VARCHAR PRIMARY KEY, path VARCHAR, bytes BIGINT, n_files INTEGER,
                   partitioned BOOLEAN, validation_pass BOOLEAN, prov VARCHAR, use VARCHAR, consumers VARCHAR, rows BIGINT)""")
    for r in rows_out:
        con.execute("INSERT INTO _datasets VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)", list(r))

    if "--check" in sys.argv:
        for (name,) in con.execute("SELECT name FROM _datasets ORDER BY name").fetchall():
            try:
                n = con.execute(f'SELECT count(*) FROM "{name}"').fetchall()[0][0]
                con.execute("UPDATE _datasets SET rows = ? WHERE name = ?", [n, name])
                if n == 0:
                    failures.append((name, "0 rows"))
            except Exception as e:
                failures.append((name, str(e).splitlines()[0]))
    con.execute(f"CREATE OR REPLACE TABLE _store_info AS SELECT now() AS built_at, {len(rows_out)} AS n_datasets, {spatial} AS spatial")
    con.close()
    STORE.unlink(missing_ok=True)
    tmp.replace(STORE)

    total = sum(r[2] for r in rows_out)
    print(f"store: {STORE.relative_to(ROOT)} | views: {len(rows_out)} | lake bytes: {total / 1e9:.2f} GB | spatial: {spatial}")
    unregistered = [r[1] for r in rows_out if r[6] is None]
    if unregistered:
        failures += [(u, "not in config/data_usage.yaml") for u in unregistered]
    invalid = [r[1] for r in rows_out if not r[5]]
    failures += [(i, "validation pass=false") for i in invalid]
    for f in failures:
        print("FAIL", *f)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
