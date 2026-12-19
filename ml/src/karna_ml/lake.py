"""Read-only access to the lake for training (store/karna.duckdb views, memory-capped).

Training jobs never write the lake (except the M34 feature build in tools/data/process/grid). Every reader
uses `memory_limit='2GB'` and 4 threads so a training job stays inside the 4 GB per-job RSS budget.
"""
from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path

import duckdb
import pandas as pd

from .paths import PROCESSED, STORE


def connect(memory: str = "2GB", threads: int = 4) -> duckdb.DuckDBPyConnection:
    """In-memory DuckDB with the store's view definitions copied in.

    store/karna.duckdb is opened read-only only long enough to copy the `CREATE VIEW` statements, so a long
    training job never holds a lock that would block `build_store.py` (single writer) in another process.
    """
    src = duckdb.connect(str(STORE), read_only=True)
    try:
        views = src.execute("SELECT sql FROM duckdb_views() WHERE NOT internal").fetchall()
    finally:
        src.close()
    con = duckdb.connect()
    tmp = PROCESSED / "_duckdb_tmp"
    try:   # spill to the drive with space (config/policy.toml [data] ml_duckdb_temp), else next to the lake
        import tomllib
        cfg = tomllib.loads((PROCESSED.parents[1] / "config" / "policy.toml").read_text(encoding="utf-8")).get("data", {})
        if cfg.get("ml_duckdb_temp"):
            tmp = Path(cfg["ml_duckdb_temp"])
            tmp.mkdir(parents=True, exist_ok=True)
    except OSError:
        pass
    con.execute(f"SET memory_limit='{memory}'; SET threads={threads}; SET TimeZone='UTC'; "
                f"SET temp_directory='{tmp.as_posix()}'")
    for (sql,) in views:
        con.execute(sql)
    return con


_CON: duckdb.DuckDBPyConnection | None = None


def con() -> duckdb.DuckDBPyConnection:
    global _CON
    if _CON is None:
        _CON = connect()
    return _CON


def q(sql: str, params: list | None = None) -> pd.DataFrame:
    return con().execute(sql, params or []).df()


def columns(view: str) -> list[tuple[str, str]]:
    target = view if not view.lstrip().startswith("(") else f"SELECT * FROM {view}"
    return [(r[0], r[1]) for r in con().execute(f"DESCRIBE {target}").fetchall()]


def view_path(view: str) -> Path:
    """ml__iot_ton__ton_iot_network -> data/processed/ml/iot_ton/ton_iot_network"""
    return PROCESSED.joinpath(*view.split("__"))


@lru_cache(maxsize=256)
def manifest(view: str) -> dict:
    p = view_path(view) / "_manifest.json"
    return json.loads(p.read_text(encoding="utf-8")) if p.exists() else {}


def provenance(view: str) -> dict:
    """Licence / citation / provenance chip for a dataset, from its _manifest.json and config/data_usage.yaml."""
    import yaml

    from .paths import CONFIG
    m = manifest(view)
    key = "/".join(view.split("__"))
    prov = None
    try:
        reg = yaml.safe_load((CONFIG / "data_usage.yaml").read_text(encoding="utf-8"))
        prov = (reg.get("datasets", {}).get(key) or {}).get("prov")
    except Exception:
        pass
    lic = m.get("licence")
    cit = m.get("citation")
    return {"dataset": key, "view": view, "prov": prov, "licence": lic, "citation": cit,
            "rows_out": m.get("rows_out"), "manifest_created_at": m.get("created_at")}
