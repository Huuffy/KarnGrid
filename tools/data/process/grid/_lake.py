"""Shared helpers for the grid/geo/ops/weather/meters lake writers.

Every dataset folder gets: part-*.parquet (ZSTD 9, ~128k-row groups, sorted), _schema.json,
_manifest.json, _validation.json. Writers are idempotent: the dataset folder is wiped and rebuilt.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import shutil
from pathlib import Path

import duckdb

ROOT = Path(__file__).resolve().parents[4]
import sys as _sys
_sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from _rawroot import interim_root as _interim_root, logical_rel, raw_root as _raw_root  # noqa: E402  (archive fallback, config/policy.toml [data])
RAW = _raw_root()
INTERIM = _interim_root()
PROCESSED = ROOT / "data" / "processed"
SEED = ROOT / "data" / "seed"
SHA_CACHE = PROCESSED / "_sha256_cache.json"

PARQUET_OPTS = "FORMAT parquet, COMPRESSION zstd, COMPRESSION_LEVEL 9, ROW_GROUP_SIZE 131072"
INDIA_BBOX = (68.0, 6.0, 97.6, 37.2)  # lon_min, lat_min, lon_max, lat_max (incl. A&N, Lakshadweep)

# Re-fetch commands. Keyed by raw path prefix.
REFETCH = {
    "data/raw/osm/": ("curl -L -o data/raw/osm/india-latest.osm.pbf https://download.geofabrik.de/asia/india-latest.osm.pbf "
                      "&& .venv/Scripts/python -I tools/data/extract_osm_power.py && .venv/Scripts/python -I tools/data/extract_osm_essential.py "
                      "&& .venv/Scripts/python -I tools/data/extract_osm_places.py", True,
                      "ODbL 1.0", "(c) OpenStreetMap contributors, Geofabrik extract"),
    "data/raw/boundaries/": ("curl -L -o data/raw/boundaries/india_states_datameet_admin2.geojson "
                             "https://raw.githubusercontent.com/datameet/maps/master/States/Admin2.geojson", True,
                             "CC BY 4.0", "DataMeet India community, maps/States/Admin2 (SoI-compliant)"),
    "data/raw/plants/": ("curl -L -o data/raw/plants/gppd_india.csv https://raw.githubusercontent.com/wri/global-power-plant-database/master/source_databases_csv/database_IND.csv", True,
                         "CC BY 4.0", "WRI Global Power Plant Database v1.3"),
    "data/raw/cea_transmission/": (".venv/Scripts/python -I tools/data/parse_cea_substations.py (re-download CEA NPP trans7-YYYY-03.pdf FY2016-17..FY2025-26)", True,
                                   "Govt of India open data", "Central Electricity Authority, Sub-Stations Completed During FY"),
    "data/raw/grid_india/grid_disturbance/": (".venv/Scripts/python -I tools/data/fetch_grid_india.py MONTHLY_GRID_DISTURBANCE --from 2016-04 --to 2026-10 --out data/raw/grid_india/grid_disturbance", True,
                                              "not stated; attribute", "Grid Controller of India (NLDC), Monthly Grid Events"),
    "data/raw/grid_india/POSOCO_data.csv": ("re-download POSOCO/Grid-India daily PSP compiled CSV (2013-2026) to data/raw/grid_india/POSOCO_data.csv", True,
                                            "not stated; attribute", "Grid Controller of India (POSOCO) daily PSP reports"),
    "data/raw/grid_india/frequency_pdf/": (".venv/Scripts/python -I tools/data/fetch_grid_india.py DAILY_FREQUENCY_PROFILE --from 2022-04 --to 2026-10 --out data/raw/grid_india/frequency_pdf", True,
                                           "not stated; attribute", "Grid Controller of India (NLDC), Daily Frequency Profile"),
    "data/raw/grid_india/psp_xls/": (".venv/Scripts/python -I tools/data/fetch_grid_india.py DAILY_PSP_REPORT --from 2025-11 --to 2026-10 --ext .xls --out data/raw/grid_india/psp_xls", True,
                                     "not stated; attribute", "Grid Controller of India (NLDC), Daily PSP report"),
    "data/raw/load_hourly_mendeley/": (".venv/Scripts/python -I tools/data/fetch_mendeley.py y58jknpgs8 data/raw/load_hourly_mendeley", True,
                                       "CC BY 4.0", "Mendeley Data y58jknpgs8 v2 (Grid-India NERLDC/NLDC SCADA export)"),
    "data/raw/pmu_freq_1s_nerldc/": ('.venv/Scripts/python -I tools/data/fetch_mendeley.py bvwh9d6227 data/raw/pmu_freq_1s_nerldc "Frequency Data IV.csv"', True,
                                     "CC BY 4.0", "Mendeley Data bvwh9d6227 v4 (NERLDC 1 s PMU frequency)"),
    "data/raw/weather_open_meteo/": (".venv/Scripts/python -I tools/data/fetch_open_meteo.py", True,
                                     "CC BY 4.0 (non-commercial free tier)", "Open-Meteo.com historical weather API (ERA5-based)"),
    "data/raw/kaggle_smart_meter_up/": ("KAGGLE_API_TOKEN=<token> .venv/Scripts/kaggle datasets download -d jehanbhathena/smart-meter-datamathura-and-bareilly -p data/raw/kaggle_smart_meter_up --unzip", True,
                                        "CC0 1.0", "CEEW smart meter data, Mathura and Bareilly (Kaggle jehanbhathena)"),
}


def rel(p: Path | str) -> str:
    p = Path(p)
    try:
        return logical_rel(p)
    except ValueError:
        return p.as_posix()


def refetch_for(path: str) -> tuple[str | None, bool, str | None, str | None]:
    best = None
    for k, v in REFETCH.items():
        if path.startswith(k) and (best is None or len(k) > len(best[0])):
            best = (k, v)
    return best[1] if best else (None, False, None, None)


def sha256(path: Path) -> str:
    """sha256 with a (path, size, mtime) cache so repeated runs don't rehash GBs."""
    path = Path(path)
    st = path.stat()
    key = rel(path)
    cache = json.loads(SHA_CACHE.read_text()) if SHA_CACHE.exists() else {}
    hit = cache.get(key)
    if hit and hit["size"] == st.st_size and hit["mtime"] == int(st.st_mtime):
        return hit["sha256"]
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 22), b""):
            h.update(chunk)
    cache = json.loads(SHA_CACHE.read_text()) if SHA_CACHE.exists() else {}
    cache[key] = {"size": st.st_size, "mtime": int(st.st_mtime), "sha256": h.hexdigest()}
    SHA_CACHE.parent.mkdir(parents=True, exist_ok=True)
    SHA_CACHE.write_text(json.dumps(cache, indent=1, sort_keys=True))
    return h.hexdigest()


def source_entry(path: Path, hash_it: bool = True) -> dict:
    path = Path(path)
    r = rel(path)
    cmd, refetchable, lic, cit = refetch_for(r)
    return {"path": r, "bytes": path.stat().st_size, "sha256": sha256(path) if hash_it else None,
            "is_raw": r.startswith("data/raw/"), "refetchable": refetchable, "refetch_command": cmd,
            "licence": lic, "citation": cit}


def connect(memory: str = "1500MB", threads: int = 3, spatial: bool = False) -> duckdb.DuckDBPyConnection:
    con = duckdb.connect()
    tmp = PROCESSED / "_duckdb_tmp"
    tmp.mkdir(parents=True, exist_ok=True)
    con.execute(f"SET memory_limit='{memory}'; SET threads={threads}; SET temp_directory='{tmp.as_posix()}';"
                "SET preserve_insertion_order=false; SET TimeZone='UTC';").fetchall()
    if spatial:
        con.execute("INSTALL spatial; LOAD spatial;").fetchall()
    return con


def dataset_dir(domain: str, name: str, wipe: bool = True) -> Path:
    d = PROCESSED / domain / name
    if wipe and d.exists():
        assert PROCESSED in d.resolve().parents, d
        shutil.rmtree(d)
    d.mkdir(parents=True, exist_ok=True)
    return d


def write_sorted(con, select_sql: str, out_dir: Path, order_by: str, partition_by: str | None = None,
                 part_name: str = "part-0.parquet") -> int:
    """COPY (select ... ORDER BY ...) to ZSTD-9 Parquet. Returns rows written."""
    out_dir.mkdir(parents=True, exist_ok=True)
    q = f"SELECT * FROM ({select_sql}) ORDER BY {order_by}"
    if partition_by:
        # PARTITION_BY writes in parallel and does not keep ORDER BY inside files, so write one sorted file per value (hive layout).
        con.execute(f"CREATE OR REPLACE TEMP TABLE _wp AS {select_sql}").fetchall()
        for (val,) in con.execute(f"SELECT DISTINCT {partition_by} FROM _wp ORDER BY 1").fetchall():
            pdir = out_dir / f"{partition_by}={val}"
            pdir.mkdir(parents=True, exist_ok=True)
            con.execute(f"COPY (SELECT * EXCLUDE ({partition_by}) FROM _wp WHERE {partition_by} = '{val}' ORDER BY {order_by}) "
                        f"TO '{(pdir / 'part-0.parquet').as_posix()}' ({PARQUET_OPTS})").fetchall()
        con.execute("DROP TABLE _wp").fetchall()
    else:
        con.execute(f"COPY ({q}) TO '{(out_dir / part_name).as_posix()}' ({PARQUET_OPTS})").fetchall()
    return con.execute(f"SELECT count(*) FROM read_parquet('{out_dir.as_posix()}/**/*.parquet')").fetchall()[0][0]


def dir_bytes(d: Path) -> int:
    return sum(p.stat().st_size for p in Path(d).rglob("*.parquet"))


def write_schema(con, out_dir: Path, meta: dict[str, tuple[str | None, str]], keys: dict) -> None:
    cols = con.execute(f"DESCRIBE SELECT * FROM read_parquet('{out_dir.as_posix()}/**/*.parquet', hive_partitioning=true)").fetchall()
    schema = {"columns": [{"name": c[0], "type": c[1], "unit": meta.get(c[0], (None, ""))[0],
                           "description": meta.get(c[0], (None, ""))[1]} for c in cols], **keys}
    (out_dir / "_schema.json").write_text(json.dumps(schema, indent=2))


def write_manifest(out_dir: Path, sources: list[dict], rows_in: int | dict | None, rows_out: int,
                   script: str, version: str, notes: str = "", **extra) -> dict:
    lic = sorted({s["licence"] for s in sources if s.get("licence")})
    cit = sorted({s["citation"] for s in sources if s.get("citation")})
    src_bytes = sum(s["bytes"] for s in sources)
    out_b = dir_bytes(out_dir)
    m = {"dataset": rel(out_dir), "sources": sources, "rows_in": rows_in, "rows_out": rows_out,
         "transform": {"script": script, "version": version}, "created_at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
         "licence": lic, "citation": cit, "source_bytes": src_bytes, "output_bytes": out_b,
         "compression_ratio_vs_source": round(src_bytes / out_b, 2) if out_b else None, "notes": notes, **extra}
    (out_dir / "_manifest.json").write_text(json.dumps(m, indent=2, default=str))
    return m


class Checks:
    def __init__(self):
        self.items: list[dict] = []

    def add(self, name: str, passed: bool, **metrics):
        self.items.append({"check": name, "pass": bool(passed), **metrics})
        return passed

    def write(self, out_dir: Path, metrics: dict | None = None) -> bool:
        ok = all(i["pass"] for i in self.items)
        (out_dir / "_validation.json").write_text(json.dumps(
            {"pass": ok, "checked_at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
             "checks": self.items, "metrics": metrics or {}}, indent=2, default=str))
        return ok


def null_pct(con, out_dir: Path) -> dict:
    cols = [c[0] for c in con.execute(f"DESCRIBE SELECT * FROM read_parquet('{out_dir.as_posix()}/**/*.parquet')").fetchall()]
    exprs = ", ".join(f'round(100.0*count(*) FILTER (WHERE "{c}" IS NULL)/greatest(count(*),1),2) AS "{c}"' for c in cols)
    row = con.execute(f"SELECT {exprs} FROM read_parquet('{out_dir.as_posix()}/**/*.parquet')").fetchall()[0]
    return dict(zip(cols, row))


def bbox_check(con, out_dir: Path, checks: Checks, lon="lon", lat="lat") -> None:
    lo1, la1, lo2, la2 = INDIA_BBOX
    n_out, n_null = con.execute(
        f"SELECT count(*) FILTER (WHERE NOT ({lon} BETWEEN {lo1} AND {lo2} AND {lat} BETWEEN {la1} AND {la2})), "
        f"count(*) FILTER (WHERE {lon} IS NULL OR {lat} IS NULL) FROM read_parquet('{out_dir.as_posix()}/**/*.parquet')").fetchall()[0]
    checks.add("coords_in_india_bbox_lon_lat_order", n_out == 0, outside=n_out, null_coords=n_null, bbox=INDIA_BBOX)


def summary_line(out_dir: Path, rows: int) -> str:
    return f"{rel(out_dir)}: rows={rows:,} bytes={dir_bytes(out_dir):,}"


def peak_rss_mb() -> float | None:
    """Peak working set of this process (Windows) in MB, for the <= 2 GB budget check."""
    try:
        import ctypes
        from ctypes import wintypes

        class PMC(ctypes.Structure):
            _fields_ = [("cb", wintypes.DWORD), ("PageFaultCount", wintypes.DWORD), ("PeakWorkingSetSize", ctypes.c_size_t),
                        ("WorkingSetSize", ctypes.c_size_t), ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                        ("QuotaPagedPoolUsage", ctypes.c_size_t), ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                        ("QuotaNonPagedPoolUsage", ctypes.c_size_t), ("PagefileUsage", ctypes.c_size_t),
                        ("PeakPagefileUsage", ctypes.c_size_t)]
        c = PMC()
        c.cb = ctypes.sizeof(PMC)
        ctypes.windll.kernel32.GetCurrentProcess.restype = wintypes.HANDLE
        ctypes.windll.psapi.GetProcessMemoryInfo.argtypes = [wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD]
        h = ctypes.windll.kernel32.GetCurrentProcess()
        ctypes.windll.psapi.GetProcessMemoryInfo(h, ctypes.byref(c), c.cb)
        return round(c.PeakWorkingSetSize / 2**20, 1)
    except Exception:
        return None
