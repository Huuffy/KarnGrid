"""Scoped read access to the data lake (the scoped repository layer replaces Postgres RLS).

Services never write raw SQL against lake views. They call `LakeReader.scoped(view, principal_scope, ...)`
which ALWAYS injects the caller's scope predicate, or `LakeReader.public(view, ...)` for datasets registered as
national/public (e.g. the all-India frequency). A view absent from both registries cannot be read at all.
DuckDB connections are read-only (one writer process: the store service).
"""
from __future__ import annotations

import re
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Sequence

import duckdb

from karna_contracts import Scope, ScopeLevel

from .settings import get_settings

# view -> (region column, area column). Region values are "NR|WR|SR|ER|NER"; area values are SLDC codes.
SCOPED_VIEWS: dict[str, tuple[str, str]] = {
    "grid__substations": ("region", "sldc_code"),
    "grid__lines": ("region", "sldc_code"),
    "grid__plants": ("region", "sldc_code"),
    "grid__essential_sites": ("region", "sldc_code"),
    "grid__towers_ge400kv": ("region", "sldc_code"),
    "grid__places": ("region", "sldc_code"),
    "geo__state_boundaries": ("region", "state_code"),
    "ref__sldc_scoped": ("region", "code"),
    "fleet__device": ("region", "sldc_code"),
    "geo__domain_sites": ("region", "sldc_code"),
    "fleet__device_vulnerability": ("region", "sldc_code"),
    "fleet__roster": ("region", "sldc_code"),
    "fleet__topology_edge": ("region", "sldc_code"),
    "fleet__feeder": ("region", "sldc_code"),
    "fleet__distribution_transformer": ("region", "sldc_code"),
    "fleet__org_unit": ("region", "sldc_code"),
    "fleet__crew": ("region", "sldc_code"),
    "fleet__smart_city": ("region", "sldc_code"),
}
# Live tables (store service) appear in snapshots as live__<table>.
from .live import LIVE_TABLES as _LIVE  # noqa: E402

SCOPED_VIEWS.update({f"live__{n}": t.scope_cols for n, t in _LIVE.items() if t.scope_cols})

# National datasets every authenticated user may read (no per-scope rows). Explicit allowlist.
PUBLIC_VIEWS: frozenset[str] = frozenset({
    "ref__nldc", "ref__rldc", "ref__sldc", "ref__hierarchy_node", "ref__discom", "ref__sldc_discom",
    "ref__powergrid_region",
    "ops__frequency_10s", "ops__frequency_15min", "ops__frequency_daily", "ops__psp_15min",
    "ops__nldc_scada_1min", "ops__nldc_hourly_2024_2025", "live__forecast",
    "ops__grid_events", "ml__grid_events", "water__battledim_leak_events", "meters__smart_meter_outages", "muni__urls_unified", "its__anpr_indian_plates", "ops__pmu_freq_1s", "ops__posoco_daily_long", "ops__posoco_daily_wide", "weather__hourly",
})
# National reference data (vulnerability, threat-intel, ATT&CK, control catalogues): same for every user.
import re as _re  # noqa: E402
PUBLIC_PREFIXES = ("cyber__", "catalog__", "intel__")


def is_public(view: str) -> bool:
    return view in PUBLIC_VIEWS or (view.startswith(PUBLIC_PREFIXES) and bool(_re.match(r"^[a-z0-9_]+$", view)))

SYSTEM_CALLERS = frozenset({"simulator", "ml_training", "store_builder"})
_IDENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


class ScopeError(Exception):
    pass


def scope_predicate(view: str, scope: Scope) -> tuple[str, list[Any]]:
    """SQL predicate + params restricting `view` to `scope`. Raises for unregistered views (deny by default)."""
    if view not in SCOPED_VIEWS:
        raise ScopeError(f"view {view!r} is not registered for scoped access")
    region_col, area_col = SCOPED_VIEWS[view]
    if scope.level == ScopeLevel.national:
        return "TRUE", []
    if scope.level == ScopeLevel.region:
        return f'"{region_col}" = ?', [scope.code]
    return f'"{area_col}" = ?', [scope.code]


@dataclass
class Query:
    columns: Sequence[str] = ("*",)
    where: str = "TRUE"          # extra predicate written by the repository (parameterised)
    params: Sequence[Any] = ()
    order_by: str | None = None
    limit: int | None = 1000
    offset: int = 0


class LakeReader:
    def __init__(self, db_path: Path | None = None):
        s = get_settings()
        self._fixed = Path(db_path) if db_path else None
        self._base, self._snapdir = Path(s.lake_db), Path(s.snapshots_dir)
        self._local = threading.local()
        self._mem, self._threads = s.duckdb_memory_limit, s.duckdb_threads

    @property
    def path(self) -> Path:
        """An explicit path, else the store service's CURRENT snapshot, else the base views file."""
        if self._fixed:
            return self._fixed
        cur = self._snapdir / "CURRENT"
        try:
            name = cur.read_text(encoding="utf-8").strip()
            snap = self._snapdir / name
            if name and snap.exists():
                return snap
        except OSError:
            pass
        return self._base

    def _con(self) -> duckdb.DuckDBPyConnection:
        con = getattr(self._local, "con", None)
        path = self.path
        if con is not None and getattr(self._local, "path", None) != path:
            con.close()  # the store service published a new snapshot
            con = None
        if con is None:
            con = duckdb.connect(str(path), read_only=True,
                                 config={"memory_limit": self._mem, "threads": self._threads})
            try:
                con.execute("LOAD spatial")
                con.execute("SET geometry_always_xy = true")  # GeoJSON [lon, lat] for axis-sensitive functions
            except duckdb.Error:
                pass
            self._local.con, self._local.path = con, path
        return con

    @staticmethod
    def _cols(columns: Sequence[str]) -> str:
        if list(columns) == ["*"]:
            return "*"
        for c in columns:
            if not _IDENT.match(c.split(" AS ")[0].strip('"')) and "(" not in c:
                raise ValueError(f"bad column {c!r}")
        return ", ".join(columns)

    def _run(self, view: str, scope_sql: str, scope_params: list[Any], q: Query) -> list[dict[str, Any]]:
        sql = f'SELECT {self._cols(q.columns)} FROM "{view}" WHERE ({scope_sql}) AND ({q.where})'
        if q.order_by:
            sql += f" ORDER BY {q.order_by}"
        if q.limit is not None:
            sql += f" LIMIT {int(q.limit)}"
        if q.offset:
            sql += f" OFFSET {int(q.offset)}"
        cur = self._con().execute(sql, [*scope_params, *q.params])
        names = [d[0] for d in cur.description]
        return [dict(zip(names, row)) for row in cur.fetchall()]

    def scoped(self, view: str, scope: Scope, q: Query | None = None) -> list[dict[str, Any]]:
        pred, params = scope_predicate(view, scope)
        return self._run(view, pred, params, q or Query())

    def public(self, view: str, q: Query | None = None) -> list[dict[str, Any]]:
        if not is_public(view):
            raise ScopeError(f"view {view!r} is not a public view")
        return self._run(view, "TRUE", [], q or Query())

    def sql_public(self, sql: str, params: Sequence[Any] = ()) -> list[dict[str, Any]]:
        """Aggregate SQL over PUBLIC views only; every quoted or bare view name must be public."""
        for name in re.findall(r"\b([a-z]+__[a-z0-9_]+)\b", sql):
            if not is_public(name):
                raise ScopeError(f"sql_public touches non-public view {name!r}")
        cur = self._con().execute(sql, list(params))
        names = [d[0] for d in cur.description]
        return [dict(zip(names, row)) for row in cur.fetchall()]

    def sql_scoped(self, view: str, scope: Scope, select_sql: str, params: Sequence[Any] = (),
                   tail: str = "", select_params: Sequence[Any] = ()) -> list[dict[str, Any]]:
        """Aggregations over one scoped view: SELECT <select_sql> FROM view WHERE <scope> <tail>.
        `tail` may contain AND-predicates / GROUP BY / ORDER BY with ? params."""
        pred, sp = scope_predicate(view, scope)
        if re.search(r"\b(from|join)\b", select_sql + " " + tail, re.I):
            raise ScopeError("select_sql/tail must not reference other relations")
        cur = self._con().execute(f'SELECT {select_sql} FROM "{view}" WHERE ({pred}) {tail}',
                                  [*select_params, *sp, *params])
        names = [d[0] for d in cur.description]
        return [dict(zip(names, row)) for row in cur.fetchall()]

    def system_con(self, caller: str) -> duckdb.DuckDBPyConnection:
        """Unscoped read-only connection for system processes that act for the whole country and never serve a
        user request directly: the simulator, ML training and the store builder. User-facing service routes must
        use scoped()/public(); tests/test_scope_guard.py fails if services/*/src calls this."""
        if caller not in SYSTEM_CALLERS:
            raise ScopeError(f"{caller!r} is not an approved system caller")
        return self._con()


def domains_config() -> dict:
    """config/domains.yaml: target domains and the device-class / surface -> target maps."""
    import yaml

    from .settings import ROOT
    return yaml.safe_load((ROOT / "config" / "domains.yaml").read_text(encoding="utf-8"))
