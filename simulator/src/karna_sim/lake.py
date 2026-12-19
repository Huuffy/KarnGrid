"""Lake access for the simulator (read-only, streaming, RAM-bounded).

- Fleet and grid views that are registered for scoped access (`fleet__*`, `grid__*`) are read through
  `karna_common.lake.LakeReader.scoped()` with the national scope (the simulator is the fleet itself).
- National public views (`ops__frequency_10s`, `ops__psp_15min`, `ops__nldc_scada_1min`) go through `sql_public`.
- Anchor and replay datasets that are not user-facing (`ml__*`, `ops__pmu_freq_1s`, `weather__hourly`,
  `cyber__*`, `meters__*`, `ops__posoco_daily_long`, `ops__grid_events`) are read on a dedicated read-only DuckDB
  connection to the same CURRENT snapshot with a small memory limit, always in bounded batches. These reads never
  reach a user (no principal, no route returns rows), which is why they do not need a scope predicate.

Every view touched is recorded in `read_views`, which the data-usage runtime test compares to
`config/data_usage.yaml`.
"""
from __future__ import annotations

import re
import threading
from typing import Any, Iterator, Sequence

import duckdb

from karna_common.lake import PUBLIC_VIEWS, SCOPED_VIEWS, LakeReader, Query
from karna_contracts import Scope

NATIONAL = Scope(level="national", code="IN")
_VIEW = re.compile(r"\b([a-z]+__[a-z0-9_]+(?:__[a-z0-9_]+)?)\b")


def view_of(dataset: str) -> str:
    """'ml/iot_iot23/iot23_conn' -> 'ml__iot_iot23__iot23_conn' (lake view naming, tools/data/build_store.py)."""
    return dataset.replace("/", "__")


def dataset_of(view: str) -> str:
    return view.replace("__", "/")


class SimLake:
    def __init__(self, reader: LakeReader | None = None, memory_limit: str = "160MB", threads: int = 1):
        self.reader = reader or LakeReader()
        self.read_views: set[str] = set()
        self._mem, self._threads = memory_limit, threads
        self._local = threading.local()

    # ---------------- registered (scoped / public) views ----------------
    def scoped(self, view: str, columns: Sequence[str], where: str = "TRUE", params: Sequence[Any] = (),
               scope: Scope = NATIONAL, order_by: str | None = None) -> list[dict[str, Any]]:
        self.read_views.add(view)
        return self.reader.scoped(view, scope, Query(columns=list(columns), where=where, params=list(params),
                                                     order_by=order_by, limit=None))

    def public_sql(self, sql: str, params: Sequence[Any] = ()) -> list[dict[str, Any]]:
        self.read_views.update(_VIEW.findall(sql))
        return self.reader.sql_public(sql, params)

    # ---------------- internal anchor/replay views ----------------
    def _con(self) -> duckdb.DuckDBPyConnection:
        """The LakeReader's own read-only connection to the CURRENT snapshot (DuckDB allows one configuration per
        database file in a process). The simulator process caps it at a small memory limit and one thread, which
        also makes LIMIT/OFFSET paging follow insertion order (deterministic replay)."""
        con = self.reader.system_con("simulator")
        if getattr(self._local, "configured", None) is not con:
            con.execute(f"SET memory_limit = '{self._mem}'")
            con.execute(f"SET threads = {int(self._threads)}")
            con.execute("SET preserve_insertion_order = true")
            con.execute("SET TimeZone = 'UTC'")
            self._local.configured = con
        return con

    def _note(self, sql: str) -> None:
        for v in _VIEW.findall(sql):
            self.read_views.add(v)

    def rows(self, sql: str, params: Sequence[Any] = ()) -> list[dict[str, Any]]:
        self._note(sql)
        cur = self._con().execute(sql, list(params))
        names = [d[0] for d in cur.description]
        return [dict(zip(names, r)) for r in cur.fetchall()]

    def tuples(self, sql: str, params: Sequence[Any] = ()) -> list[tuple]:
        self._note(sql)
        return self._con().execute(sql, list(params)).fetchall()

    def batches(self, sql: str, params: Sequence[Any] = (), size: int = 5000) -> Iterator[list[dict[str, Any]]]:
        """Stream a query in bounded batches (never materialises the whole result)."""
        self._note(sql)
        cur = self._con().cursor()
        cur.execute(sql, list(params))
        names = [d[0] for d in cur.description]
        while True:
            chunk = cur.fetchmany(size)
            if not chunk:
                break
            yield [dict(zip(names, r)) for r in chunk]
        cur.close()

    def columns(self, view: str) -> list[tuple[str, str]]:
        self.read_views.add(view)
        return [(r[0], r[1]) for r in self._con().execute(f'DESCRIBE "{view}"').fetchall()]

    def has_view(self, view: str) -> bool:
        return bool(self._con().execute("SELECT 1 FROM duckdb_views() WHERE view_name = ?", [view]).fetchone())

    @staticmethod
    def registered(view: str) -> bool:
        return view in SCOPED_VIEWS or view in PUBLIC_VIEWS
