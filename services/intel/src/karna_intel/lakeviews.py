"""Lake access for cyber: only through karna_common.lake.LakeReader (scoped / public registries).

National reference views (intel, CVE, catalogue, URL corpus, grid events) must be registered in karna_common.lake.PUBLIC_VIEWS (lib diff in the WP-S7
report). Until they are, dependent values are returned as *not evaluated* with the reason (HTTP 503), never invented.
"""
from __future__ import annotations

from typing import Any, Sequence

from fastapi import HTTPException

from karna_common import lake as klake
from karna_common.lake import LakeReader, Query, ScopeError
from karna_contracts import Scope

NEEDED_PUBLIC = frozenset({
    "intel__intel_item", "intel__urlhaus_in", "intel__feodo_c2", "muni__urls_unified", "ml__grid_events",
    "cyber__csaf_advisory", "cyber__certin_ciad", "cyber__attack_ics_object", "cyber__attack_ics_technique",
    "cyber__cve", "cyber__kev", "cyber__csaf_vendor_map", "catalog__control", "catalog__control_map",
    "catalog__d3fend_technique", "catalog__d3fend_attack_map",
})
NEEDED_SCOPED = frozenset({"fleet__device", "fleet__device_vulnerability"})


class NotEvaluated(Exception):
    """A dataset cannot be read (view not registered or missing): surfaced as grey + reason, never a guess."""


def _is_public(v: str) -> bool:
    fn = getattr(klake, "is_public", None)
    return fn(v) if fn else v in klake.PUBLIC_VIEWS


def missing_views() -> list[str]:
    return sorted([v for v in NEEDED_PUBLIC if not _is_public(v)]
                  + [v for v in NEEDED_SCOPED if v not in klake.SCOPED_VIEWS])


def _wrap(fn, *a: Any) -> list[dict[str, Any]]:
    try:
        return fn(*a)
    except ScopeError as e:
        raise NotEvaluated(f"{e} (needs registration in karna_common.lake)") from e
    except Exception as e:  # duckdb CatalogException when the snapshot lacks the view
        raise NotEvaluated(f"lake query failed: {type(e).__name__}: {str(e)[:160]}") from e


class Lake:
    """Thin wrapper that turns registry/catalog failures into NotEvaluated."""

    def __init__(self, reader: LakeReader):
        self.r = reader

    def public(self, view: str, q: Query | None = None) -> list[dict[str, Any]]:
        return _wrap(self.r.public, view, q)

    def sql_public(self, sql: str, params: Sequence[Any] = ()) -> list[dict[str, Any]]:
        return _wrap(self.r.sql_public, sql, params)

    def scoped(self, view: str, scope: Scope, q: Query | None = None) -> list[dict[str, Any]]:
        return _wrap(self.r.scoped, view, scope, q)

    def sql_scoped(self, view: str, scope: Scope, select_sql: str, params: Sequence[Any] = (),
                   tail: str = "") -> list[dict[str, Any]]:
        return _wrap(lambda: self.r.sql_scoped(view, scope, select_sql, params, tail))

    @property
    def path(self) -> Any:
        return self.r.path


def not_evaluated_http(e: NotEvaluated) -> HTTPException:
    return HTTPException(503, detail={"rag": "grey", "status": "not_evaluated", "reason": str(e)})
