"""Lake access for incidents: only through karna_common.lake.LakeReader (public/scoped registries).

The views below are national public reference data (karna_common.lake.is_public: ops__grid_events plus the
cyber__/catalog__ prefixes). If a snapshot lacks one, dependent values are returned as *not evaluated* with the
reason, never invented (build directive).
"""
from __future__ import annotations

from typing import Any, Sequence

from karna_common import lake as klake
from karna_common.lake import LakeReader, Query, ScopeError
from karna_contracts import Scope

NEEDED_PUBLIC = frozenset({
    "ops__grid_events", "cyber__attack_ics_technique", "cyber__attack_ics_revoked_map", "cyber__attack_ics_group",
    "cyber__attack_ics_software", "cyber__attack_ics_campaign", "cyber__attack_ics_relationship",
    "cyber__attack_ics_mitigation", "catalog__d3fend_attack_map", "catalog__control",
})
NATIONAL = Scope(level="national", code="IN")


class NotEvaluated(Exception):
    """Raised when a dataset cannot be read (view not registered or missing); surfaced as grey + reason."""


def missing_views() -> list[str]:
    return sorted(v for v in NEEDED_PUBLIC if not klake.is_public(v))


def public(lake: LakeReader, view: str, q: Query | None = None) -> list[dict[str, Any]]:
    try:
        return lake.public(view, q)
    except ScopeError as e:
        raise NotEvaluated(f"view {view} not registered in karna_common.lake.PUBLIC_VIEWS") from e
    except Exception as e:  # duckdb CatalogException when the snapshot lacks the view
        raise NotEvaluated(f"view {view} unavailable: {type(e).__name__}") from e


def sql_public(lake: LakeReader, sql: str, params: Sequence[Any] = ()) -> list[dict[str, Any]]:
    try:
        return lake.sql_public(sql, params)
    except ScopeError as e:
        raise NotEvaluated(str(e)) from e
    except Exception as e:
        raise NotEvaluated(f"lake query failed: {type(e).__name__}: {str(e)[:160]}") from e


def scoped(lake: LakeReader, view: str, scope: Scope, q: Query | None = None) -> list[dict[str, Any]]:
    try:
        return lake.scoped(view, scope, q)
    except ScopeError as e:
        raise NotEvaluated(str(e)) from e
    except Exception as e:
        raise NotEvaluated(f"view {view} unavailable: {type(e).__name__}") from e


def not_evaluated(reason: str) -> dict[str, Any]:
    return {"rag": "grey", "status": "not_evaluated", "reason": reason}
