from __future__ import annotations

from enum import StrEnum

from pydantic import BaseModel, ConfigDict


class Strict(BaseModel):
    """Request models reject unknown fields (mass-assignment protection, API3:2023)."""
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class RAG(StrEnum):
    green = "green"
    amber = "amber"
    red = "red"
    grey = "grey"  # no data / not yet evaluated


class Provenance(StrEnum):
    """Plan 17: line style per provenance (real solid, historical notched, replayed dashed, synthetic dotted,
    inferred hollow)."""
    live = "live"
    historical = "historical"
    replayed = "replayed"
    simulated = "simulated"
    inferred = "inferred"


class ScopeLevel(StrEnum):
    national = "national"
    region = "region"
    area = "area"


class Group(StrEnum):
    admin = "admin"
    act = "act"
    field = "field"
    audit = "audit"


class Scope(BaseModel):
    model_config = ConfigDict(frozen=True)
    level: ScopeLevel
    code: str               # "IN" | region code ("WR") | SLDC code ("MH")
    region: str | None = None  # region of an area scope; equals code for a region scope
