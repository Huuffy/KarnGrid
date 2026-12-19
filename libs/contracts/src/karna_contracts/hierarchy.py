from __future__ import annotations

from pydantic import BaseModel

from .common import RAG


class HierarchyNode(BaseModel):
    id: str
    level: str
    name: str
    code: str | None = None
    lat: float | None = None
    lon: float | None = None
    rag: RAG = RAG.grey
    rag_reason: str | None = None
    counts: dict[str, int] = {}
    scope_root: str | None = None  # root node only: the node id the caller's scope starts at
    children: list["HierarchyNode"] = []
