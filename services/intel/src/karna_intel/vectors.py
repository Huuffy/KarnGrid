"""Qdrant collections for semantic search: intel, techniques, precautions, grid_events.

Client: the Qdrant server at QDRANT_URL / KARNA_QDRANT_URL (default http://127.0.0.1:6333) when it answers, else
embedded local mode at store/qdrant_local (one process at a time may open the local store).
Embeddings: fastembed BAAI/bge-small-en-v1.5 (384-d, CPU, ONNX) when it loads; otherwise TF-IDF (1-2 grams) +
TruncatedSVD(256) fitted per collection and persisted next to the store. The choice is recorded in
store/intel/embedder.json and returned by every search.

Build: .venv/Scripts/python -m karna_intel.vectors build [intel techniques precautions grid_events]
"""
from __future__ import annotations

import json
import os
import pickle
import sys
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Callable, Iterable

import numpy as np
import structlog

from karna_common.settings import ROOT

log = structlog.get_logger("intel.vectors")
COLLECTIONS = ("intel", "techniques", "precautions", "grid_events")
FASTEMBED_MODEL = "BAAI/bge-small-en-v1.5"
STATE_DIR = ROOT / "store" / "intel"
NS = uuid.UUID("6f1f2b8e-6d1c-4c58-9d3a-6b0f1e0a4b11")


def point_id(collection: str, key: str) -> str:
    return str(uuid.uuid5(NS, f"{collection}:{key}"))


class Embedder:
    """fastembed when available (preferred), else per-collection TF-IDF+SVD. `kind` says which."""

    def __init__(self, prefer: str = "auto", state_dir: Path = STATE_DIR, threads: int = 2):
        self.state_dir = Path(state_dir)
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self._fe = None
        self.kind = "tfidf"
        self.dim: int | None = None
        if prefer in ("auto", "fastembed"):
            try:
                from fastembed import TextEmbedding
                self._fe = TextEmbedding(FASTEMBED_MODEL, cache_dir=str(ROOT / "store" / "models" / "fastembed"),
                                         threads=threads)
                self.kind, self.dim = f"fastembed:{FASTEMBED_MODEL}", 384
            except Exception as e:  # model missing offline, onnx error ... -> recorded fallback
                log.warning("fastembed_unavailable", error=str(e)[:200])
                if prefer == "fastembed":
                    raise
        self._tfidf: dict[str, Any] = {}

    def _tf_path(self, collection: str) -> Path:
        return self.state_dir / f"tfidf_{collection}.pkl"

    def fit(self, collection: str, texts: list[str]) -> None:
        if self._fe is not None:
            return
        from sklearn.decomposition import TruncatedSVD
        from sklearn.feature_extraction.text import TfidfVectorizer
        vec = TfidfVectorizer(max_features=50000, ngram_range=(1, 2), sublinear_tf=True, min_df=1)
        x = vec.fit_transform(texts)
        k = max(2, min(256, x.shape[1] - 1, x.shape[0] - 1))
        svd = TruncatedSVD(n_components=k, random_state=7).fit(x)
        self._tfidf[collection] = (vec, svd)
        with open(self._tf_path(collection), "wb") as f:
            pickle.dump((vec, svd), f)

    def _tf(self, collection: str) -> tuple[Any, Any]:
        if collection not in self._tfidf:
            with open(self._tf_path(collection), "rb") as f:
                self._tfidf[collection] = pickle.load(f)  # our own artefact, written by fit()
        return self._tfidf[collection]

    def embed(self, collection: str, texts: list[str]) -> np.ndarray:
        if self._fe is not None:
            return np.asarray(list(self._fe.embed(texts, batch_size=64)), dtype=np.float32)
        vec, svd = self._tf(collection)
        v = svd.transform(vec.transform(texts)).astype(np.float32)
        n = np.linalg.norm(v, axis=1, keepdims=True)
        return v / np.where(n == 0, 1, n)

    def has_model(self, collection: str) -> bool:
        return self._fe is not None or collection in self._tfidf or self._tf_path(collection).exists()


_client_lock = threading.Lock()
_client: Any = None


def client(local_path: Path | None = None) -> tuple[Any, str]:
    """Qdrant server if reachable, else embedded local store."""
    global _client
    from qdrant_client import QdrantClient
    with _client_lock:
        if _client is not None and local_path is None:
            return _client
        url = os.environ.get("KARNA_QDRANT_URL") or os.environ.get("QDRANT_URL") or "http://127.0.0.1:6333"
        c, mode = None, ""
        if local_path is None:
            try:
                c = QdrantClient(url=url, timeout=3)
                c.get_collections()
                mode = f"server:{url}"
            except Exception:
                c = None
        if c is None:
            p = Path(local_path or ROOT / "store" / "qdrant_local")
            p.mkdir(parents=True, exist_ok=True)
            c, mode = QdrantClient(path=str(p)), f"local:{p}"
        if local_path is None:
            _client = (c, mode)
        return c, mode


def build_collection(qc: Any, emb: Embedder, collection: str, docs: list[tuple[str, str, dict[str, Any]]],
                     batch: int = 256) -> int:
    """docs = [(key, text, payload)]. Recreates the collection."""
    from qdrant_client.models import Distance, PointStruct, VectorParams
    if not docs:
        return 0
    texts = [t for _, t, _ in docs]
    emb.fit(collection, texts)
    first = emb.embed(collection, texts[:1])
    if qc.collection_exists(collection):
        qc.delete_collection(collection)
    qc.create_collection(collection, vectors_config=VectorParams(size=int(first.shape[1]), distance=Distance.COSINE))
    for i in range(0, len(docs), batch):
        chunk = docs[i:i + batch]
        vecs = emb.embed(collection, [t for _, t, _ in chunk])
        qc.upsert(collection, points=[PointStruct(id=point_id(collection, k), vector=v.tolist(), payload=p | {"key": k})
                                      for (k, _, p), v in zip(chunk, vecs)])
    return len(docs)


def search(qc: Any, emb: Embedder, collection: str, q: str, limit: int = 10) -> list[dict[str, Any]]:
    if not qc.collection_exists(collection) or not emb.has_model(collection):
        raise LookupError(f"collection {collection!r} not built")
    v = emb.embed(collection, [q])[0]
    res = qc.query_points(collection, query=v.tolist(), limit=limit, with_payload=True).points
    return [{"score": round(float(r.score), 4), **(r.payload or {})} for r in res]


def write_meta(meta: dict[str, Any], state_dir: Path = STATE_DIR) -> None:
    state_dir.mkdir(parents=True, exist_ok=True)
    (state_dir / "embedder.json").write_text(json.dumps(meta, indent=1, default=str), encoding="utf-8")


def read_meta() -> dict[str, Any] | None:
    p = STATE_DIR / "embedder.json"
    return json.loads(p.read_text(encoding="utf-8")) if p.exists() else None


# ---------------------------------------------------------------- corpus builders (lake -> docs)
def corpus(lake: Any, items: Callable[[], list[dict[str, Any]]], which: Iterable[str]) -> dict[str, list[tuple[str, str, dict[str, Any]]]]:
    """`lake` is a karna_intel Lake wrapper (public reads). `items()` returns the merged intel feed."""
    out: dict[str, list[tuple[str, str, dict[str, Any]]]] = {}
    which = set(which)
    if "intel" in which:
        out["intel"] = [(i["id"], f"{i.get('title', '')}. {i.get('summary') or ''}"[:2000],
                         {"id": i["id"], "source": i.get("source"), "kind": i.get("kind"), "published": i.get("published"),
                          "title": i.get("title"), "url": i.get("url"), "cves": (i.get("cves") or [])[:50]})
                        for i in items()]
    if "techniques" in which:
        t = [(r["technique_id"], f"{r['technique_id']} {r['name']}. {(r['description'] or '')[:1500]}",
              {"id": r["technique_id"], "framework": "attack-ics", "name": r["name"], "url": r["url"]})
             for r in lake.sql_public("SELECT technique_id, name, description, url FROM cyber__attack_ics_technique "
                                      "WHERE NOT coalesce(revoked, false)")]
        t += [(r["d3fend_id"], f"{r['d3fend_id']} {r['label']}. {(r['definition'] or '')[:1500]}",
               {"id": r["d3fend_id"], "framework": "d3fend", "name": r["label"], "tactic": r["tactic"]})
              for r in lake.sql_public("SELECT d3fend_id, label, definition, tactic FROM catalog__d3fend_technique "
                                       "WHERE NOT coalesce(deprecated, false)")]
        out["techniques"] = t
    if "precautions" in which:
        out["precautions"] = [(r["uid"], f"{r['title']}. {(r['text'] or '')[:1500]}",
                               {"uid": r["uid"], "framework": r["framework"], "version": r["version"],
                                "title": r["title"], "csf_function": r["csf_function"]})
                              for r in lake.sql_public("SELECT uid, framework, version, title, text, csf_function "
                                                       "FROM catalog__control")]
    if "grid_events" in which:
        out["grid_events"] = [(r["event_id"], (r["text"] or "")[:2000],
                               {"event_id": r["event_id"], "date_ist": r["date_ist"], "region": r["region"],
                                "state": r["state"], "category": r["category"], "cause": r["cause"],
                                "mw_lost": r["mw_lost"], "escalated": r["escalated"]})
                              for r in lake.sql_public("SELECT event_id, date_ist, region, state, category, cause, "
                                                       "mw_lost, escalated, text FROM ml__grid_events WHERE text IS NOT NULL")]
    return out


def build(lake: Any, items: Callable[[], list[dict[str, Any]]], which: Iterable[str] = COLLECTIONS,
          prefer: str = "auto", local_path: Path | None = None, state_dir: Path = STATE_DIR) -> dict[str, Any]:
    t0 = time.time()
    emb = Embedder(prefer=prefer, state_dir=state_dir)
    qc, mode = client(local_path)
    counts, errors = {}, {}
    for name in which:
        try:
            docs = corpus(lake, items, [name]).get(name, [])
            counts[name] = build_collection(qc, emb, name, docs)
        except Exception as e:  # e.g. a view not yet registered -> recorded, other collections still built
            errors[name] = f"{type(e).__name__}: {str(e)[:200]}"
    meta = {"embedder": emb.kind, "dim": emb.dim, "qdrant": mode, "counts": counts, "errors": errors,
            "built_at": time.time(), "seconds": round(time.time() - t0, 1),
            "fallback_reason": None if emb.kind.startswith("fastembed") else "fastembed model unavailable"}
    write_meta(meta, state_dir)
    return meta


if __name__ == "__main__":  # pragma: no cover - CLI
    from karna_common.lake import LakeReader
    from karna_intel.lakeviews import Lake
    from karna_intel.store import ItemStore
    args = [a for a in sys.argv[1:] if a != "build"] or list(COLLECTIONS)
    lk = Lake(LakeReader())
    st = ItemStore(lk, None)
    print(json.dumps(build(lk, st.all_items, args), indent=1, default=str))
