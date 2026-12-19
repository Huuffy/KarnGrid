"""SQLite state for intel (tables prefixed in_): ingested feed items, feed runs/conditional-GET state, ATT&CK
release changes, IOC publication ledger and watermarks."""
from __future__ import annotations

import json
import time
import uuid
from typing import Any

from karna_common.oltp import Oltp

DDL = """
CREATE TABLE IF NOT EXISTS in_item (
  id TEXT PRIMARY KEY, source TEXT NOT NULL, kind TEXT NOT NULL, published TEXT, title TEXT NOT NULL, url TEXT,
  body TEXT NOT NULL, run_id TEXT, ingested_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS in_item_pub ON in_item(published);
CREATE TABLE IF NOT EXISTS in_feed_run (
  id TEXT PRIMARY KEY, feed TEXT NOT NULL, ts REAL NOT NULL, mode TEXT NOT NULL, sha256 TEXT, n_parsed INTEGER NOT NULL,
  n_new INTEGER NOT NULL, n_duplicate INTEGER NOT NULL, actor TEXT NOT NULL, error TEXT
);
CREATE TABLE IF NOT EXISTS in_feed_state (feed TEXT PRIMARY KEY, etag TEXT, last_modified TEXT, last_fetch REAL);
CREATE TABLE IF NOT EXISTS in_ioc_published (
  value TEXT PRIMARY KEY, type TEXT NOT NULL, source TEXT NOT NULL, first_seen TEXT, published_at REAL NOT NULL,
  event_id TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS in_ioc_watermark (source TEXT PRIMARY KEY, ts TEXT NOT NULL);
"""


class IntelRepo:
    def __init__(self, oltp: Oltp):
        self.oltp = oltp
        oltp.migrate(DDL)

    # ---- items
    def has_item(self, item_id: str) -> bool:
        return self.oltp.con().execute("SELECT 1 FROM in_item WHERE id = ?", (item_id,)).fetchone() is not None

    def add_items(self, items: list[dict[str, Any]], run_id: str, con: Any) -> int:
        n = 0
        for it in items:
            cur = con.execute("INSERT OR IGNORE INTO in_item VALUES (?,?,?,?,?,?,?,?,?)",
                              (it["id"], it["source"], it["kind"], it.get("published"), it.get("title") or "",
                               it.get("url"), json.dumps(it, default=str), run_id, time.time()))
            n += cur.rowcount
        return n

    def items(self) -> list[dict[str, Any]]:
        return [json.loads(r["body"]) | {"ingested": True, "run_id": r["run_id"]}
                for r in self.oltp.con().execute("SELECT body, run_id FROM in_item ORDER BY published DESC").fetchall()]

    def version(self) -> tuple[int, float]:
        r = self.oltp.con().execute("SELECT count(*) AS n, coalesce(max(ingested_at), 0) AS t FROM in_item").fetchone()
        return int(r["n"]), float(r["t"])

    def add_run(self, *, feed: str, mode: str, sha256: str | None, n_parsed: int, n_new: int, n_dup: int, actor: str,
                error: str | None, con: Any) -> str:
        rid = "FR-" + uuid.uuid4().hex[:12]
        con.execute("INSERT INTO in_feed_run VALUES (?,?,?,?,?,?,?,?,?,?)",
                    (rid, feed, time.time(), mode, sha256, n_parsed, n_new, n_dup, actor, error))
        return rid

    def runs(self, limit: int = 50) -> list[dict[str, Any]]:
        return [dict(r) for r in self.oltp.con().execute("SELECT * FROM in_feed_run ORDER BY ts DESC LIMIT ?", (limit,))]

    def feed_state(self, feed: str) -> dict[str, Any] | None:
        r = self.oltp.con().execute("SELECT * FROM in_feed_state WHERE feed = ?", (feed,)).fetchone()
        return dict(r) if r else None

    def set_feed_state(self, feed: str, etag: str | None, last_modified: str | None) -> None:
        self.oltp.con().execute("INSERT INTO in_feed_state VALUES (?,?,?,?) ON CONFLICT(feed) DO UPDATE SET "
                                "etag=excluded.etag, last_modified=excluded.last_modified, last_fetch=excluded.last_fetch",
                                (feed, etag, last_modified, time.time()))

    # ---- IOCs
    def ioc_seen(self, value: str) -> bool:
        return self.oltp.con().execute("SELECT 1 FROM in_ioc_published WHERE value = ?", (value,)).fetchone() is not None

    def mark_ioc(self, ioc: dict[str, Any], event_id: str, con: Any) -> None:
        con.execute("INSERT OR IGNORE INTO in_ioc_published VALUES (?,?,?,?,?,?)",
                    (ioc["value"], ioc["type"], ioc["source"], ioc.get("first_seen"), time.time(), event_id))

    def watermark(self, source: str) -> str | None:
        r = self.oltp.con().execute("SELECT ts FROM in_ioc_watermark WHERE source = ?", (source,)).fetchone()
        return r["ts"] if r else None

    def set_watermark(self, source: str, ts: str, con: Any) -> None:
        con.execute("INSERT INTO in_ioc_watermark VALUES (?,?) ON CONFLICT(source) DO UPDATE SET ts=excluded.ts",
                    (source, ts))

    def published_iocs(self, limit: int) -> list[dict[str, Any]]:
        return [dict(r) for r in self.oltp.con().execute(
            "SELECT * FROM in_ioc_published ORDER BY published_at DESC LIMIT ?", (limit,))]
