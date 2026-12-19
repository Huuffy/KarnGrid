"""Event bus with a transactional SQLite outbox (03 conventions; L1 `outbox`).

- `publish()` writes the envelope to the outbox in the caller's SQLite (optionally inside its transaction).
- The relay forwards unsent rows to NATS JetStream (subject → stream from `karna_contracts.events.STREAMS`)
  and marks them sent. When NATS is unreachable rows stay queued (at-least-once; consumers dedupe on id).
- `subscribe()` creates a durable JetStream consumer; handlers are made idempotent via `processed_event`.
- `MemoryBus` gives the same API in-process for unit tests and single-process runs (no broker).
"""
from __future__ import annotations

import asyncio
import json
import sqlite3
import time
from collections import defaultdict
from typing import Any, Awaitable, Callable

import structlog

from karna_contracts.events import STREAMS, Envelope, stream_for

from .oltp import Oltp

log = structlog.get_logger("bus")
Handler = Callable[[Envelope], Awaitable[None] | None]

# High-volume, keep-latest state subjects: published straight to NATS from a bounded in-memory queue (oldest dropped
# on overflow), never through the SQLite outbox. Everything else is a durable event and goes through the outbox.
VOLATILE_PREFIXES = ("tel.state.", "tel.agg.")
VOLATILE_QUEUE_MAX = 50_000
OUTBOX_KEEP_SENT_S = 3600

DDL = """
CREATE TABLE IF NOT EXISTS outbox (
  id TEXT PRIMARY KEY, subject TEXT NOT NULL, source TEXT NOT NULL, payload TEXT NOT NULL,
  created_at REAL NOT NULL, sent_at REAL, attempts INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS outbox_unsent ON outbox(sent_at) WHERE sent_at IS NULL;
CREATE TABLE IF NOT EXISTS processed_event (consumer TEXT NOT NULL, event_id TEXT NOT NULL, at REAL NOT NULL,
  PRIMARY KEY (consumer, event_id));
"""


def _match(pattern: str, subject: str) -> bool:
    p, s = pattern.split("."), subject.split(".")
    for i, tok in enumerate(p):
        if tok == ">":
            return len(s) > i
        if i >= len(s) or (tok != "*" and tok != s[i]):
            return False
    return len(p) == len(s)


class Bus:
    def __init__(self, oltp: Oltp, source: str, nats_url: str = "nats://127.0.0.1:4222"):
        self.oltp, self.source, self.url = oltp, source, nats_url
        oltp.migrate(DDL)
        self._nc = None
        self._js = None
        self._local: dict[str, list[Handler]] = defaultdict(list)
        self._pending: list[tuple[str, str, Handler]] = []   # subscriptions waiting for NATS
        from collections import deque as _dq
        self._volatile: "_dq[Envelope]" = _dq(maxlen=VOLATILE_QUEUE_MAX)
        self.volatile_dropped = 0
        self._last_prune = 0.0

    # ---------- publish ----------
    def publish(self, subject: str, data: dict[str, Any], *, region: str | None = None, sldc_code: str | None = None,
                con: sqlite3.Connection | None = None) -> Envelope:
        stream_for(subject)  # validate
        env = Envelope(subject=subject, source=self.source, region=region, sldc_code=sldc_code, data=data)
        if subject.startswith(VOLATILE_PREFIXES):
            if len(self._volatile) == self._volatile.maxlen:
                self.volatile_dropped += 1
            self._volatile.append(env)
            return env
        c = con or self.oltp.con()
        c.execute("INSERT INTO outbox (id, subject, source, payload, created_at) VALUES (?,?,?,?,?)",
                  (env.id, subject, self.source, env.model_dump_json(), time.time()))
        return env

    # ---------- NATS ----------
    async def connect(self) -> bool:
        if self._js is not None:
            return True
        if time.monotonic() < getattr(self, "_retry_at", 0):
            return False
        try:
            import nats
            self._nc = await asyncio.wait_for(
                nats.connect(self.url, name=f"karna-{self.source}", connect_timeout=2, max_reconnect_attempts=-1, allow_reconnect=True,
                             reconnect_time_wait=2), timeout=3)
            self._js = self._nc.jetstream()
            for name, subjects in STREAMS.items():
                # live telemetry is never replayed (volatile, core subscriptions; history lives in the store's
                # Parquet partitions), so its stream only keeps a short window for debugging
                age = 600 if name == "TELEMETRY" else 7 * 86400
                try:
                    await self._js.add_stream(name=name, subjects=subjects, max_age=age)
                except Exception:
                    pass  # exists: limits are managed by scripts/nats_streams.py
            return True
        except Exception as e:
            log.warning("nats_unavailable", error=str(e) or type(e).__name__)
            self._nc = self._js = None
            self._retry_at = time.monotonic() + 10
            return False

    async def flush_volatile(self, batch: int = 5000) -> int:
        if not self._volatile or not await self.connect():
            return 0
        n = 0
        while self._volatile and n < batch:
            env = self._volatile.popleft()
            try:
                await self._nc.publish(env.subject, env.model_dump_json().encode())  # core NATS: fire and forget
                n += 1
            except Exception as e:
                log.warning("volatile_publish_failed", error=str(e))
                break
        return n

    def prune_outbox(self) -> int:
        """Delete delivered outbox rows older than OUTBOX_KEEP_SENT_S (the outbox is a queue, not an archive)."""
        r = self.oltp.con().execute("DELETE FROM outbox WHERE sent_at IS NOT NULL AND sent_at < ?",
                                    (time.time() - OUTBOX_KEEP_SENT_S,))
        return r.rowcount

    async def relay_once(self, batch: int = 500) -> int:
        """Forward unsent outbox rows. Returns rows sent."""
        rows = self.oltp.con().execute("SELECT id, subject, payload FROM outbox WHERE sent_at IS NULL "
                                       "ORDER BY created_at LIMIT ?", (batch,)).fetchall()
        if not rows:
            return 0
        if not await self.connect():
            return 0
        # publish the batch concurrently (JetStream de-duplicates on Nats-Msg-Id) and mark it in ONE transaction:
        # a backlog of tens of thousands of rows must drain in seconds without starving the service's event loop
        res = await asyncio.gather(*(self._js.publish(r["subject"], r["payload"].encode(), headers={"Nats-Msg-Id": r["id"]})
                                     for r in rows), return_exceptions=True)
        ok = [r["id"] for r, x in zip(rows, res) if not isinstance(x, BaseException)]
        bad = [(r["id"], x) for r, x in zip(rows, res) if isinstance(x, BaseException)]
        now = time.time()
        with self.oltp.tx() as c:
            c.executemany("UPDATE outbox SET sent_at=?, attempts=attempts+1 WHERE id=?", [(now, i) for i in ok])
            c.executemany("UPDATE outbox SET attempts=attempts+1 WHERE id=?", [(i,) for i, _ in bad])
        if bad:
            log.warning("relay_failed", failed=len(bad), error=str(bad[0][1]))
        return len(ok)

    async def relay_forever(self, interval_s: float = 0.25) -> None:
        while True:
            try:
                if self._pending and await self.connect():
                    pending, self._pending = self._pending, []
                    for pat, dur, h in pending:
                        if not await self.subscribe(pat, dur, h):
                            self._pending.append((pat, dur, h))
                n = await self.relay_once()
                await self.flush_volatile()
                if time.monotonic() - self._last_prune > 60:
                    self._last_prune = time.monotonic()
                    self.prune_outbox()
            except Exception as e:  # never let the relay die
                log.error("relay_loop", error=str(e))
                n = 0
            await asyncio.sleep(0 if n == 500 else interval_s)

    async def subscribe(self, pattern: str, durable: str, handler: Handler) -> bool:
        """Durable JetStream subscription. If NATS is down it is queued and retried by relay_forever()."""
        if not await self.connect():
            if (pattern, durable, handler) not in self._pending:
                self._pending.append((pattern, durable, handler))
            return False
        consumer = f"{self.source}:{durable}"
        if pattern.startswith(VOLATILE_PREFIXES):
            # live telemetry: a plain core subscription (no durable consumer, no backlog replay, no per-message dedupe
            # write). Replaying hours of old readings after a restart would make every device look stale at once.
            async def vcb(msg) -> None:
                try:
                    r = handler(Envelope.model_validate_json(msg.data))
                    if asyncio.iscoroutine(r):
                        await r
                except Exception as e:
                    log.warning("volatile_handler_failed", subject=msg.subject, error=str(e)[:200])

            await self._nc.subscribe(pattern, cb=vcb, pending_msgs_limit=200_000)
            return True

        async def cb(msg) -> None:
            env = Envelope.model_validate_json(msg.data)
            if self.seen(consumer, env.id):
                await msg.ack()
                return
            r = handler(env)
            if asyncio.iscoroutine(r):
                await r
            self.mark(consumer, env.id)
            await msg.ack()

        try:
            await self._js.subscribe(pattern, durable=durable.replace(".", "_").replace(">", "all").replace("*", "any"),
                                     cb=cb, manual_ack=True)
        except Exception as e:  # JetStream busy at start-up: queue it; relay_forever() retries
            log.warning("subscribe_deferred", pattern=pattern, error=str(e) or type(e).__name__)
            if (pattern, durable, handler) not in self._pending:
                self._pending.append((pattern, durable, handler))
            return False
        return True

    # ---------- idempotency ----------
    def seen(self, consumer: str, event_id: str) -> bool:
        return self.oltp.con().execute("SELECT 1 FROM processed_event WHERE consumer=? AND event_id=?",
                                       (consumer, event_id)).fetchone() is not None

    def mark(self, consumer: str, event_id: str) -> None:
        self.oltp.con().execute("INSERT OR IGNORE INTO processed_event VALUES (?,?,?)", (consumer, event_id, time.time()))

    async def close(self) -> None:
        if self._nc is not None:
            await self._nc.drain()


class MemoryBus:
    """In-process bus with the same publish/subscribe surface (tests, single-process demos)."""

    def __init__(self, source: str = "test"):
        self.source = source
        self.handlers: list[tuple[str, Handler]] = []
        self.published: list[Envelope] = []

    def publish(self, subject: str, data: dict[str, Any], *, region: str | None = None, sldc_code: str | None = None,
                con: Any = None) -> Envelope:
        stream_for(subject)
        env = Envelope(subject=subject, source=self.source, region=region, sldc_code=sldc_code, data=data)
        self.published.append(env)
        return env

    async def subscribe(self, pattern: str, durable: str, handler: Handler) -> bool:
        self.handlers.append((pattern, handler))
        return True

    async def deliver(self) -> int:
        """Deliver everything published so far to matching handlers (FIFO), including events they publish."""
        n = 0
        while self.published:
            env = self.published.pop(0)
            for pat, h in list(self.handlers):
                if _match(pat, env.subject):
                    r = h(env)
                    if asyncio.iscoroutine(r):
                        await r
                    n += 1
        return n

    async def relay_forever(self, interval_s: float = 0.25) -> None:
        while True:
            await self.deliver()
            await asyncio.sleep(interval_s)


def payload(env: Envelope) -> dict[str, Any]:
    return env.data if isinstance(env.data, dict) else json.loads(env.data)
