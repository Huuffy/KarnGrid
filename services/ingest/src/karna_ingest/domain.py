"""ingest pipeline: topic binding → quarantine gate → HMAC → clock skew → nonce (batched SET NX) →
seq → buffered store append + latest state + coalesced bus events. Pure logic with an injected clock.

Rejection reasons: schema, unknown_device, topic_mismatch, quarantined, no_key, bad_sig, stale_ts, replay_nonce, seq.
Five counted failures for one device inside 60 s quarantine it (auto, audited, `device.quarantined` +
`sec.event.quarantine`). Every reject is a `sec.event.<reason>` (capped per device per minute so a flood cannot
drown the bus; the rest are counted in /ingest/stats).
"""
from __future__ import annotations

import hashlib
import hmac
import threading
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Iterable, Protocol

import orjson

from karna_security.chain import canonical
from karna_security.telemetry import MAX_SKEW_S, NONCE_TTL_S

from .repo import KeyTable, QuarantineTable

COUNTED = {"schema", "topic_mismatch", "bad_sig", "stale_ts", "replay_nonce", "seq", "no_key"}
from karna_common.settings import load_toml as _lt
SEC_EVENT_CAP_PER_MIN = _lt("policy")["ingest"]["sec_event_cap_per_min"]


def topic_tokens(region: str | None, area: str | None) -> tuple[str, str]:
    """Topic/subject tokens: control-centre devices have no SLDC (RLDC) or no region (NLDC)."""
    return (region or "IN", area or (f"RLDC_{region}" if region else "NLDC"))


@dataclass(frozen=True)
class DeviceInfo:
    device_id: str
    region: str | None
    sldc_code: str | None
    cls: str

    @property
    def topic(self) -> str:
        r, a = topic_tokens(self.region, self.sldc_code)
        return f"karna/{r}/{a}/{self.cls}/{self.device_id}"


class DeviceRegistry:
    """Live fleet identity: device → (region, area, class). Loaded from `fleet__device` (live = true)."""

    def __init__(self, devices: Iterable[DeviceInfo] = ()):
        self._d: dict[str, DeviceInfo] = {d.device_id: d for d in devices}

    @classmethod
    def from_lake(cls, lake) -> "DeviceRegistry":
        from karna_common.lake import Query
        from karna_contracts import Scope
        rows = lake.scoped("fleet__device", Scope(level="national", code="IN"),
                           Query(columns=["device_id", "region", "sldc_code", "class"], where="live",
                                 order_by="device_id", limit=None))
        return cls(DeviceInfo(r["device_id"], r["region"], r["sldc_code"], r["class"]) for r in rows)

    def add(self, d: DeviceInfo) -> None:
        self._d[d.device_id] = d

    def get(self, device_id: str) -> DeviceInfo | None:
        return self._d.get(device_id)

    def __len__(self) -> int:
        return len(self._d)

    def __iter__(self):
        return iter(self._d.values())

    def ids(self) -> list[str]:
        return list(self._d)


class BatchNonceStore(Protocol):
    def add_many_if_absent(self, keys: list[str], ttl_s: int) -> list[bool]: ...


class MemoryNonces:
    """In-process fallback for Redis SET NX EX (single ingest process). Expired nonces are pruned at most once per
    10 s (karna_security's MemoryNonceStore rebuilds its dict on every add above 50k entries, which is O(n) per
    message at fleet rates — see the lib note in docs/handoff/sim_ingest_decoy.md)."""

    def __init__(self, clock=time.monotonic):
        self._seen: dict[str, float] = {}
        self._clock = clock
        self._next_prune = 0.0

    def add_many_if_absent(self, keys: list[str], ttl_s: int) -> list[bool]:
        now = self._clock()
        seen = self._seen
        if now >= self._next_prune:
            self._seen = seen = {k: t for k, t in seen.items() if t > now}
            self._next_prune = now + 10
        out = []
        for k in keys:
            exp = seen.get(k)
            if exp is not None and exp > now:
                out.append(False)
            else:
                seen[k] = now + ttl_s
                out.append(True)
        return out


class RedisNonces:
    """Redis/Memurai `SET key 1 NX EX ttl`, one pipelined round trip per batch (multi-worker safe)."""

    def __init__(self, client):
        self.r = client

    def add_many_if_absent(self, keys: list[str], ttl_s: int) -> list[bool]:
        if not keys:
            return []
        p = self.r.pipeline(transaction=False)
        for k in keys:
            p.set(k, b"1", nx=True, ex=ttl_s)
        return [bool(x) for x in p.execute()]


def redis_client(url: str = "redis://127.0.0.1:6379/0"):
    """A connected Redis client or None (then the in-memory stores are used)."""
    try:
        import redis
        c = redis.Redis.from_url(url, socket_connect_timeout=0.5, socket_timeout=2)
        c.ping()
        return c
    except Exception:
        return None


class Sink(Protocol):
    def put(self, rows: list[dict[str, Any]]) -> None: ...


class Publisher(Protocol):
    def publish(self, subject: str, data: dict[str, Any], *, region: str | None = None,
                sldc_code: str | None = None, con: Any = None) -> Any: ...


@dataclass
class Stats:
    started: float
    accepted: int = 0
    received: int = 0
    rejects: dict[str, int] = field(default_factory=lambda: defaultdict(int))
    rows_buffered: int = 0
    rows_flushed: int = 0
    flushes: int = 0
    lag_ms_sum: float = 0.0
    lag_n: int = 0
    sec_events: int = 0
    sec_events_suppressed: int = 0
    window: deque = field(default_factory=lambda: deque(maxlen=64))   # (t, accepted) samples

    def rate(self, now: float) -> float:
        w = [s for s in self.window if s[0] >= now - 5.0]
        if len(w) < 2 or w[-1][0] == w[0][0]:
            return 0.0
        return (w[-1][1] - w[0][1]) / (w[-1][0] - w[0][0])


class Pipeline:
    def __init__(self, registry: DeviceRegistry, keys: KeyTable, quarantine: QuarantineTable, bus: Publisher,
                 sink: Sink, *, nonces: BatchNonceStore | None = None, audit=None, clock: Callable[[], float] = time.time,
                 quarantine_failures: int = 5, quarantine_window_s: float = 60.0, flush_rows: int = 5000,
                 flush_interval_s: float = 0.25, state_coalesce_s: float = 5.0, tx: Callable | None = None,
                 latest_hook: Callable[[dict[str, tuple[float, dict]]], None] | None = None):
        self.registry, self.keys, self.quarantine, self.bus, self.sink = registry, keys, quarantine, bus, sink
        self.nonces = nonces or MemoryNonces()
        self.audit, self.clock = audit, clock
        self.q_n, self.q_win = quarantine_failures, quarantine_window_s
        self.flush_rows, self.flush_interval = flush_rows, flush_interval_s
        self.state_every = state_coalesce_s
        self.tx = tx                       # context manager factory for one outbox transaction per batch
        self.latest_hook = latest_hook
        self.last_seq: dict[str, int] = {}
        self.failures: dict[str, deque] = defaultdict(lambda: deque(maxlen=32))
        self.sec_budget: dict[str, deque] = defaultdict(lambda: deque(maxlen=SEC_EVENT_CAP_PER_MIN))
        self.latest: dict[str, tuple[float, dict]] = {}
        self._dirty_latest: dict[str, tuple[float, dict]] = {}
        self.state_pub: dict[str, float] = {}
        self.agg: dict[tuple[str, str], dict[str, Any]] = {}
        self.buf: list[dict[str, Any]] = []
        self.last_flush = clock()
        self.stats = Stats(started=clock())
        self._lock = threading.Lock()

    # ------------------------------------------------------------------ verification
    def process(self, msgs: list[tuple[str, bytes | str]]) -> dict[str, int]:
        """Verify and absorb one batch of (topic, payload). Returns per-outcome counts for this batch."""
        with self._lock:
            return self._process(msgs)

    def _process(self, msgs: list[tuple[str, bytes | str]]) -> dict[str, int]:
        now = self.clock()
        out: dict[str, int] = defaultdict(int)
        events: list[tuple] = []
        pending: list[tuple[DeviceInfo, dict, str]] = []
        self.stats.received += len(msgs)
        for topic, payload in msgs:
            try:
                env = orjson.loads(payload)
                dev_id = env["device_id"]
                body = {"v": env["v"], "device_id": dev_id, "ts": env["ts"], "seq": env["seq"],
                        "nonce": env["nonce"], "metrics": env["metrics"]}
                sig = env["sig"]
                ts = float(body["ts"])
                if not isinstance(body["metrics"], dict) or not isinstance(body["seq"], int):
                    raise TypeError
            except Exception:
                dev = self._dev_from_topic(topic)
                self._reject(out, events, dev, "schema", now, topic=topic)
                continue
            dev = self.registry.get(dev_id)
            if dev is None:
                self._reject(out, events, None, "unknown_device", now, topic=topic, claimed=str(dev_id)[:64])
                continue
            if topic != dev.topic:
                # count against the publisher the broker ACL authenticated (the topic owner), never the claimed id
                self._reject(out, events, self._dev_from_topic(topic), "topic_mismatch", now, topic=topic,
                             claimed=dev.device_id)
                continue
            if self.quarantine.blocks_telemetry(dev.device_id):
                out["quarantined"] += 1
                self.stats.rejects["quarantined"] += 1
                continue
            key = self.keys.key(dev.device_id)
            if key is None:
                self._reject(out, events, dev, "no_key", now)
                continue
            if not isinstance(sig, str) or not hmac.compare_digest(
                    sig, hmac.new(key, canonical(body), hashlib.sha256).hexdigest()):
                self._reject(out, events, dev, "bad_sig", now)
                continue
            if abs(now - ts) > MAX_SKEW_S:
                self._reject(out, events, dev, "stale_ts", now, skew_s=round(now - ts, 1))
                continue
            pending.append((dev, body, f"nonce:{dev.device_id}:{body['nonce']}"))
        fresh = self.nonces.add_many_if_absent([p[2] for p in pending], NONCE_TTL_S) if pending else []
        for (dev, body, _), ok in zip(pending, fresh):
            if not ok:
                self._reject(out, events, dev, "replay_nonce", now)
                continue
            if body["seq"] <= self.last_seq.get(dev.device_id, -1):
                self._reject(out, events, dev, "seq", now, seq=body["seq"], last=self.last_seq.get(dev.device_id))
                continue
            self.last_seq[dev.device_id] = body["seq"]
            self._accept(dev, body, now, events)
            out["accepted"] += 1
        self.stats.accepted += out["accepted"]
        self.stats.window.append((now, self.stats.accepted))
        self._emit(events)
        if len(self.buf) >= self.flush_rows or now - self.last_flush >= self.flush_interval:
            self._flush(now)
        return {k: v for k, v in out.items() if v}

    def _dev_from_topic(self, topic: str) -> DeviceInfo | None:
        parts = topic.split("/")
        return self.registry.get(parts[4]) if len(parts) == 5 else None

    def _accept(self, dev: DeviceInfo, body: dict, now: float, events: list) -> None:
        ts = float(body["ts"])
        self.stats.lag_ms_sum += max(0.0, now - ts) * 1000
        self.stats.lag_n += 1
        metrics: dict[str, float] = {}
        for k, v in body["metrics"].items():
            if isinstance(v, bool):
                v = float(v)
            if isinstance(v, (int, float)):
                metrics[k] = float(v)
                self.buf.append({"ts": ts, "device_id": dev.device_id, "region": dev.region,
                                 "sldc_code": dev.sldc_code, "class": dev.cls, "metric": k, "value": float(v),
                                 "quality": 1})
        self.latest[dev.device_id] = (ts, metrics)
        self._dirty_latest[dev.device_id] = (ts, metrics)
        a = self.agg.get((dev.region, dev.sldc_code))
        if a is None:
            a = self.agg[(dev.region, dev.sldc_code)] = {"msgs": 0, "devices": set(), "sum": defaultdict(float),
                                                         "n": defaultdict(int), "classes": defaultdict(int)}
        a["msgs"] += 1
        a["devices"].add(dev.device_id)
        a["classes"][dev.cls] += 1
        for k, v in metrics.items():
            a["sum"][k] += v
            a["n"][k] += 1
        if now - self.state_pub.get(dev.device_id, -1e18) >= self.state_every:
            self.state_pub[dev.device_id] = now
            events.append(("tel.state." + dev.device_id,
                           {"device_id": dev.device_id, "ts": _iso(ts), "metrics": metrics, "rag": "grey"},
                           dev.region, dev.sldc_code))

    def _reject(self, out, events, dev: DeviceInfo | None, reason: str, now: float, **details) -> None:
        out[reason] += 1
        self.stats.rejects[reason] += 1
        dev_id = dev.device_id if dev else None
        budget_key = dev_id or f"topic:{details.get('topic', '?')}"
        b = self.sec_budget[budget_key]
        if len(b) == b.maxlen and now - b[0] < 60:
            self.stats.sec_events_suppressed += 1
        else:
            b.append(now)
            events.append((f"sec.event.{reason}", {"device_id": dev_id, "ts": _iso(now), "kind": reason,
                                                   "details": {**details, "source": "ingest"}},
                           dev.region if dev else None, dev.sldc_code if dev else None))
            self.stats.sec_events += 1
        if dev is None or reason not in COUNTED:
            return
        f = self.failures[dev.device_id]
        f.append((now, reason))
        recent = [r for t, r in f if t >= now - self.q_win]
        if len(recent) >= self.q_n and dev.device_id not in self.quarantine:
            self._quarantine(dev, recent, now, events, actor="ingest:auto", reason="auth_failures")

    def _quarantine(self, dev: DeviceInfo, failures: list[str], now: float, events: list, *, actor: str,
                    reason: str) -> None:
        if not self.quarantine.add(dev.device_id, reason, actor, failures):
            return
        data = {"device_id": dev.device_id, "ts": _iso(now), "kind": "quarantine",
                "details": {"reason": reason, "failures": failures[-self.q_n:], "actor": actor, "source": "ingest"}}
        events.append(("sec.event.quarantine", data, dev.region, dev.sldc_code))
        events.append(("device.quarantined", {"device_id": dev.device_id, "reason": reason, "actor": actor,
                                              "ts": _iso(now), "failures": failures[-self.q_n:]},
                       dev.region, dev.sldc_code))
        if self.audit is not None:
            self.audit.append(actor, "device.quarantine", target=dev.device_id,
                              detail={"reason": reason, "failures": failures[-self.q_n:]})

    def quarantine_device(self, device_id: str, actor: str, reason: str) -> bool:
        dev = self.registry.get(device_id)
        if dev is None:
            return False
        with self._lock:
            events: list = []
            self._quarantine(dev, [], self.clock(), events, actor=actor, reason=reason)
            self._emit(events)
        return device_id in self.quarantine

    def release(self, device_id: str, actor: str) -> bool:
        dev = self.registry.get(device_id)
        with self._lock:
            ok = self.quarantine.remove(device_id)
            if ok:
                self.failures.pop(device_id, None)
                self.last_seq.pop(device_id, None)   # a re-enrolled device restarts its sequence
                if self.audit is not None:
                    self.audit.append(actor, "device.unquarantine", target=device_id)
                self._emit([("device.released", {"device_id": device_id, "actor": actor, "ts": _iso(self.clock())},
                             dev.region if dev else None, dev.sldc_code if dev else None)])
        return ok

    def reset_device_state(self, device_id: str) -> None:
        """After a key rotation the device restarts its sequence from 0."""
        with self._lock:
            self.last_seq.pop(device_id, None)

    # ------------------------------------------------------------------ output
    def _emit(self, events: list[tuple]) -> None:
        if not events:
            return
        if self.tx is not None:
            with self.tx() as con:
                for subj, data, region, area in events:
                    self.bus.publish(subj, data, region=region, sldc_code=area, con=con)
        else:
            for subj, data, region, area in events:
                self.bus.publish(subj, data, region=region, sldc_code=area)

    def _flush(self, now: float) -> None:
        if self.buf:
            rows, self.buf = self.buf, []
            self.sink.put(rows)
            self.stats.rows_flushed += len(rows)
            self.stats.flushes += 1
        if self._dirty_latest and self.latest_hook is not None:
            dirty, self._dirty_latest = self._dirty_latest, {}
            self.latest_hook(dirty)
        else:
            self._dirty_latest = {}
        self.last_flush = now

    def flush(self) -> None:
        with self._lock:
            self._flush(self.clock())

    def tick_agg(self) -> int:
        """Publish tel.agg.<region>.<area> for every area that reported since the last tick (call at 1 Hz)."""
        with self._lock:
            now = self.clock()
            if now - self.last_flush >= self.flush_interval:
                self._flush(now)
            agg, self.agg = self.agg, {}
            events = []
            for (region, area), a in agg.items():
                rt, at = topic_tokens(region, area)
                events.append((f"tel.agg.{rt}.{at}", {
                    "region": region, "sldc_code": area, "ts": _iso(now), "msgs": a["msgs"],
                    "devices": len(a["devices"]), "classes": dict(a["classes"]),
                    "mean": {k: round(a["sum"][k] / a["n"][k], 4) for k in a["sum"]}}, region, area))
            self._emit(events)
            return len(events)

    def snapshot(self) -> dict[str, Any]:
        now = self.clock()
        s = self.stats
        return {"received": s.received, "accepted": s.accepted, "msg_per_s": round(s.rate(now), 1),
                "rejects": dict(s.rejects), "rows_flushed": s.rows_flushed, "flushes": s.flushes,
                "rows_buffered": len(self.buf), "lag_ms_avg": round(s.lag_ms_sum / s.lag_n, 1) if s.lag_n else None,
                "sec_events": s.sec_events, "sec_events_suppressed": s.sec_events_suppressed,
                "quarantined": len(self.quarantine._set), "devices_registered": len(self.registry),
                "devices_with_keys": len(self.keys), "uptime_s": round(now - s.started, 1)}


def _iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat()
