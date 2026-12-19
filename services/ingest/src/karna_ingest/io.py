"""ingest I/O adapters: store sink (batched appends through the store service), latest-state store (Redis HSET or
memory), the verification worker thread and the MQTT (Mosquitto TLS 8883) subscriber.

Transport selection (`KARNA_INGEST_TRANSPORT`): `mqtt` subscribes to Mosquitto; `http` accepts signed envelopes
from the simulator on `POST /ingest/internal/telemetry` (service token); `inproc` is used when the simulator and
ingest run in one process (tests). All three feed the same `Pipeline.process`, so the HMAC/replay/quarantine
checks are identical whichever transport delivered the bytes.
"""
from __future__ import annotations

import queue
import ssl
import threading
import time
from collections import deque
from pathlib import Path
from typing import Any, Callable

import structlog

log = structlog.get_logger("ingest")


class MemorySink:
    def __init__(self):
        self.rows: list[dict[str, Any]] = []
        self.batches = 0

    def put(self, rows: list[dict[str, Any]]) -> None:
        self.rows.extend(rows)
        self.batches += 1


class CountingSink:
    """Load-test sink: counts rows only (measures the verification path, not the store's disk)."""

    def __init__(self):
        self.rows = 0
        self.batches = 0

    def put(self, rows: list[dict[str, Any]]) -> None:
        self.rows += len(rows)
        self.batches += 1


class StoreSink:
    """Background appends to `POST {store}/store/append/telemetry` with a service token (ingest → store).

    Never blocks the verification path: batches go to a bounded queue; when the store is down the newest
    `max_pending` batches are kept and older ones are dropped (counted in stats)."""

    def __init__(self, store_url: str = "http://127.0.0.1:8016", table: str = "telemetry", max_pending: int = 512,
                 post: Callable[[str, dict, dict], int] | None = None):
        self.url = f"{store_url.rstrip('/')}/store/append/{table}"
        self.q: queue.Queue = queue.Queue(maxsize=max_pending)
        self.sent_rows = self.dropped_rows = self.errors = 0
        self.last_error: str | None = None
        self._post = post
        self._tok: tuple[float, dict] | None = None
        self._stop = threading.Event()
        self._t = threading.Thread(target=self._run, name="ingest-store-sink", daemon=True)
        self._t.start()

    def put(self, rows: list[dict[str, Any]]) -> None:
        for i in range(0, len(rows), 100_000):
            chunk = rows[i:i + 100_000]
            try:
                self.q.put_nowait(chunk)
            except queue.Full:
                try:
                    old = self.q.get_nowait()
                    self.dropped_rows += len(old)
                except queue.Empty:
                    pass
                self.q.put_nowait(chunk)

    def _headers(self) -> dict:
        from karna_common.service_auth import service_headers
        if self._tok is None or time.time() - self._tok[0] > 200:
            self._tok = (time.time(), service_headers("ingest", "store"))
        return self._tok[1]

    def _send(self, rows: list[dict[str, Any]]) -> int:
        if self._post is not None:
            return self._post(self.url, {"rows": rows}, self._headers())
        import httpx
        if not hasattr(self, "_client"):
            self._client = httpx.Client(timeout=30)
        return self._client.post(self.url, json={"rows": rows}, headers=self._headers()).status_code

    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                rows = self.q.get(timeout=0.5)
            except queue.Empty:
                continue
            for attempt in range(3):
                try:
                    code = self._send(rows)
                    if code == 200:
                        self.sent_rows += len(rows)
                        break
                    self.last_error = f"http {code}"
                    if code in (401, 403, 422):
                        self.errors += 1
                        self.dropped_rows += len(rows)
                        break
                except Exception as e:
                    self.last_error = type(e).__name__
                time.sleep(0.5 * (attempt + 1))
            else:
                self.errors += 1
                self.dropped_rows += len(rows)

    def stats(self) -> dict[str, Any]:
        return {"pending_batches": self.q.qsize(), "sent_rows": self.sent_rows, "dropped_rows": self.dropped_rows,
                "errors": self.errors, "last_error": self.last_error}

    def close(self) -> None:
        self._stop.set()


class LatestStore:
    """Latest values per device: Redis `HSET dev:{id}` when Memurai/Redis is up, otherwise memory."""

    def __init__(self, redis_client=None):
        self.r = redis_client
        self.mem: dict[str, tuple[float, dict]] = {}
        self.q: queue.Queue = queue.Queue(maxsize=64)
        if self.r is not None:
            threading.Thread(target=self._run, name="ingest-latest", daemon=True).start()

    @property
    def backend(self) -> str:
        return "redis" if self.r is not None else "memory"

    def update(self, dirty: dict[str, tuple[float, dict]]) -> None:
        self.mem.update(dirty)
        if self.r is not None:
            try:
                self.q.put_nowait(dirty)
            except queue.Full:
                pass

    def _run(self) -> None:
        while True:
            dirty = self.q.get()
            try:
                p = self.r.pipeline(transaction=False)
                for dev, (ts, metrics) in dirty.items():
                    p.hset(f"dev:{dev}", mapping={"ts": ts, **metrics})
                    p.expire(f"dev:{dev}", 3600)
                p.execute()
            except Exception as e:
                log.warning("latest_redis_failed", error=str(e))

    def get(self, device_id: str) -> tuple[float, dict] | None:
        return self.mem.get(device_id)


class Worker:
    """Single verification thread: drains submitted (topic, payload) messages in batches into the pipeline."""

    def __init__(self, process: Callable[[list], Any], batch: int = 2000, idle_tick: Callable[[], Any] | None = None):
        self.process, self.batch, self.idle_tick = process, batch, idle_tick
        self.inbox: deque = deque()
        self._ev = threading.Event()
        self._stop = threading.Event()
        self.dropped = 0
        self.max_inbox = 500_000
        self._t = threading.Thread(target=self._run, name="ingest-verify", daemon=True)
        self._t.start()

    def submit(self, msgs: list[tuple[str, bytes]]) -> None:
        if len(self.inbox) > self.max_inbox:
            self.dropped += len(msgs)
            return
        self.inbox.extend(msgs)
        self._ev.set()

    def submit_one(self, topic: str, payload: bytes) -> None:
        if len(self.inbox) > self.max_inbox:
            self.dropped += 1
            return
        self.inbox.append((topic, payload))
        self._ev.set()

    def _run(self) -> None:
        last_tick = time.monotonic()
        while not self._stop.is_set():
            self._ev.wait(0.1)
            self._ev.clear()
            while self.inbox:
                n = min(self.batch, len(self.inbox))
                chunk = [self.inbox.popleft() for _ in range(n)]
                try:
                    self.process(chunk)
                except Exception as e:  # never let the verifier die
                    log.error("verify_batch_failed", error=str(e))
            if self.idle_tick and time.monotonic() - last_tick >= 1.0:
                last_tick = time.monotonic()
                try:
                    self.idle_tick()
                except Exception as e:
                    log.error("agg_tick_failed", error=str(e))

    def drain(self, timeout: float = 10.0) -> None:
        t0 = time.monotonic()
        while self.inbox and time.monotonic() - t0 < timeout:
            time.sleep(0.01)
        time.sleep(0.02)

    def close(self) -> None:
        self._stop.set()


def mqtt_credentials(user: str, keys_dir: Path, root: Path) -> str | None:
    """The broker password for `user` from store/mosquitto/credentials.json (AES-GCM, scripts/mqtt_users.py)."""
    import json
    from karna_security.fieldcrypto import FieldCrypto
    p = keys_dir / "mqtt" / "credentials.json"
    if not p.exists():
        p = root / "store" / "mosquitto" / "credentials.json"
    if not p.exists():
        return None
    data = json.loads(p.read_text())
    if user not in data:
        return None
    return FieldCrypto.from_dir(keys_dir).decrypt(data[user], f"mqtt:{user}")


def tls_context(root: Path) -> ssl.SSLContext:
    ctx = ssl.create_default_context(cafile=str(root / "store" / "certs" / "ca" / "rootCA.pem"))
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


class MqttSubscriber:
    """paho-mqtt client (own network thread) on Mosquitto TLS 8883, shared subscription for 2–4 workers."""

    TOPIC = "$share/ingest/karna/+/+/+/+"

    def __init__(self, submit: Callable[[str, bytes], None], *, user: str, password: str, root: Path,
                 host: str = "127.0.0.1", port: int = 8883, tls: bool = True, client_id: str | None = None):
        import paho.mqtt.client as mqtt
        self.connected = False
        self.received = 0
        c = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id=client_id or f"ingest-{id(self):x}",
                        protocol=mqtt.MQTTv5)
        c.username_pw_set(user, password)
        if tls:
            c.tls_set_context(tls_context(root))
        c.max_inflight_messages_set(1000)

        def on_connect(cl, _ud, _flags, rc, _props=None):
            self.connected = not rc.is_failure
            if self.connected:
                cl.subscribe(self.TOPIC, qos=0)
            log.info("mqtt_connected", rc=str(rc))

        def on_disconnect(*_a, **_k):
            self.connected = False

        def on_message(_cl, _ud, msg):
            self.received += 1
            submit(msg.topic, msg.payload)

        c.on_connect, c.on_disconnect, c.on_message = on_connect, on_disconnect, on_message
        self.client = c
        self.host, self.port = host, port

    def start(self) -> None:
        self.client.connect_async(self.host, self.port, keepalive=30)
        self.client.loop_start()

    def stop(self) -> None:
        try:
            self.client.loop_stop()
            self.client.disconnect()
        except Exception:
            pass
