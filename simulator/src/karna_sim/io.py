"""Simulator I/O: device keyring, telemetry transports, store appends.

Transports (`KARNA_SIM_TRANSPORT`):
- `mqtt`: Mosquitto TLS 8883. Each SLDC area connects as its field gateway `gw-<AREA>` when that broker
  user exists (ACL `karna/<region>/<area>/#`), else as the `simulator` user. Needs the users provisioned by
  `scripts/mqtt_users.py`.
- `http`: broker-less fallback across processes: signed envelopes are POSTed in batches to ingest
  `POST /ingest/internal/telemetry` (service token simulator→ingest) and verified by the same pipeline.
- `inproc`: simulator and ingest in one process (tests, load test): a direct call into ingest's submit().
- `record`: keeps everything in memory (determinism tests).
- `auto`: mqtt if a usable broker credential exists and the broker answers, else http.

Envelopes are signed per device with `karna_security.telemetry.sign` (HMAC-SHA256 over the canonical body).
"""
from __future__ import annotations

import hashlib
import queue
import socket
import threading
import time
from collections import deque
from typing import Any, Callable, Protocol

import orjson
import structlog

from karna_security.chain import canonical

log = structlog.get_logger("simulator")


def sign_fast(key: bytes, device_id: str, seq: int, metrics: dict[str, Any], ts: float, nonce: str) -> bytes:
    """Same envelope as karna_security.telemetry.sign (identical canonical body), serialised once."""
    import hmac
    metrics = {k: float(v) for k, v in metrics.items()}   # numpy scalars -> JSON numbers (canonical body)
    body = {"v": 1, "device_id": device_id, "ts": round(ts, 3), "seq": seq, "nonce": nonce, "metrics": metrics}
    body["sig"] = hmac.new(key, canonical(body), hashlib.sha256).hexdigest()
    return orjson.dumps(body)


# ---------------------------------------------------------------- keys
class KeyRing:
    """Device-side copy of each device's HMAC key (from ingest enrolment). Refreshes rotated keys."""

    def __init__(self, keys: dict[str, tuple[bytes, int]] | None = None):
        self.keys: dict[str, tuple[bytes, int]] = keys or {}
        self.last_refresh = 0.0
        self.rotations = 0

    def key(self, device_id: str) -> bytes | None:
        k = self.keys.get(device_id)
        return k[0] if k else None

    def set(self, device_id: str, key: bytes, version: int) -> bool:
        cur = self.keys.get(device_id)
        if cur is None or cur[1] < version:
            self.keys[device_id] = (key, version)
            return cur is not None
        return False

    @classmethod
    def from_keytable(cls, table) -> "KeyRing":
        return cls({r.device_id: (r.key, r.version) for r in table.export()})

    def refresh_from_keytable(self, table) -> list[str]:
        changed = [r.device_id for r in table.export() if self.set(r.device_id, r.key, r.version)]
        self.rotations += len(changed)
        return changed

    def enrol_http(self, ingest_url: str, device_ids: list[str]) -> int:
        import httpx
        from karna_common.service_auth import service_headers
        r = httpx.post(f"{ingest_url}/ingest/internal/enrol", json={"device_ids": device_ids},
                       headers=service_headers("simulator", "ingest"), timeout=60)
        r.raise_for_status()
        for dev, (khex, ver) in r.json()["keys"].items():
            self.keys[dev] = (bytes.fromhex(khex), int(ver))
        self.last_refresh = time.time()
        return len(self.keys)

    def refresh_http(self, ingest_url: str) -> list[str]:
        import httpx
        from karna_common.service_auth import service_headers
        r = httpx.get(f"{ingest_url}/ingest/internal/keys", params={"since": self.last_refresh - 5},
                      headers=service_headers("simulator", "ingest"), timeout=30)
        r.raise_for_status()
        self.last_refresh = time.time()
        changed = [dev for dev, (khex, ver, _at) in r.json()["keys"].items()
                   if self.set(dev, bytes.fromhex(khex), int(ver))]
        self.rotations += len(changed)
        return changed


# ---------------------------------------------------------------- transports
class Transport(Protocol):
    name: str

    def send(self, msgs: list[tuple[str, bytes]]) -> None: ...

    def close(self) -> None: ...


class RecordTransport:
    name = "record"

    def __init__(self, keep: int = 1_000_000):
        self.sent: deque = deque(maxlen=keep)
        self.count = 0

    def send(self, msgs: list[tuple[str, bytes]]) -> None:
        self.sent.extend(msgs)
        self.count += len(msgs)

    def close(self) -> None:
        pass


class InProcTransport:
    name = "inproc"

    def __init__(self, deliver: Callable[[list[tuple[str, bytes]]], Any]):
        self.deliver = deliver
        self.count = 0

    def send(self, msgs: list[tuple[str, bytes]]) -> None:
        self.count += len(msgs)
        self.deliver(msgs)

    def close(self) -> None:
        pass


class HttpTransport:
    """Batched POSTs to ingest from a background thread (never blocks the tick)."""
    name = "http"

    def __init__(self, ingest_url: str, batch: int = 5000, max_pending: int = 200):
        self.url = f"{ingest_url.rstrip('/')}/ingest/internal/telemetry"
        self.batch = batch
        self.q: queue.Queue = queue.Queue(maxsize=max_pending)
        self.count = self.dropped = self.errors = 0
        self.last_error: str | None = None
        self._tok: tuple[float, dict] | None = None
        self._stop = threading.Event()
        threading.Thread(target=self._run, name="sim-http-transport", daemon=True).start()

    def send(self, msgs: list[tuple[str, bytes]]) -> None:
        for i in range(0, len(msgs), self.batch):
            chunk = msgs[i:i + self.batch]
            try:
                self.q.put_nowait(chunk)
            except queue.Full:
                self.dropped += len(chunk)

    def _headers(self) -> dict:
        from karna_common.service_auth import service_headers
        if self._tok is None or time.time() - self._tok[0] > 200:
            self._tok = (time.time(), service_headers("simulator", "ingest"))
        return self._tok[1]

    def _run(self) -> None:
        import httpx
        client = httpx.Client(timeout=30)
        while not self._stop.is_set():
            try:
                chunk = self.q.get(timeout=0.5)
            except queue.Empty:
                continue
            body = {"messages": [[t, p.decode()] for t, p in chunk]}
            try:
                r = client.post(self.url, json=body, headers=self._headers())
                if r.status_code == 200:
                    self.count += len(chunk)
                else:
                    self.errors += 1
                    self.last_error = f"http {r.status_code}"
            except Exception as e:
                self.errors += 1
                self.last_error = type(e).__name__

    def close(self) -> None:
        self._stop.set()


class MqttTransport:
    """paho-mqtt publishers on Mosquitto TLS 8883, one connection per field gateway (SLDC area)."""
    name = "mqtt"

    def __init__(self, root, keys_dir, host: str = "127.0.0.1", port: int = 8883, tls: bool = True,
                 user_for: Callable[[str], tuple[str, str] | None] | None = None):
        self.root, self.keys_dir, self.host, self.port, self.tls = root, keys_dir, host, port, tls
        self.clients: dict[str, Any] = {}
        self.count = self.errors = 0
        self.user_for = user_for or self._default_user
        self._creds: dict[str, str] | None = None

    def _credentials(self) -> dict[str, str]:
        if self._creds is None:
            import json
            from karna_security.fieldcrypto import FieldCrypto
            p = self.keys_dir / "mqtt" / "credentials.json"
            if not p.exists():
                p = self.root / "store" / "mosquitto" / "credentials.json"
            data = json.loads(p.read_text()) if p.exists() else {}
            fc = FieldCrypto.from_dir(self.keys_dir)
            self._creds = {}
            for u, ct in data.items():
                if u.startswith("gw-") or u == "simulator":
                    self._creds[u] = fc.decrypt(ct, f"mqtt:{u}")
        return self._creds

    def _default_user(self, area: str) -> tuple[str, str] | None:
        c = self._credentials()
        for u in (f"gw-{area}", "simulator"):
            if u in c:
                return u, c[u]
        return None

    def usable(self) -> bool:
        if not self._credentials():
            return False
        try:
            with socket.create_connection((self.host, self.port), timeout=0.5):
                return True
        except OSError:
            return False

    def _client(self, area: str):
        user = self.user_for(area)
        if user is None:
            return None
        c = self.clients.get(user[0])
        if c is None:
            import paho.mqtt.client as mqtt
            c = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id=f"sim-{user[0]}", protocol=mqtt.MQTTv5)
            c.username_pw_set(*user)
            if self.tls:
                import ssl
                ctx = ssl.create_default_context(cafile=str(self.root / "store" / "certs" / "ca" / "rootCA.pem"))
                ctx.minimum_version = ssl.TLSVersion.TLSv1_2
                c.tls_set_context(ctx)
            c.max_queued_messages_set(200_000)
            c.connect(self.host, self.port, keepalive=30)
            c.loop_start()
            self.clients[user[0]] = c
        return c

    def send(self, msgs: list[tuple[str, bytes]]) -> None:
        for topic, payload in msgs:
            area = topic.split("/")[2]
            c = self._client(area)
            if c is None:
                self.errors += 1
                continue
            c.publish(topic, payload, qos=0)
            self.count += 1

    def close(self) -> None:
        for c in self.clients.values():
            try:
                c.loop_stop()
                c.disconnect()
            except Exception:
                pass


# ---------------------------------------------------------------- store appends (sec_flow, security_event)
class StorePoster:
    def __init__(self, store_url: str | None, writer: str = "simulator", post: Callable | None = None):
        self.url = store_url.rstrip("/") if store_url else None
        self.writer = writer
        self.post = post
        self.buf: dict[str, list[dict]] = {}
        self.sent = self.errors = 0
        self.q: queue.Queue = queue.Queue(maxsize=256)
        if self.url and post is None:
            threading.Thread(target=self._run, name="sim-store", daemon=True).start()

    def add(self, table: str, row: dict) -> None:
        self.buf.setdefault(table, []).append(row)

    def flush(self) -> None:
        if not self.url and self.post is None:
            self.buf.clear()
            return
        for table, rows in self.buf.items():
            if not rows:
                continue
            if self.post is not None:
                self.post(table, rows)
                continue
            try:
                self.q.put_nowait((table, rows))
            except queue.Full:
                self.errors += 1
        self.buf = {}

    def _run(self) -> None:
        import httpx
        from karna_common.service_auth import service_headers
        client = httpx.Client(timeout=30)
        tok: tuple[float, dict] | None = None
        while True:
            table, rows = self.q.get()
            if tok is None or time.time() - tok[0] > 200:
                tok = (time.time(), service_headers(self.writer, "store"))
            try:
                r = client.post(f"{self.url}/store/append/{table}", json={"rows": rows}, headers=tok[1])
                if r.status_code == 200:
                    self.sent += len(rows)
                else:
                    self.errors += 1
            except Exception:
                self.errors += 1
