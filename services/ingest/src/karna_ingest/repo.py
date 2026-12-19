"""ingest SQLite tables (prefix `ing_`): per-device telemetry keys (AES-GCM at rest), quarantine state.

Device keys: each live device has its own random 256-bit HMAC key. The key is stored only as AES-256-GCM
ciphertext (`karna_security.fieldcrypto`, field name bound to the device id, so a ciphertext cannot be moved to
another device). Decrypted keys are cached in memory for verification. Rotation bumps the version; the device
side (simulator fleet) fetches changed keys through the service-authenticated enrolment API.
"""
from __future__ import annotations

import secrets
import threading
import time
from dataclasses import dataclass
from typing import Iterable

from karna_common.oltp import Oltp
from karna_security.fieldcrypto import FieldCrypto

DDL = """
CREATE TABLE IF NOT EXISTS ing_device_key (
  device_id  TEXT PRIMARY KEY,
  key_ct     TEXT NOT NULL,
  version    INTEGER NOT NULL,
  created_at REAL NOT NULL,
  rotated_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS ing_device_key_rot ON ing_device_key(rotated_at);
CREATE TABLE IF NOT EXISTS ing_quarantine (
  device_id  TEXT PRIMARY KEY,
  since      REAL NOT NULL,
  reason     TEXT NOT NULL,
  actor      TEXT NOT NULL,
  failures   TEXT NOT NULL
);
"""


CONTROL_ONLY = "isolation:L3"


def _field(device_id: str) -> str:
    return f"devkey:{device_id}"


@dataclass
class KeyRecord:
    device_id: str
    key: bytes
    version: int
    rotated_at: float


class KeyTable:
    def __init__(self, oltp: Oltp, crypto: FieldCrypto, clock=time.time):
        self.oltp, self.crypto, self.clock = oltp, crypto, clock
        oltp.migrate(DDL)
        self._cache: dict[str, KeyRecord] = {}
        self._lock = threading.Lock()
        self._load()

    def _load(self) -> None:
        rows = self.oltp.con().execute("SELECT device_id, key_ct, version, rotated_at FROM ing_device_key").fetchall()
        cache = {}
        for r in rows:
            key = bytes.fromhex(self.crypto.decrypt(r["key_ct"], _field(r["device_id"])))
            cache[r["device_id"]] = KeyRecord(r["device_id"], key, r["version"], r["rotated_at"])
        with self._lock:
            self._cache = cache

    def __len__(self) -> int:
        return len(self._cache)

    def ensure(self, device_ids: Iterable[str]) -> int:
        """Provision a key for every device that has none. Returns how many were created."""
        missing = [d for d in device_ids if d not in self._cache]
        if not missing:
            return 0
        now = self.clock()
        recs = []
        for d in missing:
            key = secrets.token_bytes(32)
            recs.append((d, self.crypto.encrypt(key.hex(), _field(d)), 1, now, now, key))
        with self.oltp.tx() as c:
            c.executemany("INSERT OR IGNORE INTO ing_device_key VALUES (?,?,?,?,?)", [r[:5] for r in recs])
        self._load()  # re-read: a concurrent writer may have won INSERT OR IGNORE
        return len(recs)

    def key(self, device_id: str) -> bytes | None:
        r = self._cache.get(device_id)
        return r.key if r else None

    def record(self, device_id: str) -> KeyRecord | None:
        return self._cache.get(device_id)

    def rotate(self, device_id: str) -> int:
        if device_id not in self._cache:
            raise KeyError(device_id)
        key = secrets.token_bytes(32)
        now = self.clock()
        with self.oltp.tx() as c:
            c.execute("UPDATE ing_device_key SET key_ct=?, version=version+1, rotated_at=? WHERE device_id=?",
                      (self.crypto.encrypt(key.hex(), _field(device_id)), now, device_id))
            v = c.execute("SELECT version FROM ing_device_key WHERE device_id=?", (device_id,)).fetchone()["version"]
        with self._lock:
            self._cache[device_id] = KeyRecord(device_id, key, v, now)
        return v

    def export(self, device_ids: Iterable[str] | None = None, since: float | None = None) -> list[KeyRecord]:
        """Keys for the device side (enrolment). `since` returns only keys rotated after that time."""
        recs = self._cache.values() if device_ids is None else (self._cache[d] for d in device_ids if d in self._cache)
        return [r for r in recs if since is None or r.rotated_at > since]


class QuarantineTable:
    def __init__(self, oltp: Oltp, clock=time.time):
        self.oltp, self.clock = oltp, clock
        oltp.migrate(DDL)
        rows = oltp.con().execute("SELECT device_id, reason FROM ing_quarantine").fetchall()
        self._set: set[str] = {r["device_id"] for r in rows}
        # isolation level L3 (control plane): commands refused, telemetry still accepted (config/isolation.yaml)
        self._control_only: set[str] = {r["device_id"] for r in rows if r["reason"].startswith(CONTROL_ONLY)}

    def __contains__(self, device_id: str) -> bool:
        return device_id in self._set

    def blocks_telemetry(self, device_id: str) -> bool:
        return device_id in self._set and device_id not in self._control_only

    def add(self, device_id: str, reason: str, actor: str, failures: list[str]) -> bool:
        if device_id in self._set:
            return False
        with self.oltp.tx() as c:
            c.execute("INSERT OR REPLACE INTO ing_quarantine VALUES (?,?,?,?,?)",
                      (device_id, self.clock(), reason, actor, ",".join(failures)))
        self._set.add(device_id)
        if reason.startswith(CONTROL_ONLY):
            self._control_only.add(device_id)
        return True

    def remove(self, device_id: str) -> bool:
        if device_id not in self._set:
            return False
        with self.oltp.tx() as c:
            c.execute("DELETE FROM ing_quarantine WHERE device_id=?", (device_id,))
        self._set.discard(device_id)
        self._control_only.discard(device_id)
        return True

    def list(self, device_ids: set[str] | None = None) -> list[dict]:
        rows = self.oltp.con().execute("SELECT * FROM ing_quarantine ORDER BY since DESC").fetchall()
        return [dict(r) for r in rows if device_ids is None or r["device_id"] in device_ids]

    def clear_all(self) -> int:
        with self.oltp.tx() as c:
            n = c.execute("DELETE FROM ing_quarantine").rowcount
        self._set.clear()
        self._control_only.clear()
        return n
