"""HMAC-SHA256 signed telemetry envelopes.

Envelope: {v, device_id, ts, seq, nonce, metrics, sig}; sig = HMAC-SHA256(key, canonical body without sig).
The verifier checks the signature, a ±30 s clock window, nonce uniqueness and strictly increasing seq.
"""
from __future__ import annotations

import hashlib
import hmac
import secrets
import time
from dataclasses import dataclass, field
from typing import Any, Protocol

from .chain import canonical

MAX_SKEW_S = 30
NONCE_TTL_S = 120


def sign(key: bytes, device_id: str, seq: int, metrics: dict[str, Any], *, ts: float | None = None,
         nonce: str | None = None) -> dict[str, Any]:
    body = {"v": 1, "device_id": device_id, "ts": round(time.time() if ts is None else ts, 3), "seq": seq,
            "nonce": nonce or secrets.token_hex(12), "metrics": metrics}
    body["sig"] = hmac.new(key, canonical(body), hashlib.sha256).hexdigest()
    return body


class NonceStore(Protocol):
    def add_if_absent(self, key: str, ttl_s: int) -> bool: ...


@dataclass
class MemoryNonceStore:
    """In-process stand-in for Redis `SET NX EX`; used in tests and single-process runs."""
    _seen: dict[str, float] = field(default_factory=dict)

    _next_prune: float = 0.0

    def add_if_absent(self, key: str, ttl_s: int) -> bool:
        now = time.monotonic()
        if now >= self._next_prune:  # prune expired entries at most once per second (was O(n) on every add)
            self._seen = {k: t for k, t in self._seen.items() if t > now}
            self._next_prune = now + 1.0
        exp = self._seen.get(key)
        if exp is not None and exp > now:
            return False
        self._seen[key] = now + ttl_s
        return True


@dataclass
class TelemetryVerifier:
    nonces: NonceStore
    last_seq: dict[str, int] = field(default_factory=dict)

    def verify(self, key: bytes, env: dict[str, Any], *, now: float | None = None) -> str | None:
        """Return None if accepted, else the rejection reason (bad_sig, stale_ts, replay_nonce, seq, schema)."""
        try:
            sig = env["sig"]
            body = {k: env[k] for k in ("v", "device_id", "ts", "seq", "nonce", "metrics")}
        except (KeyError, TypeError):
            return "schema"
        expected = hmac.new(key, canonical(body), hashlib.sha256).hexdigest()
        if not isinstance(sig, str) or not hmac.compare_digest(sig, expected):
            return "bad_sig"
        now = time.time() if now is None else now
        if abs(now - float(body["ts"])) > MAX_SKEW_S:
            return "stale_ts"
        dev = body["device_id"]
        if not self.nonces.add_if_absent(f"nonce:{dev}:{body['nonce']}", NONCE_TTL_S):
            return "replay_nonce"
        if body["seq"] <= self.last_seq.get(dev, -1):
            return "seq"
        self.last_seq[dev] = body["seq"]
        return None
