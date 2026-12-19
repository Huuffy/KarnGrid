"""TOTP (RFC 6238) with a replay guard and recovery codes."""
from __future__ import annotations

import hashlib
import secrets
import time

import pyotp

ISSUER = "Project Karna"


def new_secret() -> str:
    return pyotp.random_base32()


def provisioning_uri(secret: str, username: str) -> str:
    return pyotp.TOTP(secret).provisioning_uri(name=username, issuer_name=ISSUER)


def verify(secret: str, code: str, last_step: int | None, *, now: float | None = None) -> int | None:
    """Return the accepted time step (to store as last_step) or None. Accepts ±1 step; rejects any step
    <= last_step, so a code can never be used twice."""
    if not code or not code.isdigit() or len(code) != 6:
        return None
    now = time.time() if now is None else now
    totp = pyotp.TOTP(secret)
    step_now = int(now // totp.interval)
    for step in (step_now - 1, step_now, step_now + 1):
        if last_step is not None and step <= last_step:
            continue
        if secrets.compare_digest(totp.at(step * totp.interval), code):
            return step
    return None


def current_code(secret: str, *, now: float | None = None) -> str:
    return pyotp.TOTP(secret).at(time.time() if now is None else now)


def recovery_codes(n: int = 8) -> tuple[list[str], list[str]]:
    """(plaintext codes to show once, sha256 hashes to store)."""
    codes = [f"{secrets.token_hex(3)}-{secrets.token_hex(3)}" for _ in range(n)]
    return codes, [hashlib.sha256(c.encode()).hexdigest() for c in codes]
