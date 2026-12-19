"""Password hashing (Argon2id, m=64 MiB, t=3, p=4) and the NIST SP 800-63B-4 policy."""
from __future__ import annotations

import hmac
import secrets

from pwdlib import PasswordHash
from pwdlib.hashers.argon2 import Argon2Hasher

_HASHER = PasswordHash((Argon2Hasher(time_cost=3, memory_cost=65536, parallelism=4),))

# A hash of a random secret, verified when the username is unknown so that both paths take the same time.
_DUMMY_HASH = _HASHER.hash(secrets.token_urlsafe(24))

# Small blocklist of the commonest breached / context-specific passwords (800-63B-4 §3.1.1.2).
BLOCKLIST = frozenset({
    "password", "password123", "123456789012345", "qwertyuiopasdfg", "karna", "karnakarnakarna",
    "nldc", "admin", "administrator", "letmein", "welcome", "changeme", "iloveyou",
})


def hash_password(password: str) -> str:
    return _HASHER.hash(password)


def verify_password(password: str, stored_hash: str | None) -> bool:
    """Constant-work verification: an unknown user still costs one Argon2id verification."""
    if stored_hash is None:
        _HASHER.verify(password, _DUMMY_HASH)
        return False
    try:
        return _HASHER.verify(password, stored_hash)
    except Exception:
        return False


def policy_violations(password: str, *, has_mfa: bool, username: str = "") -> list[str]:
    """NIST 800-63B-4: >= 15 characters (>= 8 with MFA), blocklist, no composition rules, <= 64+ allowed."""
    out = []
    minimum = 8 if has_mfa else 15
    if len(password) < minimum:
        out.append(f"must be at least {minimum} characters")
    if len(password) > 128:
        out.append("must be at most 128 characters")
    low = password.lower()
    if low in BLOCKLIST or (username and username.lower() in low):
        out.append("is too common or contains the username")
    return out


def generate_demo_password() -> str:
    """Random 20-char password shown only on demo picker cards (meets the no-MFA length rule)."""
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"
    return "".join(secrets.choice(alphabet) for _ in range(20))


def constant_time_equals(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode(), b.encode())
