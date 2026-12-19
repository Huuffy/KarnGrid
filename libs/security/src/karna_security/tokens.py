"""EdDSA (Ed25519) JWTs with kid rotation and JWKS.

Access tokens: typ=at+jwt, 10 min. Keys live as PEM files in a key directory; the newest key signs and every
key younger than (rotation + max token life) still verifies. Verification pins the algorithm to EdDSA, so
alg=none and HS/EdDSA confusion are rejected by construction.
"""
from __future__ import annotations

import base64
import json
import os
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

ALG = "EdDSA"
ISSUER = "karna-identity"
AUDIENCE = "karna"
ACCESS_TTL_S = 600
ROTATE_AFTER_S = 30 * 86400
RETIRE_AFTER_S = ROTATE_AFTER_S + 2 * 86400


def _b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


@dataclass(frozen=True)
class SigningKey:
    kid: str
    private: Ed25519PrivateKey
    created: float

    @property
    def public(self) -> Ed25519PublicKey:
        return self.private.public_key()

    def jwk(self) -> dict[str, str]:
        raw = self.public.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        return {"kty": "OKP", "crv": "Ed25519", "x": _b64u(raw), "kid": self.kid, "use": "sig", "alg": ALG}


class KeyStore:
    """Ed25519 signing keys on disk: <dir>/<created>_<kid>.pem (PKCS8, unencrypted; dir is outside git)."""

    def __init__(self, directory: Path, clock: Callable[[], float] = time.time):
        self.dir = Path(directory)
        self.clock = clock
        self.dir.mkdir(parents=True, exist_ok=True)

    def _load(self) -> list[SigningKey]:
        keys = []
        for p in sorted(self.dir.glob("*.pem")):
            created_s, kid = p.stem.split("_", 1)
            priv = serialization.load_pem_private_key(p.read_bytes(), password=None)
            assert isinstance(priv, Ed25519PrivateKey)
            keys.append(SigningKey(kid, priv, float(created_s)))
        return keys

    def rotate(self) -> SigningKey:
        priv = Ed25519PrivateKey.generate()
        now = self.clock()
        kid = uuid.uuid4().hex[:16]
        pem = priv.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                 serialization.NoEncryption())
        path = self.dir / f"{int(now)}_{kid}.pem"
        path.write_bytes(pem)
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
        return SigningKey(kid, priv, float(int(now)))

    def active_keys(self) -> list[SigningKey]:
        """Newest first; rotates when the newest is older than 30 days; drops retired keys from use."""
        now = self.clock()
        keys = [k for k in self._load() if now - k.created < RETIRE_AFTER_S]
        keys.sort(key=lambda k: k.created, reverse=True)
        if not keys or now - keys[0].created >= ROTATE_AFTER_S:
            keys.insert(0, self.rotate())
        return keys

    def signing_key(self) -> SigningKey:
        return self.active_keys()[0]

    def jwks(self) -> dict[str, Any]:
        return {"keys": [k.jwk() for k in self.active_keys()]}


def issue(key: SigningKey, claims: dict[str, Any], *, ttl_s: int = ACCESS_TTL_S, typ: str = "at+jwt",
          audience: str = AUDIENCE, now: float | None = None) -> str:
    now = time.time() if now is None else now
    body = {"iss": ISSUER, "aud": audience, "iat": int(now), "nbf": int(now), "exp": int(now + ttl_s),
            "jti": uuid.uuid4().hex, **claims}
    return jwt.encode(body, key.private, algorithm=ALG, headers={"kid": key.kid, "typ": typ})


class TokenError(Exception):
    pass


def public_keys_from_jwks(jwks: dict[str, Any]) -> dict[str, Ed25519PublicKey]:
    out = {}
    for k in jwks.get("keys", []):
        if k.get("kty") != "OKP" or k.get("crv") != "Ed25519" or k.get("alg", ALG) != ALG:
            continue
        raw = base64.urlsafe_b64decode(k["x"] + "=" * (-len(k["x"]) % 4))
        out[k["kid"]] = Ed25519PublicKey.from_public_bytes(raw)
    return out


def verify(token: str, keys: dict[str, Ed25519PublicKey], *, typ: str = "at+jwt", audience: str = AUDIENCE,
           leeway_s: int = 5) -> dict[str, Any]:
    try:
        header = jwt.get_unverified_header(token)
    except jwt.PyJWTError as e:
        raise TokenError("malformed") from e
    if header.get("alg") != ALG:
        raise TokenError("alg")
    if header.get("typ") != typ:
        raise TokenError("typ")
    key = keys.get(header.get("kid", ""))
    if key is None:
        raise TokenError("unknown_kid")
    try:
        return jwt.decode(token, key, algorithms=[ALG], audience=audience, issuer=ISSUER, leeway=leeway_s,
                          options={"require": ["exp", "iat", "nbf", "iss", "aud", "sub", "jti"]})
    except jwt.ExpiredSignatureError as e:
        raise TokenError("expired") from e
    except jwt.PyJWTError as e:
        raise TokenError("invalid") from e


def unverified_claims(token: str) -> dict[str, Any]:
    """Debug helper only; never use for authorisation."""
    payload = token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
