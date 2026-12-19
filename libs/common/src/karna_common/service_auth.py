"""Service-to-service authentication: each service holds its own Ed25519 key
(store/keys/services/<svc>.pem) and signs short client-credential JWTs (typ svc+jwt, 5 min, aud = target service).
Receivers verify against the public keys in the same directory and check the caller is allowed.
"""
from __future__ import annotations

import os
import time
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from fastapi import HTTPException, Request

from karna_security import tokens

from .settings import get_settings

SVC_TTL_S = 300


def _dir() -> Path:
    d = get_settings().keys_dir / "services"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _key(service: str) -> Ed25519PrivateKey:
    p = _dir() / f"{service}.pem"
    if not p.exists():
        k = Ed25519PrivateKey.generate()
        p.write_bytes(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                      serialization.NoEncryption()))
        try:
            os.chmod(p, 0o600)
        except OSError:
            pass
        (_dir() / f"{service}.pub").write_bytes(k.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
    k = serialization.load_pem_private_key(p.read_bytes(), password=None)
    assert isinstance(k, Ed25519PrivateKey)
    return k


def service_token(service: str, audience: str) -> str:
    key = _key(service)
    sk = tokens.SigningKey(kid=f"svc:{service}", private=key, created=time.time())
    return tokens.issue(sk, {"sub": f"svc:{service}"}, ttl_s=SVC_TTL_S, typ="svc+jwt", audience=f"svc:{audience}")


def service_headers(service: str, audience: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {service_token(service, audience)}"}


def _public_keys() -> dict[str, Ed25519PublicKey]:
    out = {}
    for p in _dir().glob("*.pub"):
        k = serialization.load_pem_public_key(p.read_bytes())
        if isinstance(k, Ed25519PublicKey):
            out[f"svc:{p.stem}"] = k
    return out


def verify_service(request: Request, audience: str) -> str:
    """Return the calling service name or raise 401."""
    auth = request.headers.get("authorization", "")
    if not auth.lower().startswith("bearer "):
        raise HTTPException(401, detail="missing_service_token")
    try:
        c = tokens.verify(auth[7:].strip(), _public_keys(), typ="svc+jwt", audience=f"svc:{audience}")
    except tokens.TokenError as e:
        raise HTTPException(401, detail=f"service_token_{e}") from None
    return c["sub"].removeprefix("svc:")


def require_service(audience: str):
    """FastAPI dependency for internal routes (counts as guarded in the route-coverage test)."""
    def dep(request: Request) -> str:
        return verify_service(request, audience)
    dep.__karna_permission__ = f"service:{audience}"  # type: ignore[attr-defined]
    return dep
