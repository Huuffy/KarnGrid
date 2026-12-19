"""Per-service authentication and authorisation: `Depends(require("<resource>:<action>"))`.

Every service re-verifies the caller's EdDSA access token against identity's JWKS, then checks the permission
(deny by default) and, for sensitive permissions, a recent step-up (RFC 9470). Routes without `require()` are
caught by the route-coverage test in karna_testing.
"""
from __future__ import annotations

import threading
import time
from dataclasses import dataclass
from typing import Any, Callable

import httpx
from fastapi import Depends, HTTPException, Request, status

from karna_contracts import Scope, ScopeLevel
from karna_security import tokens

from . import rbac
from .settings import get_settings

STEP_UP_ACR = "urn:karna:step-up"


@dataclass(frozen=True)
class Principal:
    username: str
    group: str
    permissions: frozenset[str]
    scope: Scope
    session_id: str
    is_demo: bool
    acr: str | None
    auth_time: int | None
    claims: dict[str, Any]

    def can(self, permission: str) -> bool:
        return permission in self.permissions

    def sees_region(self, region: str | None) -> bool:
        s = self.scope
        if s.level == ScopeLevel.national:
            return True
        if s.level == ScopeLevel.region:
            return region == s.code
        return False

    def sees_area(self, area: str | None, region: str | None = None) -> bool:
        s = self.scope
        if s.level == ScopeLevel.national:
            return True
        if s.level == ScopeLevel.region:
            return region == s.code
        return area == s.code


class JWKSVerifier:
    """Caches identity's JWKS; refetches (at most every 30 s) when a token carries an unknown kid."""

    def __init__(self, fetch: Callable[[], dict[str, Any]]):
        self._fetch = fetch
        self._keys: dict = {}
        self._last = 0.0
        self._lock = threading.Lock()

    def _refresh(self, force: bool) -> None:
        with self._lock:
            if not force and self._keys:
                return
            if force and time.monotonic() - self._last < 30 and self._keys:
                return
            self._keys = tokens.public_keys_from_jwks(self._fetch())
            self._last = time.monotonic()

    def verify(self, token: str) -> dict[str, Any]:
        self._refresh(force=False)
        try:
            return tokens.verify(token, self._keys)
        except tokens.TokenError as e:
            if str(e) != "unknown_kid":
                raise
        self._refresh(force=True)
        return tokens.verify(token, self._keys)


def http_jwks_fetcher(identity_url: str) -> Callable[[], dict[str, Any]]:
    def fetch() -> dict[str, Any]:
        r = httpx.get(f"{identity_url}/.well-known/jwks.json", timeout=5)
        r.raise_for_status()
        return r.json()
    return fetch


_verifier: JWKSVerifier | None = None


def set_verifier(v: JWKSVerifier | None) -> None:
    """Identity installs a local verifier; tests install one over a temp key store."""
    global _verifier
    _verifier = v


def get_verifier() -> JWKSVerifier:
    global _verifier
    if _verifier is None:
        _verifier = JWKSVerifier(http_jwks_fetcher(get_settings().identity_url))
    return _verifier


def _unauthorized(reason: str, *, step_up: bool = False) -> HTTPException:
    hdr = 'Bearer error="invalid_token"'
    if step_up:
        hdr = (f'Bearer error="insufficient_user_authentication", acr_values="{STEP_UP_ACR}", '
               f'max_age={rbac._cfg()["step_up"]["max_age_s"]}')
    return HTTPException(status.HTTP_401_UNAUTHORIZED, detail=reason, headers={"WWW-Authenticate": hdr})


def principal_from_claims(c: dict[str, Any]) -> Principal:
    scp = c.get("scp") or {}
    return Principal(
        username=c["sub"], group=c.get("grp", ""), permissions=frozenset(c.get("perms", [])),
        scope=Scope(level=scp.get("level", "area"), code=scp.get("code", "?"), region=scp.get("region")),
        session_id=c.get("sid", ""), is_demo=bool(c.get("demo")), acr=c.get("acr"),
        auth_time=c.get("auth_time"), claims=c)


def current_principal(request: Request) -> Principal:
    auth = request.headers.get("authorization", "")
    if not auth.lower().startswith("bearer "):
        raise _unauthorized("missing_token")
    try:
        claims = get_verifier().verify(auth[7:].strip())
    except tokens.TokenError as e:
        raise _unauthorized(str(e)) from None
    except httpx.HTTPError:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, detail="identity_unavailable") from None
    p = principal_from_claims(claims)
    request.state.principal = p
    return p


def _step_up_waived() -> bool:
    """Demo only (rbac.toml [step_up] demo_waive): no re-confirmation prompt during a live demo. Never in prod, and
    only while demo accounts are on; the action itself is still permission-checked and audited."""
    from .settings import get_settings
    st = get_settings()
    return bool(rbac._cfg()["step_up"].get("demo_waive")) and st.demo_accounts_enabled and st.env == "dev"


def require(permission: str, *, step_up: bool | None = None) -> Callable[..., Principal]:
    """FastAPI dependency: authenticated + has `permission` (+ recent step-up when configured or asked)."""
    if permission not in rbac.all_permissions():
        raise ValueError(f"unknown permission {permission!r}")  # fail at import time, not at request time
    need_step_up = rbac.needs_step_up(permission) if step_up is None else step_up

    def dep(p: Principal = Depends(current_principal)) -> Principal:
        if not p.can(permission):
            raise HTTPException(status.HTTP_403_FORBIDDEN, detail="forbidden")
        if need_step_up and not _step_up_waived():
            max_age = rbac._cfg()["step_up"]["max_age_s"]
            if p.acr != STEP_UP_ACR or not p.auth_time or time.time() - p.auth_time > max_age:
                raise _unauthorized("step_up_required", step_up=True)
        return p

    dep.__karna_permission__ = permission  # type: ignore[attr-defined]  (route-coverage test reads this)
    return dep


def public(reason: str) -> Callable[[], None]:
    """Explicitly mark a route as unauthenticated (login, JWKS, health). The coverage test accepts only these."""
    def dep() -> None:
        return None
    dep.__karna_public__ = reason  # type: ignore[attr-defined]
    return dep
