"""Test helpers shared by all services: temp key stores, token factories, route-coverage assertion."""
from __future__ import annotations

import time
from pathlib import Path
from typing import Any

from fastapi import FastAPI
from fastapi.routing import APIRoute

from karna_common import auth, rbac
from karna_security import tokens


class TokenFactory:
    """Issues real EdDSA access tokens from a temp key store and installs a matching verifier."""

    def __init__(self, keys_dir: Path):
        self.store = tokens.KeyStore(keys_dir)
        auth.set_verifier(auth.JWKSVerifier(self.store.jwks))

    def token(self, username: str = "nldc.admin", group: str = "admin", level: str = "national",
              code: str = "IN", region: str | None = None, step_up: bool = False, **extra: Any) -> str:
        claims = {"sub": username, "grp": group, "perms": rbac.permissions_for(group),
                  "scp": {"level": level, "code": code, "region": region}, "sid": "test-session", "demo": True}
        if step_up:
            claims |= {"acr": auth.STEP_UP_ACR, "auth_time": int(time.time())}
        claims |= extra
        return tokens.issue(self.store.signing_key(), claims)

    def headers(self, **kw: Any) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.token(**kw)}"}


def assert_all_routes_guarded(app: FastAPI) -> None:
    """Plan 03: every route declares require() or is explicitly public(). Unknown routes fail the test."""
    bad = []
    for r in app.routes:
        if not isinstance(r, APIRoute):
            continue
        deps = [d.call for d in r.dependant.dependencies]
        stack = list(r.dependant.dependencies)
        while stack:
            d = stack.pop()
            deps.append(d.call)
            stack.extend(d.dependencies)
        if not any(hasattr(c, "__karna_permission__") or hasattr(c, "__karna_public__") for c in deps):
            bad.append(f"{sorted(r.methods)} {r.path}")
    assert not bad, f"routes without require()/public(): {bad}"
