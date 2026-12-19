"""Demo API client: sign in a demo account through the dev gateway (password from the demo picker, TOTP when MFA is
on, optional step-up) and call /api/<svc>/... Used by the demo pass and live checks. Dev only (demo flag on)."""
from __future__ import annotations

import sys
import time
from typing import Any

import httpx
import pyotp

BASE = "http://localhost:8000/api"


class Session:
    def __init__(self, username: str, step_up: bool = False, base: str = BASE):
        self.base, self.username = base, username
        self.c = httpx.Client(timeout=60)
        cards = {a["username"]: a for a in self.c.get(f"{base}/identity/auth/demo-accounts").json()}
        if username not in cards:
            raise SystemExit(f"no demo account {username}")
        self.card = cards[username]
        r = self.c.post(f"{base}/identity/auth/login", json={"username": username, "password": self.card["password"]})
        r.raise_for_status()
        j = r.json()
        self._used = ""
        if "mfa_token" in j:
            self._used = self.totp()
            r = self.c.post(f"{base}/identity/auth/mfa", json={"mfa_token": j["mfa_token"], "code": self._used})
            if r.status_code == 401:   # this code was already used (replay protection): wait for the next one
                while self.totp() == self._used:
                    time.sleep(1)
                self._used = self.totp()
                r = self.c.post(f"{base}/identity/auth/mfa", json={"mfa_token": j["mfa_token"], "code": self._used})
            r.raise_for_status()
            j = r.json()
        self.token = j["access_token"]
        if step_up:
            self.step_up()

    def totp(self) -> str:
        uri = self.card.get("totp_uri")
        return pyotp.parse_uri(uri).now() if uri else ""

    def step_up(self) -> None:
        body: dict[str, Any] = {"password": self.card["password"]}
        if self.card.get("totp_uri"):
            while self.totp() == self._used:      # a TOTP code is single-use (replay protection): wait for the next
                time.sleep(1)
            body["code"] = self._used = self.totp()
        r = self.c.post(f"{self.base}/identity/auth/step-up", json=body, headers=self.h)
        r.raise_for_status()
        self.token = r.json()["access_token"]

    @property
    def h(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.token}"}

    def get(self, path: str, **params: Any) -> Any:
        r = self.c.get(f"{self.base}{path}", params=params, headers=self.h)
        if r.status_code >= 400:
            raise RuntimeError(f"GET {path} -> {r.status_code} {r.text[:300]}")
        return r.json()

    def post(self, path: str, body: Any = None) -> Any:
        r = self.c.post(f"{self.base}{path}", json=body, headers=self.h)
        if r.status_code >= 400:
            raise RuntimeError(f"POST {path} -> {r.status_code} {r.text[:300]}")
        return r.json() if r.content else None


if __name__ == "__main__":
    s = Session(sys.argv[1] if len(sys.argv) > 1 else "nldc.analyst")
    print("signed in", s.username, "token", len(s.token))
