"""Polite HTTP for connectors: identifying User-Agent, fixed delay between requests, no retry around push-back.

`RecordedHttp` (tests) serves recorded fixture files by URL and raises on any URL it does not know, which proves
a test made no live call."""
from __future__ import annotations

import json
import re
import time
from pathlib import Path
from typing import Any, Callable

import httpx

PUSHBACK = {403, 429, 503}


class Pushback(Exception):
    """The server pushed back (403/429/503): stop this run, do not retry."""


class HttpError(Exception):
    pass


class Http:
    def __init__(self, user_agent: str, delay_s: float, timeout_s: float, sleep: Callable[[float], None] = time.sleep):
        self.ua, self.delay, self.timeout, self.sleep = user_agent, delay_s, timeout_s, sleep
        self._last = 0.0
        self.requests = 0

    def _polite(self) -> None:
        wait = self._last + self.delay - time.monotonic()
        if self._last and wait > 0:
            self.sleep(wait)
        self._last = time.monotonic()
        self.requests += 1

    def _check(self, r: httpx.Response, url: str) -> None:
        if r.status_code in PUSHBACK:
            raise Pushback(f"{url}: HTTP {r.status_code}")
        if r.status_code >= 400:
            raise HttpError(f"{url}: HTTP {r.status_code}")

    def get(self, url: str, params: dict[str, Any] | None = None) -> bytes:
        self._polite()
        try:
            r = httpx.get(url, params=params, headers={"User-Agent": self.ua}, timeout=self.timeout, follow_redirects=True)
        except httpx.HTTPError as e:
            raise HttpError(f"{url}: {type(e).__name__}") from e
        self._check(r, url)
        return r.content

    def post_json(self, url: str, body: dict[str, Any]) -> Any:
        self._polite()
        try:
            r = httpx.post(url, json=body, headers={"User-Agent": self.ua}, timeout=self.timeout)
        except httpx.HTTPError as e:
            raise HttpError(f"{url}: {type(e).__name__}") from e
        self._check(r, url)
        return r.json()


class RecordedHttp:
    """Maps (method, url regex, optional body/param matcher) -> fixture file. Unknown URLs raise."""

    def __init__(self, fixtures: Path):
        self.dir = fixtures
        self.routes: list[tuple[str, re.Pattern[str], Callable[[Any], bool], str | int]] = []
        self.calls: list[tuple[str, str, Any]] = []
        self.requests = 0

    def add(self, method: str, url_re: str, fixture: str | int, match: Callable[[Any], bool] = lambda _: True) -> "RecordedHttp":
        self.routes.append((method, re.compile(url_re), match, fixture))
        return self

    def _serve(self, method: str, url: str, arg: Any) -> bytes:
        self.calls.append((method, url, arg))
        self.requests += 1
        for m, rx, match, fx in self.routes:
            if m == method and rx.search(url) and match(arg):
                if isinstance(fx, int):
                    if fx in PUSHBACK:
                        raise Pushback(f"{url}: HTTP {fx}")
                    raise HttpError(f"{url}: HTTP {fx}")
                return (self.dir / fx).read_bytes()
        raise AssertionError(f"unrecorded request {method} {url} {arg!r}: tests must not make live calls")

    def get(self, url: str, params: dict[str, Any] | None = None) -> bytes:
        return self._serve("GET", url, params)

    def post_json(self, url: str, body: dict[str, Any]) -> Any:
        return json.loads(self._serve("POST", url, body))
