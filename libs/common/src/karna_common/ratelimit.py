"""Sliding-window rate limiter (10/min per IP, 5/min per username). In-process backend; the
Redis backend (Memurai) plugs in behind the same interface when infra is running."""
from __future__ import annotations

import threading
import time
from collections import defaultdict, deque


class SlidingWindowLimiter:
    def __init__(self, clock=time.monotonic):
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()
        self._clock = clock

    def hit(self, key: str, limit: int, window_s: float) -> bool:
        """Record an attempt; return False if it exceeds `limit` within `window_s`."""
        now = self._clock()
        with self._lock:
            q = self._hits[key]
            while q and q[0] <= now - window_s:
                q.popleft()
            if len(q) >= limit:
                return False
            q.append(now)
            return True

    def count(self, key: str, window_s: float) -> int:
        now = self._clock()
        with self._lock:
            return sum(1 for t in self._hits.get(key, ()) if t > now - window_s)

    def reset(self, key: str) -> None:
        with self._lock:
            self._hits.pop(key, None)
