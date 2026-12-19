"""Create (or update) Karna's JetStream streams. Idempotent.

Subjects come from the single source of truth, `karna_contracts.events.STREAMS` (plan 03 "NATS subjects",
plan 19 sentinel); this script adds the storage/retention limits. Streams that are no longer in STREAMS and
whose subjects would overlap a current stream are removed (NATS forbids overlapping subjects).

Run: .venv\\Scripts\\python -I scripts\\nats_streams.py [--url nats://127.0.0.1:4222]
"""
from __future__ import annotations

import argparse
import asyncio

from karna_contracts.events import STREAMS

DAY = 86400
# name -> (max_age_s, max_bytes); streams without an entry get DEFAULT_LIMITS.
LIMITS: dict[str, tuple[int, int]] = {
    "TELEMETRY": (600, 256 << 20),   # live only: alerts/realtime use core subscriptions; history is in the store
    "SECURITY": (7 * DAY, 512 << 20),
    "ALERTS": (30 * DAY, 256 << 20),
    "INCIDENTS": (180 * DAY, 256 << 20),      # CERT-In: 180-day retention
    "RISK": (7 * DAY, 256 << 20),
    "ASSETS": (30 * DAY, 256 << 20),
    "LEDGER": (180 * DAY, 128 << 20),
    "AUDIT": (180 * DAY, 128 << 20),
    "CYBER": (30 * DAY, 512 << 20),
    "TASKS": (90 * DAY, 128 << 20),
    "SIM": (2 * DAY, 128 << 20),
    "CONNECTORS": (7 * DAY, 64 << 20),
}
DEFAULT_LIMITS = (7 * DAY, 128 << 20)


async def ensure(url: str) -> list[str]:
    import nats
    from nats.js.api import RetentionPolicy, StorageType, StreamConfig
    from nats.js.errors import NotFoundError

    nc = await nats.connect(url, connect_timeout=3)
    js = nc.jetstream()
    done = []
    try:
        wanted = {s for subs in STREAMS.values() for s in subs}
        for info in await js.streams_info():
            name = info.config.name
            if name in STREAMS or name.startswith("KTEST_"):
                continue
            if any(s in wanted or any(w.split(".")[0] == s.split(".")[0] for w in wanted) for s in info.config.subjects or []):
                await js.delete_stream(name)
                done.append(f"{name} retired (subjects now owned by {', '.join(STREAMS)})")
        for name, subjects in STREAMS.items():
            age, size = LIMITS.get(name, DEFAULT_LIMITS)
            cfg = StreamConfig(name=name, subjects=list(subjects), retention=RetentionPolicy.LIMITS,
                               storage=StorageType.FILE, max_age=age, max_bytes=size, duplicate_window=120,
                               num_replicas=1)
            try:
                await js.stream_info(name)
                await js.update_stream(cfg)
                done.append(f"{name} updated {subjects}")
            except NotFoundError:
                await js.add_stream(cfg)
                done.append(f"{name} created {subjects}")
    finally:
        await nc.close()
    return done


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", default="nats://127.0.0.1:4222")
    a = ap.parse_args()
    for line in asyncio.run(ensure(a.url)):
        print(line)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
