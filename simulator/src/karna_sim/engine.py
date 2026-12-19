"""Fleet runtime: every wall second, the devices whose stagger slot is due report signed telemetry
(5 s ± jitter by default), background protocol-tap flows are replayed, and active scenarios advance.

Determinism: device heterogeneity comes from a hash of the device id; noise from `default_rng([seed, tick])`;
nonces from BLAKE2b(seed, device, seq); the clock is injectable. Same seed + same clock → same byte stream.
Sequence numbers start at the run's start time in ms, so a restarted simulator never rolls a device's seq back.
"""
from __future__ import annotations

import asyncio
import hashlib
import time
from typing import Any, Callable

import numpy as np
import structlog

from .drift import Effects
from .fleet import Device, LiveFleet
from .io import KeyRing, StorePoster, sign_fast
from .lake import SimLake
from .packs import Pack, PackContext, discover
from .signals import SimClock, iso

log = structlog.get_logger("simulator")
DEFAULT_PACKS = ("national_replay", "grid_fleet", "ids_replay")


class Engine:
    def __init__(self, *, lake: SimLake, fleet: LiveFleet, keyring: KeyRing, transport, bus, clock: SimClock,
                 seed: int = 7, interval_s: int = 5, packs: tuple[str, ...] = DEFAULT_PACKS,
                 store: StorePoster | None = None, flow_rate_per_s: float = 20.0, wall: Callable[[], float] | None = None,
                 key_refresh: Callable[[], list[str]] | None = None, tx: Callable | None = None):
        self.lake, self.fleet, self.keyring, self.transport, self.bus = lake, fleet, keyring, transport, bus
        self.clock, self.seed, self.interval = clock, seed, max(1, int(interval_s))
        self.wall = wall or clock.wall
        self.store = store or StorePoster(None)
        self.key_refresh = key_refresh
        self.tx = tx
        self.effects = Effects()
        self.tick_no = 0
        self.watched: dict[str, Any] = {}
        self.seq_base = int(self.wall() * 1000)
        self.seq: dict[str, int] = {}
        self.sent = 0
        self.flows_sent = 0
        self.silent = 0
        self.running = False
        self.last_tick_ms = 0.0
        self.services: dict[str, Any] = {"wall": self.wall, "flow_rate_per_s": flow_rate_per_s,
                                         "sim_start": clock.now(), "effects": self.effects, "engine": self}
        self.ctx = PackContext(lake, fleet, seed, self.services)
        available = discover()
        self.packs: dict[str, Pack] = {}
        for name in packs:
            if name in available:
                p = available[name](self.ctx)
                p.load()
                self.packs[name] = p
        self.assign: dict[str, Pack] = {}
        for cls in fleet.by_class:
            claim = sorted((p.priority, n) for n, p in self.packs.items() if cls in p.classes)
            if not claim:
                claim = sorted((p.priority, n) for n, p in self.packs.items() if "*" in p.classes)
            if claim:
                self.assign[cls] = self.packs[claim[0][1]]
        self.buckets: list[list[Device]] = [[] for _ in range(self.interval)]
        for d in fleet.devices:
            if d.cls in self.assign:
                self.buckets[d.phase % self.interval].append(d)
        from .scenarios import ScenarioManager
        self.scenarios = ScenarioManager(self)

    # ------------------------------------------------------------------ helpers
    def nonce(self, device_id: str, seq: int) -> str:
        return hashlib.blake2b(f"{self.seed}|{device_id}|{seq}".encode(), digest_size=12).hexdigest()

    def next_seq(self, device_id: str) -> int:
        s = self.seq.get(device_id, self.seq_base) + 1
        self.seq[device_id] = s
        return s

    def envelope(self, d: Device, metrics: dict[str, float], ts: float | None = None) -> tuple[str, bytes] | None:
        key = self.keyring.key(d.device_id)
        if key is None:
            return None
        seq = self.next_seq(d.device_id)
        return d.topic, sign_fast(key, d.device_id, seq, metrics, self.wall() if ts is None else ts,
                                  self.nonce(d.device_id, seq))

    def publish(self, subject: str, data: dict[str, Any], region: str | None, sldc_code: str | None) -> None:
        if self.tx is not None:
            with self.tx() as con:
                self.bus.publish(subject, data, region=region, sldc_code=sldc_code, con=con)
        else:
            self.bus.publish(subject, data, region=region, sldc_code=sldc_code)

    def publish_many(self, events: list[tuple[str, dict, str | None, str | None]]) -> None:
        if not events:
            return
        if self.tx is not None:
            with self.tx() as con:
                for s, d, r, a in events:
                    self.bus.publish(s, d, region=r, sldc_code=a, con=con)
        else:
            for s, d, r, a in events:
                self.bus.publish(s, d, region=r, sldc_code=a)

    def flow_events(self, flows: list[dict[str, Any]]) -> list[tuple]:
        ev = []
        for f in flows:
            region, area = f.pop("_region", None), f.pop("_sldc_code", None)
            f.pop("_label", None)
            ev.append((f"sec.flow.{f['surface']}", f, region, area))
            self.store.add("sec_flow", {"ts": f["ts"], "device_id": f["device_id"], "region": region,
                                        "sldc_code": area, "surface": f["surface"],
                                        "source_dataset": f["source_dataset"], "features": f["features"],
                                        "truth_label": f["truth_label"]})
        self.flows_sent += len(flows)
        return ev

    def sec_event(self, device_id: str | None, kind: str, details: dict[str, Any]) -> tuple:
        d = self.lookup(device_id) if device_id else None
        region, area = (d["region"], d["sldc_code"]) if d else (None, None)
        ts = iso(self.wall())
        self.store.add("security_event", {"ts": ts, "device_id": device_id, "region": region, "sldc_code": area,
                                          "kind": kind, "src": details.get("src"), "dst": details.get("dst"),
                                          "protocol": details.get("protocol"), "details": details, "ml_score": None})
        return (f"sec.event.{kind}", {"device_id": device_id, "ts": ts, "kind": kind,
                                      "details": {**details, "source": "simulator"}}, region, area)

    def lookup(self, device_id: str) -> dict[str, Any] | None:
        """Live device from memory, or any fleet device (static fleet: VPNs, HMIs…) from the lake."""
        d = self.fleet.by_id.get(device_id)
        if d is not None:
            return {"device_id": d.device_id, "class": d.cls, "region": d.region, "sldc_code": d.sldc_code,
                    "site_id": d.site_id, "vendor": d.vendor, "live": True}
        cache = self.services.setdefault("static_cache", {})
        if device_id not in cache:
            rows = self.lake.scoped("fleet__device", ["device_id", "class", "region", "sldc_code", "site_id", "vendor"],
                                    where="device_id = ?", params=[device_id])
            cache[device_id] = (rows[0] | {"live": False}) if rows else None
        return cache[device_id]

    # ------------------------------------------------------------------ tick
    def watch(self, device_ids: list[str], keep: int = 150) -> None:
        """Keep the last `keep` readings of these devices in memory (live chart on the demo page)."""
        from collections import deque
        self.watched = {d: self.watched.get(d) or deque(maxlen=keep) for d in device_ids}

    def tick(self) -> dict[str, int]:
        t0 = time.perf_counter()
        t = self.clock.now()
        k = self.tick_no
        rng = np.random.default_rng([self.seed, k])
        due = self.buckets[k % self.interval]
        by_pack: dict[str, list[Device]] = {}
        for d in due:
            by_pack.setdefault(self.assign[d.cls].name, []).append(d)
        msgs: list[tuple[str, bytes]] = []
        silent = 0
        for name in sorted(by_pack):
            devs = by_pack[name]
            mets = self.packs[name].telemetry(devs, t, rng)
            for d, m in zip(devs, mets):
                if m is not None and self.effects.by_dev:
                    m = self.effects.apply(d.device_id, t, m)
                if d.device_id in self.watched:   # the attack console's targets: keep recent readings for its chart
                    self.watched[d.device_id].append((self.wall(), None if m is None else dict(m)))
                if m is None:
                    silent += 1
                    continue
                env = self.envelope(d, m)
                if env is not None:
                    msgs.append(env)
        if msgs:
            self.transport.send(msgs)
        self.sent += len(msgs)
        self.silent += silent
        flows = []
        ids = self.packs.get("ids_replay")
        for p in self.packs.values():
            flows += p.background(t, rng)
        events = self.flow_events(flows) if flows else []
        events += self.scenarios.advance(t, rng)
        self.publish_many(events)
        self.store.flush()
        if self.key_refresh is not None and k % 10 == 0:
            try:
                self.key_refresh()
            except Exception as e:
                log.warning("key_refresh_failed", error=str(e))
        self.tick_no += 1
        self.last_tick_ms = (time.perf_counter() - t0) * 1000
        _ = ids
        return {"telemetry": len(msgs), "flows": len(flows), "silent": silent}

    async def run_forever(self) -> None:
        self.running = True
        nxt = time.monotonic()
        while self.running:
            try:
                await asyncio.to_thread(self.tick)
            except Exception as e:
                log.error("tick_failed", error=str(e), tick=self.tick_no)
                self.tick_no += 1
            nxt += 1.0
            await asyncio.sleep(max(0.0, nxt - time.monotonic()))

    def stop(self) -> None:
        self.running = False

    def status(self) -> dict[str, Any]:
        return {"tick": self.tick_no, "sim_time": iso(self.clock.now()), "time_scale": self.clock.time_scale,
                "seed": self.seed, "devices": len(self.fleet), "interval_s": self.interval,
                "telemetry_sent": self.sent, "flows_sent": self.flows_sent, "silent": self.silent,
                "effects": len(self.effects), "last_tick_ms": round(self.last_tick_ms, 1),
                "transport": getattr(self.transport, "name", "?"),
                "packs": {n: p.describe() for n, p in self.packs.items()},
                "class_assignment": {c: p.name for c, p in sorted(self.assign.items())}}
