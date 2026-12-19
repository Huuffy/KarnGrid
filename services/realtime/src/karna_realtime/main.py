"""realtime service (port 8010): WebSocket fan-out.

- Auth: `wss /ws?ticket=` — one-time 30 s ticket from identity (`POST /auth/ws-ticket`), redeemed server-side.
- Channels: pulse, national, region:<R>, area:<SLDC>, device:<id>, alerts, cyber, risk, incidents, ledger, tasks.
  Every channel and every message is filtered by the ticket's scope (server-side; out-of-scope subscribe → error).
- Sources: NATS core subscriptions on tel.agg.*, tel.state.*, alert.*, cyber.*, risk.updated, incident.*, ledger.*, task.*;
  the national pulse replays the real 10 s NLDC frequency trace (provenance "replayed").
- Delivery: coalesced at 1 Hz per connection, keep-latest per key for state messages, capped event lists,
  sequence numbers with a ring buffer for resume, heartbeat every 15 s.
Run: .venv/Scripts/python -m uvicorn karna_realtime.main:build_app --factory --host 127.0.0.1 --port 8010
"""
from __future__ import annotations

import asyncio
import json
import time
from collections import deque
from contextlib import asynccontextmanager
from datetime import datetime, timedelta
from typing import Any, Awaitable, Callable
from zoneinfo import ZoneInfo

import httpx
import structlog
from fastapi import Depends, WebSocket, WebSocketDisconnect

from karna_common.app import create_app
from karna_common.auth import Principal, public, require
from karna_common.lake import LakeReader
from karna_common.settings import get_settings
from karna_contracts.events import Envelope

log = structlog.get_logger("realtime")
IST = ZoneInfo("Asia/Kolkata")
from karna_common.settings import load_toml as _lt
_P = _lt("policy")["realtime"]
RING = _P["resume_ring"]
EVENT_CAP = _P["events_per_flush_cap"]
HEARTBEAT_S = _P["heartbeat_s"]
STATE_CHANNELS = ("pulse", "national", "region:", "area:", "device:")


class Scope:
    def __init__(self, scp: dict[str, Any]):
        self.level, self.code, self.region = scp.get("level"), scp.get("code"), scp.get("region")

    def sees(self, region: str | None, area: str | None) -> bool:
        if self.level == "national":
            return True
        if self.level == "region":
            return region == self.code
        return area == self.code

    def may_subscribe(self, ch: str, device_area: Callable[[str], tuple[str | None, str | None]]) -> bool:
        if ch in ("pulse", "alerts", "cyber", "risk", "incidents", "tasks", "ledger"):
            return True
        if ch == "national":
            return self.level == "national"
        if ch.startswith("region:"):
            return self.level == "national" or (self.level == "region" and ch[7:] == self.code)
        if ch.startswith("area:"):
            a = ch[5:]
            return self.level == "national" or a == self.code or (self.level == "region" and device_area("area:" + a)[0] == self.code)
        if ch.startswith("device:"):
            r, a = device_area(ch[7:])
            return self.sees(r, a) if (r or a) else self.level == "national"
        return False


class Conn:
    def __init__(self, ws: WebSocket, scope: Scope, user: str):
        self.ws, self.scope, self.user = ws, scope, user
        self.channels: set[str] = set()
        self.state: dict[str, Any] = {}      # key -> latest (state channels)
        self.events: list[dict[str, Any]] = []
        self.dropped = 0


class Hub:
    def __init__(self, device_area: Callable[[str], tuple[str | None, str | None]]):
        self.conns: set[Conn] = set()
        self.seq = 0
        self.ring: deque = deque(maxlen=RING)
        self.device_area = device_area

    def route(self, env: Envelope) -> None:
        """Map a bus event onto channels and queue it for every connection that may see it."""
        subj, d = env.subject, env.data
        targets: list[tuple[str, str | None]] = []   # (channel, state-key or None for events)
        if subj.startswith("tel.agg."):
            parts = subj.split(".")
            region, area = (parts[2], parts[3]) if len(parts) >= 4 else (None, None)
            targets += [(f"area:{area}", f"area:{area}"), (f"region:{region}", f"region:{region}:{area}"), ("national", f"national:{area}")]
        elif subj.startswith("tel.state."):
            targets.append((f"device:{d.get('device_id')}", f"device:{d.get('device_id')}"))
        elif subj.startswith("alert."):
            targets.append(("alerts", None))
        elif subj.startswith(("cyber.alert.", "cyber.story.")):
            targets.append(("cyber", None))
        elif subj == "risk.updated":
            targets.append(("risk", f"risk:{d.get('entity_id')}"))
        elif subj.startswith("incident."):
            targets.append(("incidents", None))
        elif subj.startswith("ledger."):
            targets.append(("ledger", None))
        elif subj.startswith("task."):
            targets.append(("tasks", None))
        if not targets:
            return
        self.seq += 1
        msg = {"seq": self.seq, "subject": subj, "ts": env.ts.isoformat(), "region": env.region, "sldc_code": env.sldc_code, "data": d}
        self.ring.append((self.seq, env.region, env.sldc_code, [t[0] for t in targets], msg))
        for c in self.conns:
            if not c.scope.sees(env.region, env.sldc_code) and env.region is not None:
                continue
            for ch, key in targets:
                if ch in c.channels:
                    if key:
                        c.state[key] = msg | {"channel": ch}
                    elif len(c.events) < EVENT_CAP:
                        c.events.append(msg | {"channel": ch})
                    else:
                        c.dropped += 1

    def publish_pulse(self, point: dict[str, Any]) -> None:
        self.seq += 1
        msg = {"seq": self.seq, "subject": "pulse", "channel": "pulse", "data": point}
        for c in self.conns:
            if "pulse" in c.channels:
                c.state["pulse"] = msg

    async def flush(self) -> None:
        for c in list(self.conns):
            if not c.state and not c.events and not c.dropped:
                continue
            batch = {"type": "batch", "state": list(c.state.values()), "events": c.events, "dropped": c.dropped}
            c.state, c.events, c.dropped = {}, [], 0
            try:
                await c.ws.send_text(json.dumps(batch, default=str))
            except Exception:
                self.conns.discard(c)

    def resume(self, c: Conn, since: int) -> list[dict[str, Any]] | None:
        if self.ring and since < self.ring[0][0] - 1:
            return None
        return [m | {"channel": next(ch for ch in chs if ch in c.channels)} for s, r, a, chs, m in self.ring
                if s > since and set(chs) & c.channels and (r is None or c.scope.sees(r, a))]


class Pulse:
    """1 Hz national frequency from the real 10 s trace, replayed onto today's clock."""

    def __init__(self, lake: LakeReader):
        self.lake = lake
        self.points: list[tuple[datetime, float]] = []
        self.day = None

    def load(self) -> None:
        latest = self.lake.sql_public("SELECT max(ts) AS m FROM ops__frequency_10s")[0]["m"].astimezone(IST)
        start = latest.replace(hour=0, minute=0, second=0, microsecond=0)
        rows = self.lake.sql_public("SELECT ts, hz FROM ops__frequency_10s WHERE ts >= ? ORDER BY ts", [start])
        self.points = [(r["ts"].astimezone(IST), float(r["hz"])) for r in rows]
        self.day = start.date()

    def now(self) -> dict[str, Any] | None:
        if not self.points:
            return None
        now = datetime.now(IST)
        sec = now.hour * 3600 + now.minute * 60 + now.second
        i = min(len(self.points) - 1, sec // 10)
        return {"ts": now.replace(microsecond=0).isoformat(), "hz": round(self.points[i][1], 3), "provenance": "replayed",
                "source_day": str(self.day)}


def build_app(lake: LakeReader | None = None, redeem: Callable[[str], Awaitable[dict[str, Any] | None]] | None = None,
              subscribe: Callable[[Callable[[Envelope], Awaitable[None]]], Awaitable[bool]] | None = None,
              device_area: Callable[[str], tuple[str | None, str | None]] | None = None, run_background: bool = True) -> Any:
    s = get_settings()
    lake = lake or LakeReader()
    if device_area is None:
        from karna_contracts import Scope as S, ScopeLevel
        nat = S(level=ScopeLevel.national, code="IN")
        dmap = {r["device_id"]: (r["region"], r["sldc_code"]) for r in
                lake.sql_scoped("fleet__device", nat, "device_id, region, sldc_code", tail="AND live")}
        amap = {r["code"]: ((r["rldc"] or "").replace("LDC", "") or None, r["code"]) for r in lake.public("ref__sldc")}
        device_area = lambda k: amap.get(k[5:], (None, None)) if k.startswith("area:") else dmap.get(k, (None, None))  # noqa: E731
    hub = Hub(device_area)
    pulse = Pulse(lake)

    async def default_redeem(ticket: str) -> dict[str, Any] | None:
        async with httpx.AsyncClient(timeout=3) as c:
            r = await c.post(f"{s.identity_url}/auth/ws-ticket/redeem", json={"ticket": ticket})
            return r.json() if r.status_code == 200 else None

    async def default_subscribe(handler) -> bool:
        try:
            import nats
            nc = await asyncio.wait_for(nats.connect("nats://127.0.0.1:4222", connect_timeout=2), timeout=3)
        except Exception as e:
            log.warning("nats_unavailable", error=str(e) or type(e).__name__)
            return False

        async def cb(msg) -> None:
            try:
                await handler(Envelope.model_validate_json(msg.data))
            except Exception:
                pass
        for subj in ("tel.agg.>", "tel.state.>", "alert.>", "cyber.alert.>", "cyber.story.>", "risk.updated", "incident.>",
                     "ledger.>", "task.>"):
            await nc.subscribe(subj, cb=cb)
        return True

    redeem = redeem or default_redeem
    subscribe = subscribe or default_subscribe

    async def on_env(env: Envelope) -> None:
        hub.route(env)

    @asynccontextmanager
    async def lifespan(app):
        tasks = []
        if run_background:
            await asyncio.to_thread(pulse.load)
            app.state.nats = await subscribe(on_env)

            async def retry_nats():
                while not app.state.nats:
                    await asyncio.sleep(10)
                    app.state.nats = await subscribe(on_env)
            tasks.append(asyncio.create_task(retry_nats()))

            async def ticker():
                k = 0
                while True:
                    p = pulse.now()
                    if p:
                        hub.publish_pulse(p)
                    await hub.flush()
                    k += 1
                    if k % HEARTBEAT_S == 0:
                        for c in list(hub.conns):
                            try:
                                await c.ws.send_text(json.dumps({"type": "heartbeat", "seq": hub.seq, "ts": time.time()}))
                            except Exception:
                                hub.conns.discard(c)
                    await asyncio.sleep(1)
            tasks.append(asyncio.create_task(ticker()))
        yield
        for t in tasks:
            t.cancel()

    app = create_app("realtime", lifespan=lifespan)
    app.state.hub, app.state.on_env, app.state.pulse = hub, on_env, pulse

    @app.get("/realtime/stats")
    def stats(p: Principal = Depends(require("security:read"))) -> dict[str, Any]:
        return {"connections": len(hub.conns), "seq": hub.seq, "nats": getattr(app.state, "nats", None)}

    @app.websocket("/ws")
    async def ws(websocket: WebSocket, ticket: str = "") -> None:
        claims = await redeem(ticket) if ticket else None
        if not claims:
            await websocket.close(code=4401)
            return
        origin = websocket.headers.get("origin")
        if origin and origin not in s.allowed_origins:
            await websocket.close(code=4403)
            return
        await websocket.accept()
        c = Conn(websocket, Scope(claims.get("scp", {})), claims.get("sub", "?"))
        hub.conns.add(c)
        await websocket.send_text(json.dumps({"type": "hello", "user": c.user, "scope": claims.get("scp"), "seq": hub.seq}))
        try:
            while True:
                msg = json.loads(await websocket.receive_text())
                op = msg.get("op")
                if op == "sub":
                    ok, denied = [], []
                    for ch in msg.get("channels", [])[:50]:
                        (ok if c.scope.may_subscribe(ch, device_area) else denied).append(ch)
                    c.channels |= set(ok)
                    await websocket.send_text(json.dumps({"type": "subscribed", "channels": sorted(c.channels), "denied": denied}))
                elif op == "unsub":
                    c.channels -= set(msg.get("channels", []))
                elif op == "resume":
                    msgs = hub.resume(c, int(msg.get("since", 0)))
                    await websocket.send_text(json.dumps({"type": "resync"} if msgs is None else {"type": "replay", "events": msgs},
                                                         default=str))
                elif op == "ping":
                    await websocket.send_text(json.dumps({"type": "pong", "seq": hub.seq}))
        except (WebSocketDisconnect, json.JSONDecodeError, RuntimeError):
            pass
        finally:
            hub.conns.discard(c)

    @app.get("/ws/info", dependencies=[Depends(public("describes the WebSocket protocol"))])
    def info() -> dict[str, Any]:
        return {"url": "/ws?ticket=<one-time ticket from POST /api/identity/auth/ws-ticket>",
                "ops": {"sub": {"channels": ["pulse", "national", "region:<R>", "area:<SLDC>", "device:<id>", "alerts", "cyber",
                                             "risk", "incidents", "tasks", "ledger"]}, "unsub": {}, "resume": {"since": "<seq>"}, "ping": {}},
                "delivery": "1 Hz batches {type:'batch', state:[...], events:[...], dropped:n}; heartbeat every 15 s"}

    return app
