"""ingest service (port 8003, WP-S3): verified device telemetry into the lake and the bus.

Run: .venv/Scripts/python -m uvicorn karna_ingest.main:build_app --factory --host 127.0.0.1 --port 8003

Config (env): KARNA_INGEST_TRANSPORT = auto | mqtt | http | inproc (auto: MQTT when Mosquitto and the `ingest`
broker credential are available, plus the HTTP endpoint for the simulator's broker-less fallback),
KARNA_INGEST_STORE_URL (default http://127.0.0.1:8016), KARNA_INGEST_REDIS_URL, KARNA_INGEST_MQTT_HOST/PORT.
"""
from __future__ import annotations

import asyncio
import os
from contextlib import asynccontextmanager
from typing import Any

from fastapi import Body, Depends, HTTPException, Query as Q
from pydantic import Field

from karna_common.app import create_app
from karna_common.audit import AuditLog
from karna_common.auth import Principal, require
from karna_common.bus import Bus, MemoryBus
from karna_common.oltp import Oltp
from karna_common.service_auth import require_service
from karna_common.settings import get_settings, load_toml
from karna_contracts.common import Strict
from karna_security.fieldcrypto import FieldCrypto

from .domain import DeviceRegistry, MemoryNonces, Pipeline, RedisNonces, redis_client
from .io import LatestStore, MqttSubscriber, StoreSink, Worker, mqtt_credentials
from .repo import KeyTable, QuarantineTable


class TelemetryBatch(Strict):
    messages: list[tuple[str, str]] = Field(max_length=50_000)


class EnrolRequest(Strict):
    device_ids: list[str] | None = Field(default=None, max_length=250_000)


class QuarantineRequest(Strict):
    reason: str = Field(default="operator", max_length=200)


def _env(name: str, default: str) -> str:
    return os.environ.get(f"KARNA_INGEST_{name}", default)


def build_app(*, registry: DeviceRegistry | None = None, oltp: Oltp | None = None, bus: Any = None,
              sink: Any = None, redis: Any = "auto", transport: str | None = None, start_threads: bool = True,
              lake: Any = None, crypto: FieldCrypto | None = None) -> Any:
    s = get_settings()
    cfg = load_toml("thresholds").get("ingest", {})
    oltp = oltp or Oltp()
    if registry is None:
        from karna_common.lake import LakeReader
        registry = DeviceRegistry.from_lake(lake or LakeReader())
    keys = KeyTable(oltp, crypto or FieldCrypto.from_dir(s.keys_dir))
    keys.ensure(registry.ids())
    quarantine = QuarantineTable(oltp)
    audit = AuditLog(oltp, "ingest")
    rc = redis_client(_env("REDIS_URL", "redis://127.0.0.1:6379/0")) if redis == "auto" else redis
    real_bus = bus is None
    bus = bus if bus is not None else Bus(oltp, "ingest")
    sink = sink if sink is not None else StoreSink(_env("STORE_URL", "http://127.0.0.1:8016"))
    latest = LatestStore(rc)
    pipe = Pipeline(registry, keys, quarantine, bus, sink, nonces=RedisNonces(rc) if rc is not None else MemoryNonces(),
                    audit=audit, quarantine_failures=int(cfg.get("quarantine_failures", 5)),
                    quarantine_window_s=float(cfg.get("quarantine_window_s", 60)),
                    flush_rows=int(cfg.get("flush_rows", 5000)),
                    flush_interval_s=float(cfg.get("flush_interval_ms", 250)) / 1000,
                    state_coalesce_s=float(cfg.get("state_coalesce_s", 5)),
                    tx=oltp.tx if isinstance(bus, Bus) else None, latest_hook=latest.update)
    worker = Worker(pipe.process, idle_tick=pipe.tick_agg) if start_threads else None
    mode = transport or _env("TRANSPORT", "auto")
    state: dict[str, Any] = {"mqtt": None, "mode": mode}

    @asynccontextmanager
    async def lifespan(app):
        tasks = []
        if real_bus:
            tasks.append(asyncio.create_task(bus.relay_forever()))
        if worker is not None and mode in ("auto", "mqtt"):
            pw = mqtt_credentials("ingest", s.keys_dir, s.root)
            if pw:
                sub = MqttSubscriber(worker.submit_one, user="ingest", password=pw, root=s.root,
                                     host=_env("MQTT_HOST", "127.0.0.1"), port=int(_env("MQTT_PORT", "8883")))
                sub.start()
                state["mqtt"] = sub
        yield
        for t in tasks:
            t.cancel()
        if state["mqtt"]:
            state["mqtt"].stop()
        if worker is not None:
            worker.close()

    app = create_app("ingest", lifespan=lifespan,
                     ready_checks={"keys": lambda: len(keys) >= len(registry), "oltp": lambda: bool(oltp.con())})
    app.state.pipeline, app.state.worker, app.state.keys = pipe, worker, keys
    app.state.registry, app.state.quarantine, app.state.audit, app.state.bus = registry, quarantine, audit, bus

    def _dev_in_scope(device_id: str, p: Principal):
        d = registry.get(device_id)
        if d is None or not p.sees_area(d.sldc_code, d.region):
            raise HTTPException(404, detail="not_found")
        return d

    def _submit(msgs: list[tuple[str, bytes]]) -> None:
        if worker is not None:
            worker.submit(msgs)
        else:
            pipe.process(msgs)

    app.state.submit = _submit

    # ------------------------------------------------------------------ user routes
    @app.get("/ingest/stats")
    def stats(p: Principal = Depends(require("security:read"))) -> dict[str, Any]:
        out = pipe.snapshot()
        mq = state["mqtt"]
        out |= {"transport": {"mode": mode, "mqtt_connected": bool(mq and mq.connected),
                              "mqtt_received": mq.received if mq else 0},
                "nonce_store": "redis" if rc is not None else "memory", "latest_store": latest.backend,
                "store_sink": sink.stats() if hasattr(sink, "stats") else {},
                "inbox": len(worker.inbox) if worker else 0, "inbox_dropped": worker.dropped if worker else 0}
        return out

    @app.get("/devices/quarantined")
    def quarantined(p: Principal = Depends(require("security:read"))) -> list[dict[str, Any]]:
        visible = {d.device_id for d in registry if p.sees_area(d.sldc_code, d.region)}
        return quarantine.list(visible)

    @app.get("/devices/{device_id}/latest")
    def latest_values(device_id: str, p: Principal = Depends(require("telemetry:read"))) -> dict[str, Any]:
        d = _dev_in_scope(device_id, p)
        v = latest.get(device_id)
        if v is None:
            return {"device_id": device_id, "ts": None, "metrics": {}, "quarantined": device_id in quarantine,
                    "reason": "no verified telemetry yet"}
        return {"device_id": d.device_id, "ts": v[0], "metrics": v[1], "quarantined": device_id in quarantine}

    @app.post("/devices/{device_id}/quarantine")
    def quarantine_device(device_id: str, body: QuarantineRequest = Body(default_factory=QuarantineRequest),
                          p: Principal = Depends(require("device:quarantine"))) -> dict[str, Any]:
        _dev_in_scope(device_id, p)
        pipe.quarantine_device(device_id, actor=p.username, reason=body.reason)
        return {"device_id": device_id, "quarantined": True}

    @app.post("/devices/{device_id}/unquarantine")
    def unquarantine(device_id: str, p: Principal = Depends(require("device:quarantine"))) -> dict[str, Any]:
        _dev_in_scope(device_id, p)
        if not pipe.release(device_id, actor=p.username):
            raise HTTPException(409, detail="not_quarantined")
        return {"device_id": device_id, "quarantined": False}

    @app.post("/devices/{device_id}/rotate-key")
    def rotate_key(device_id: str, p: Principal = Depends(require("device:quarantine"))) -> dict[str, Any]:
        """Step-up (device:quarantine is a step-up permission in rbac.toml). The new key is never returned to
        the user; the device side fetches it through the service-authenticated enrolment API."""
        _dev_in_scope(device_id, p)
        v = keys.rotate(device_id)
        pipe.reset_device_state(device_id)
        audit.append(p.username, "device.rotate_key", target=device_id, detail={"version": v})
        return {"device_id": device_id, "key_version": v}

    # ------------------------------------------------------------------ service routes (simulator fleet)
    def _only(caller: str, *allowed: str) -> None:
        if caller not in allowed:
            raise HTTPException(403, detail="caller_not_allowed")

    @app.post("/ingest/internal/telemetry")
    def http_transport(batch: TelemetryBatch, caller: str = Depends(require_service("ingest"))) -> dict[str, int]:
        """Broker-less transport: the same signed envelopes MQTT would carry, verified by the same pipeline."""
        _only(caller, "simulator")
        _submit([(t, m.encode()) for t, m in batch.messages])
        return {"queued": len(batch.messages)}

    @app.post("/ingest/internal/enrol")
    def enrol(req: EnrolRequest, caller: str = Depends(require_service("ingest"))) -> dict[str, Any]:
        """Device enrolment for the simulated fleet: per-device HMAC keys (loopback, service token only)."""
        _only(caller, "simulator")
        recs = keys.export(req.device_ids)
        return {"keys": {r.device_id: [r.key.hex(), r.version] for r in recs}}

    @app.get("/ingest/internal/keys")
    def rotated(since: float = Q(0.0), caller: str = Depends(require_service("ingest"))) -> dict[str, Any]:
        _only(caller, "simulator")
        recs = keys.export(None, since=since)
        return {"keys": {r.device_id: [r.key.hex(), r.version, r.rotated_at] for r in recs if r.version > 1}}

    @app.get("/ingest/internal/quarantined")
    def quarantined_ids(caller: str = Depends(require_service("ingest"))) -> dict[str, Any]:
        """Device ids under quarantine (the simulator's attack steps honour an operator's isolation)."""
        _only(caller, "simulator", "sentinel")
        return {"device_ids": sorted(q["device_id"] for q in quarantine.list())}

    @app.post("/ingest/internal/isolate")
    def isolate(body: dict[str, Any] = Body(...), caller: str = Depends(require_service("ingest"))) -> dict[str, Any]:
        """Isolation L1-L4 from the incidents service (operator-approved there: step-up, two-person, audit). The
        reason carries the level; L3 keeps telemetry flowing (control plane only)."""
        _only(caller, "incidents")
        dev, level = str(body.get("device_id", "")), str(body.get("level", ""))
        if level not in ("L1", "L2", "L3", "L4"):
            raise HTTPException(422, detail="bad_level")
        if registry.get(dev) is None:
            raise HTTPException(404, detail="unknown_device")   # not on the live telemetry path
        actor = str(body.get("actor") or "svc:incidents")
        if dev in quarantine:
            pipe.release(dev, actor=actor)
        pipe.quarantine_device(dev, actor=actor, reason=f"isolation:{level}")
        return {"device_id": dev, "level": level, "telemetry_blocked": quarantine.blocks_telemetry(dev)}

    @app.post("/ingest/internal/release")
    def release_dev(body: dict[str, Any] = Body(...), caller: str = Depends(require_service("ingest"))) -> dict[str, Any]:
        _only(caller, "incidents")
        dev = str(body.get("device_id", ""))
        return {"device_id": dev, "released": pipe.release(dev, actor=str(body.get("actor") or "svc:incidents"))}

    @app.post("/ingest/internal/reset")
    def reset(caller: str = Depends(require_service("ingest"))) -> dict[str, Any]:
        """Demo reset (simulator /reset, admin + demo flag, audited there): release quarantines, restart seqs."""
        _only(caller, "simulator")
        released = [q["device_id"] for q in quarantine.list()]
        for d in released:
            pipe.release(d, actor="svc:simulator")
        audit.append("svc:simulator", "ingest.reset", detail={"released": len(released)})
        return {"released": len(released)}

    return app
