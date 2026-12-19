"""maintenance service (port 8006): work orders (scheduled / predictive / incident), crews and masked rosters,
nearest-crew dispatch, GraphHopper routing (labelled straight-line estimate when it is down), Gantt, calendar,
summary, the field task flow and maintenance windows.

Run: .venv/Scripts/python -m uvicorn karna_maintenance.main:build_app --factory --host 127.0.0.1 --port 8006
Subscribes risk.updated (M33/M34 REC-1/M12/M13 -> predictive work orders) and task.requested (alerts S7 dispatch,
incident playbook field steps); publishes task.created|updated|closed and task.window.opened|closed.
"""
from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Literal

import structlog
from fastapi import Depends, File, Form, HTTPException, Query as Q, UploadFile
from pydantic import Field

from karna_common.app import create_app
from karna_common.audit import AuditLog
from karna_common.auth import Principal, require
from karna_common.bus import Bus, payload
from karna_common.lake import LakeReader
from karna_common.oltp import Oltp
from karna_common.service_auth import require_service
from karna_common.settings import get_settings, load_toml
from karna_contracts.common import Strict
from karna_security.fieldcrypto import FieldCrypto

from .domain import PLANS, Clock, Conflict, MaintenanceService, NotEvaluated, NotFound
from .routing import Router

log = structlog.get_logger("maintenance")
MAX_PHOTO = 15 * 1024 * 1024
Prio = Literal["critical", "high", "medium", "low"]


class WorkOrderIn(Strict):
    kind: Literal["scheduled", "incident"]
    title: str = Field(min_length=3, max_length=200)
    description: str = Field(default="", max_length=4000)
    device_id: str | None = Field(default=None, max_length=64)
    site_id: str | None = Field(default=None, max_length=64)
    plan_id: str | None = Field(default=None, max_length=32)
    priority: Prio = "medium"
    start: datetime | None = None
    end: datetime | None = None
    due: datetime | None = None
    depends_on: list[str] = Field(default_factory=list, max_length=20)
    incident_id: str | None = Field(default=None, max_length=64)


class PlanGenerateIn(Strict):
    site_id: str = Field(min_length=2, max_length=64)
    start: datetime
    crew_id: str | None = Field(default=None, max_length=32)


class AssignIn(Strict):
    crew_id: str = Field(min_length=3, max_length=32)


class ReasonIn(Strict):
    reason: str = Field(min_length=3, max_length=500)


class StartIn(Strict):
    lon: float | None = Field(default=None, ge=60, le=100)
    lat: float | None = Field(default=None, ge=5, le=40)


class ChecklistItem(Strict):
    item: str = Field(min_length=1, max_length=200)
    done: bool
    value: str | None = Field(default=None, max_length=200)


class ChecklistIn(Strict):
    items: list[ChecklistItem] = Field(default_factory=list, max_length=50)
    readings: dict[str, float] = Field(default_factory=dict)


class WindowIn(Strict):
    device_id: str | None = Field(default=None, max_length=64)
    site_id: str | None = Field(default=None, max_length=64)
    start: datetime
    end: datetime
    reason: str = Field(min_length=3, max_length=300)


class BindIn(Strict):
    username: str = Field(min_length=3, max_length=64, pattern=r"^[a-z0-9._-]+$")


def _lonlat(s: str) -> tuple[float, float]:
    try:
        lon, lat = (float(x) for x in s.split(","))
    except ValueError:
        raise HTTPException(422, detail="expected lon,lat") from None
    g = load_toml("thresholds")["geo"]
    if not (g["lon_min"] <= lon <= g["lon_max"] and g["lat_min"] <= lat <= g["lat_max"]):
        raise HTTPException(422, detail="point outside India (expected lon,lat order)")
    return lon, lat


def build_app(oltp: Oltp | None = None, lake: LakeReader | None = None, bus: Any | None = None, clock: Clock | None = None,
              router: Router | None = None, photo_dir: Path | None = None, jobs: bool = True) -> Any:
    s = get_settings()
    oltp = oltp or Oltp()
    lake = lake or LakeReader()
    bus = bus if bus is not None else Bus(oltp, "maintenance")
    th = load_toml("thresholds")
    router = router or Router(th["maintenance"]["graphhopper_url"], th["maintenance"]["est_speed_kmh"])
    svc = MaintenanceService(oltp, AuditLog(oltp, "maintenance"), bus, lake, FieldCrypto.from_dir(s.keys_dir), router, th, clock)
    photos = photo_dir or (s.root / "store" / "evidence" / "maintenance")

    async def _handle(env: Any) -> None:
        try:
            if env.subject == "risk.updated":
                await asyncio.to_thread(svc.on_risk, payload(env), env.region, env.sldc_code, env.id)
            elif env.subject == "task.requested":
                await asyncio.to_thread(svc.on_request, payload(env), env.region, env.sldc_code)
        except Exception:
            log.exception("event_failed", subject=env.subject)

    @asynccontextmanager
    async def lifespan(app: Any):
        tasks = []
        if jobs:
            try:
                n = await asyncio.to_thread(svc.ensure_field_bindings)
                log.info("field_bindings", created=n)
            except Exception as e:
                log.warning("field_bindings_failed", error=str(e))
            await bus.subscribe("risk.updated", "maintenance.risk", _handle)
            await bus.subscribe("task.requested", "maintenance.requests", _handle)
            tasks.append(asyncio.create_task(bus.relay_forever()))
        yield
        for t in tasks:
            t.cancel()

    app = create_app("maintenance", ready_checks={"oltp": lambda: oltp.con().execute("SELECT 1").fetchone() is not None},
                     lifespan=lifespan)
    app.state.svc = svc

    def call(fn: Any, *a: Any, **kw: Any) -> Any:
        try:
            return fn(*a, **kw)
        except NotFound:
            raise HTTPException(404, detail="not_found") from None
        except Conflict as e:
            raise HTTPException(409, detail=str(e)) from None
        except NotEvaluated as e:
            raise HTTPException(503, detail={"status": "not_evaluated", "reason": str(e)}) from None
        except ValueError as e:
            raise HTTPException(422, detail=str(e)) from None

    # ---------------- work orders
    @app.get("/items")
    def items(device_id: str | None = None, source: str | None = None,
              state: Literal["open", "overdue", "done", "all"] = "open",
              kind: Literal["scheduled", "predictive", "incident"] | None = None, crew_id: str | None = None,
              limit: int = Q(default=500, le=5000), p: Principal = Depends(require("task:read"))) -> list[dict[str, Any]]:
        return svc.items(p, device_id=device_id, source=source, state=state, kind=kind, crew_id=crew_id, limit=limit)

    @app.get("/tasks")
    def tasks(p: Principal = Depends(require("task:read"))) -> list[dict[str, Any]]:
        """Open work orders with SLA timers, most urgent first."""
        rows = svc.items(p, device_id=None, source=None, state="open", kind=None, crew_id=None, limit=5000)
        return sorted(rows, key=lambda r: (r["sla_seconds_left"] is None, r["sla_seconds_left"] or 0))

    @app.post("/items", status_code=201)
    def create_item(body: WorkOrderIn, p: Principal = Depends(require("task:act"))) -> dict[str, Any]:
        d = body.model_dump()
        return call(svc.create, p.username, **d, source="operator", principal=p)

    @app.get("/items/{wid}")
    def item(wid: str, p: Principal = Depends(require("task:read"))) -> dict[str, Any]:
        wo = call(svc.get, p, wid)
        wo["events"] = [dict(r) for r in svc.oltp.con().execute(
            "SELECT ts, actor, action, detail FROM mt_task_event WHERE wo_id=? ORDER BY id", (wid,))]
        return wo

    @app.post("/items/{wid}/assign")
    def assign(wid: str, body: AssignIn, p: Principal = Depends(require("task:act"))) -> dict[str, Any]:
        return call(svc.assign, p, wid, body.crew_id)

    @app.post("/items/{wid}/dispatch")
    def dispatch(wid: str, p: Principal = Depends(require("task:act"))) -> dict[str, Any]:
        return call(svc.dispatch, p.username, wid, p)

    @app.post("/items/{wid}/accept")
    def accept(wid: str, p: Principal = Depends(require("task:act"))) -> dict[str, Any]:
        return call(svc.accept, p, wid)

    @app.post("/items/{wid}/cancel")
    def cancel(wid: str, body: ReasonIn, p: Principal = Depends(require("task:act"))) -> dict[str, Any]:
        return call(svc.cancel, p, wid, body.reason)

    @app.get("/plans")
    def plans(_: Principal = Depends(require("task:read"))) -> dict[str, Any]:
        return PLANS

    @app.post("/plans/{plan_id}/generate", status_code=201)
    def generate(plan_id: str, body: PlanGenerateIn, p: Principal = Depends(require("task:act"))) -> list[dict[str, Any]]:
        """Scheduled work orders for every device of the plan's classes at a site, sequenced back to back."""
        plan = svc.plans.get(plan_id)
        if plan is None:
            raise HTTPException(404, detail="not_found")
        from karna_common.lake import Query
        devs = call(svc._scoped, "fleet__device", p.scope, Query(
            columns=["device_id", "class"], where="site_id = ? AND class IN (SELECT unnest(?))",
            params=[body.site_id, plan["device_classes"]], order_by="device_id", limit=200))
        if not devs:
            raise HTTPException(404, detail="no devices of this plan at the site (or out of scope)")
        out, t = [], body.start.timestamp()
        prev = None
        for d in devs:
            wo = call(svc.create, p.username, kind="scheduled", title=f"{plan['name']}: {d['device_id']}", device_id=d["device_id"],
                      plan_id=plan_id, start=t, priority="medium", depends_on=[prev] if prev else [], source=f"plan:{plan_id}",
                      principal=p)
            if body.crew_id:
                wo = call(svc.assign, p, wo["id"], body.crew_id)
            out.append(wo)
            prev, t = wo["id"], t + plan["duration_h"] * 3600
        return out

    # ---------------- views
    @app.get("/summary")
    def summary(p: Principal = Depends(require("task:read"))) -> dict[str, Any]:
        return svc.summary(p)

    @app.get("/calendar")
    def calendar(month: str = Q(..., pattern=r"^\d{4}-(0[1-9]|1[0-2])$"), p: Principal = Depends(require("task:read"))) -> dict[str, Any]:
        return svc.calendar(p, month)

    @app.get("/gantt")
    def gantt(frm: datetime | None = Q(default=None, alias="from"), to: datetime | None = None, crew_id: str | None = None,
              p: Principal = Depends(require("task:read"))) -> dict[str, Any]:
        now = datetime.fromtimestamp(svc.clock.now(), timezone.utc)
        f = (frm or now - timedelta(days=7)).timestamp()
        t = (to or now + timedelta(days=30)).timestamp()
        if t <= f or t - f > 400 * 86400:
            raise HTTPException(422, detail="bad window")
        return svc.gantt(p, f, t, crew_id)

    @app.get("/predictive")
    def predictive(limit: int = Q(default=100, le=1000), p: Principal = Depends(require("task:read"))) -> list[dict[str, Any]]:
        return svc.predictive(p, limit)

    # ---------------- crews and routing
    @app.get("/crews")
    def crews(near: str | None = None, skill: str | None = Q(default=None, pattern=r"^[a-z0-9]+$"),
              limit: int = Q(default=50, le=500), p: Principal = Depends(require("task:read"))) -> list[dict[str, Any]]:
        return call(svc.crews, p, near=_lonlat(near) if near else None, skill=skill, limit=limit)

    @app.get("/crews/{crew_id}")
    def crew(crew_id: str, p: Principal = Depends(require("task:read"))) -> dict[str, Any]:
        return call(svc.crew_detail, p, crew_id)

    @app.get("/crews/{crew_id}/roster")
    def roster(crew_id: str, p: Principal = Depends(require("task:read"))) -> dict[str, Any]:
        return call(svc.roster, p, crew_id, False)

    @app.get("/crews/{crew_id}/roster/reveal")
    def roster_reveal(crew_id: str, p: Principal = Depends(require("crew:pii:read"))) -> dict[str, Any]:
        """Unmasked synthetic phone numbers; every call is audit-logged (pii.decrypt)."""
        return call(svc.roster, p, crew_id, True)

    @app.post("/crews/{crew_id}/members")
    def bind(crew_id: str, body: BindIn, p: Principal = Depends(require("task:act"))) -> dict[str, Any]:
        if call(svc.crew, crew_id, p.scope) is None:
            raise HTTPException(404, detail="not_found")
        return svc.bind(p.username, body.username, crew_id)

    @app.get("/route")
    def route(frm: str = Q(..., alias="from", description="lon,lat"), to: str = Q(..., description="lon,lat"),
              _: Principal = Depends(require("task:read"))) -> dict[str, Any]:
        return svc.router.route(_lonlat(frm), _lonlat(to))

    # ---------------- field app (S18)
    @app.get("/my-tasks")
    def my_tasks(p: Principal = Depends(require("task:act:own"))) -> dict[str, Any]:
        return svc.my_tasks(p)

    @app.post("/tasks/{wid}/start")
    def start(wid: str, body: StartIn, p: Principal = Depends(require("task:act:own"))) -> dict[str, Any]:
        pos = (body.lon, body.lat) if body.lon is not None and body.lat is not None else None
        return call(svc.start, p, wid, pos)

    @app.post("/tasks/{wid}/checklist")
    def checklist(wid: str, body: ChecklistIn, p: Principal = Depends(require("task:act:own"))) -> dict[str, Any]:
        return call(svc.checklist, p, wid, [i.model_dump() for i in body.items], body.readings)

    @app.post("/tasks/{wid}/close")
    async def close(wid: str, signature_sha256: str = Form(..., pattern=r"^[0-9a-f]{64}$"),
                    note: str = Form(default="", max_length=2000), photo: UploadFile | None = File(default=None),
                    p: Principal = Depends(require("task:act:own"))) -> dict[str, Any]:
        data = None
        if photo is not None:
            data = await photo.read(MAX_PHOTO + 1)
            if len(data) > MAX_PHOTO:
                raise HTTPException(413, detail="photo too large")
        return await asyncio.to_thread(call, svc.close, p, wid, photo=data, signature_sha256=signature_sha256, note=note,
                                       photo_dir=photos)

    # ---------------- maintenance windows
    @app.get("/windows")
    def windows(active: bool = False, p: Principal = Depends(require("task:read"))) -> list[dict[str, Any]]:
        return svc.windows(p, active)

    @app.post("/windows", status_code=201)
    def open_window(body: WindowIn, p: Principal = Depends(require("task:act"))) -> dict[str, Any]:
        if not body.device_id and not body.site_id:
            raise HTTPException(422, detail="device_id or site_id required")
        return call(svc.open_window, p.username, device_id=body.device_id, site_id=body.site_id, start=body.start,
                    end=body.end, reason=body.reason, principal=p)

    @app.post("/windows/{win_id}/close")
    def close_window(win_id: str, p: Principal = Depends(require("task:act"))) -> dict[str, Any]:
        return call(svc.close_window, p.username, win_id, False, p)

    @app.get("/internal/windows/active")
    def active_windows(_: str = Depends(require_service("maintenance"))) -> list[dict[str, Any]]:
        """For alerts' suppression on (re)start; the live path is the task.window.* events."""
        return svc.windows(None, True)

    return app
