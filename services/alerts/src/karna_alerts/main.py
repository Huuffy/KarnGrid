"""alerts service (port 8004): operational alert rules, triage queue, SLA, suppression, dispatch, RAG rollup.
Cyber detections are owned by sentinel (19); S7 shows both feeds.

Run: .venv/Scripts/python -m uvicorn karna_alerts.main:build_app --factory --host 127.0.0.1 --port 8004
"""
from __future__ import annotations

import asyncio
import json
import time
import uuid
from contextlib import asynccontextmanager
from datetime import datetime
from typing import Any

import structlog
from fastapi import Body, Depends, HTTPException, Query as Q

from karna_common.app import create_app
from karna_common.audit import AuditLog
from karna_common.auth import Principal, require
from karna_common.bus import Bus, MemoryBus
from karna_common.lake import LakeReader
from karna_common.oltp import Oltp
from karna_common.settings import load_toml
from karna_contracts import Scope, ScopeLevel
from karna_contracts.common import Strict

from .book import OPEN, AlertBook, TransitionError
from .engine import DeviceInfo, Engine

log = structlog.get_logger("alerts")

NATIONAL = Scope(level=ScopeLevel.national, code="IN")


class ActionBody(Strict):
    note: str | None = None
    assignee: str | None = None


def load_devices(lake: LakeReader) -> dict[str, DeviceInfo]:
    kv = {r["id"]: r["voltage_kv"] for r in lake.sql_scoped("grid__substations", NATIONAL, "id, voltage_kv")}
    rows = lake.sql_scoped("fleet__device", NATIONAL, "device_id, class, criticality, site_type, site_id, region, sldc_code",
                           tail="AND live")
    return {r["device_id"]: DeviceInfo(r["device_id"], r["class"], int(r["criticality"]), r["site_id"], r["region"],
                                       r["sldc_code"], kv.get(r["site_id"]) if r["site_type"] == "substation" else None)
            for r in rows}


def build_app(oltp: Oltp | None = None, lake: LakeReader | None = None, bus: Any = None,
              devices: dict[str, DeviceInfo] | None = None, run_background: bool = True) -> Any:
    oltp = oltp or Oltp()
    lake = lake or LakeReader()
    devices = devices if devices is not None else load_devices(lake)
    bus = bus or Bus(oltp, "alerts")
    audit = AuditLog(oltp, "alerts")
    thresholds = load_toml("thresholds")
    engine = Engine(devices)
    book = AlertBook(oltp, audit, bus.publish, devices)
    reporting: set[str] = set()
    engine.hydrate([(r["device_id"], r["rule"], json.loads(r["evidence"] or "{}").get("metric")) for r in oltp.con().execute(
        "SELECT device_id, rule, evidence FROM al_alert WHERE condition_active=1 AND device_id IS NOT NULL "
        "AND state NOT IN ('resolved','closed')")])
    rollup_cache: dict[tuple[str, str], tuple[float, dict[str, Any]]] = {}

    tel_queue: list[dict[str, Any]] = []
    tel_stats = {"tel_batches": 0, "tel_msgs": 0, "tel_errors": 0}

    def process_tel(batch: list[dict[str, Any]]) -> None:
        for d in batch:
            ts = datetime.fromisoformat(str(d["ts"])).timestamp() if not isinstance(d["ts"], (int, float)) else float(d["ts"])
            reporting.add(d["device_id"])
            for s in engine.on_telemetry(d["device_id"], ts, d.get("metrics", {})):
                book.apply(s)

    async def on_tel(env) -> None:
        # thousands of messages per second: queue here, evaluate in batches in a worker thread (API stays responsive)
        if run_background:
            tel_queue.append(env.data)
        else:
            process_tel([env.data])

    work_lock = asyncio.Lock()   # telemetry batches and timers both write the book: one writer thread at a time

    async def tel_worker() -> None:
        while True:
            if tel_queue:
                batch = tel_queue[:20000]
                del tel_queue[:20000]
                try:   # never let the worker die: one failed batch (e.g. a locked DB) must not stop all evaluation
                    async with work_lock:
                        await asyncio.to_thread(process_tel, batch)
                    tel_stats["tel_batches"] += 1
                    tel_stats["tel_msgs"] += len(batch)
                except Exception as e:
                    tel_stats["tel_errors"] += 1
                    log.exception("tel_batch_failed", size=len(batch), error=str(e)[:200])
            await asyncio.sleep(0.2)

    def run_timers() -> None:
        for s in engine.check_stale():
            book.apply(s)
        book.check_sla()

    async def on_risk(env) -> None:
        for s in engine.on_risk(env.data, thresholds):
            book.apply(s)

    async def on_window(env) -> None:
        book.window(env.data, env.subject.endswith("opened"))

    async def on_task(env) -> None:
        if env.data.get("alert_id"):
            book.link(env.data["alert_id"], task_id=env.data.get("task_id"))

    async def on_incident(env) -> None:
        if env.data.get("alert_id"):
            book.link(env.data["alert_id"], incident_id=env.data.get("incident_id"))

    handlers = {"tel.state.>": on_tel, "risk.updated": on_risk, "task.window.*": on_window, "task.created": on_task,
                "incident.opened": on_incident}

    @asynccontextmanager
    async def lifespan(app):
        tasks = []
        if run_background:
            for pat, h in handlers.items():
                await bus.subscribe(pat, f"alerts-{pat}", h)

            async def timers():
                # off the event loop: a mass-stale burst (e.g. after a broker outage) writes thousands of rows, and a
                # blocked loop stops reading the NATS socket -> slow-consumer disconnect -> more stale (feedback loop)
                while True:
                    try:
                        async with work_lock:
                            await asyncio.to_thread(run_timers)
                    except Exception:
                        log.exception("timers_failed")
                    await asyncio.sleep(5)
            tasks = [asyncio.create_task(timers()), asyncio.create_task(bus.relay_forever()), asyncio.create_task(tel_worker())]
        yield
        for t in tasks:
            t.cancel()

    app = create_app("alerts", lifespan=lifespan, ready_checks={"devices": lambda: bool(devices)})
    app.state.engine, app.state.book, app.state.bus, app.state.handlers = engine, book, bus, handlers

    @app.get("/alerts/engine")
    def engine_stats(p: Principal = Depends(require("alert:read"))) -> dict[str, Any]:
        """Evaluation health: telemetry batches processed, errors, queue depth (operators see a stalled engine)."""
        return {**tel_stats, "queue": len(tel_queue), "devices_tracked": len(engine.state)}

    def scope_sql(p: Principal) -> tuple[str, list[Any]]:
        if p.scope.level == ScopeLevel.national:
            return "TRUE", []
        if p.scope.level == ScopeLevel.region:
            return "region = ?", [p.scope.code]
        return "sldc_code = ?", [p.scope.code]

    def get_scoped(alert_id: str, p: Principal) -> dict[str, Any]:
        w, prm = scope_sql(p)
        r = book.c.execute(f"SELECT * FROM al_alert WHERE alert_id=? AND {w}", [alert_id, *prm]).fetchone()
        if not r:
            raise HTTPException(404, detail="not_found")
        return dict(r)

    @app.get("/alerts")
    def list_alerts(state: str | None = Q(None, description="open|resolved|false_positive|<state>"),
                    severity: str | None = None, kind: str | None = None, sldc_code: str | None = None,
                    domain: str | None = Q(None, description="grid|its|water|ami|muni"), rule: str | None = None,
                    region: str | None = None, site_id: str | None = None, device_id: str | None = None,
                    limit: int = Q(200, le=1000), offset: int = Q(0, ge=0),
                    p: Principal = Depends(require("alert:read"))) -> dict[str, Any]:
        w, prm = scope_sql(p)
        if state == "open":
            w += f" AND state IN ({','.join('?' * len(OPEN))})"
            prm += list(OPEN)
        elif state:
            w += " AND state = ?"
            prm.append(state)
        for col, v in (("severity", severity), ("kind", kind), ("sldc_code", sldc_code), ("domain", domain), ("rule", rule),
                       ("region", region), ("site_id", site_id), ("device_id", device_id)):
            if v:
                w += f" AND {col} = ?"
                prm.append(v)
        rows = book.c.execute(f"SELECT * FROM al_alert WHERE {w} AND suppressed=0 ORDER BY CASE severity WHEN 'critical' THEN 0 "
                              f"WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END, ts_open DESC LIMIT ? OFFSET ?",
                              [*prm, limit, offset]).fetchall()
        return {"items": [dict(r) for r in rows], "provenance": "simulated"}

    @app.post("/alerts/query")
    def query_alerts(body: dict[str, Any] = Body(...), p: Principal = Depends(require("alert:read"))) -> dict[str, Any]:
        """Alerts of a set of devices (a hierarchy node below the state: owner, org unit or site), open by default.
        Scope still applies: devices outside the caller's scope simply match nothing."""
        ids = [str(x) for x in (body.get("device_ids") or [])][:20000]
        state = body.get("state", "open")
        limit = min(int(body.get("limit", 200)), 1000)
        w, prm = scope_sql(p)
        if state == "open":
            w += f" AND state IN ({','.join('?' * len(OPEN))})"
            prm += list(OPEN)
        elif state:
            w += " AND state = ?"
            prm.append(str(state))
        if body.get("domain"):
            w += " AND domain = ?"
            prm.append(str(body["domain"]))
        if not ids:
            return {"items": [], "total": 0, "by_severity": {}, "provenance": "simulated"}
        import json as _json
        w += " AND suppressed = 0 AND device_id IN (SELECT value FROM json_each(?))"   # read-only: no temp table
        prm.append(_json.dumps(ids))
        rows = book.c.execute(f"SELECT * FROM al_alert WHERE {w} ORDER BY CASE severity WHEN 'critical' THEN 0 "
                              f"WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END, ts_open DESC LIMIT ?", [*prm, limit]).fetchall()
        sev = {r[0]: r[1] for r in book.c.execute(f"SELECT severity, count(*) FROM al_alert WHERE {w} GROUP BY 1", prm)}
        return {"items": [dict(r) for r in rows], "total": sum(sev.values()), "by_severity": sev, "provenance": "simulated"}

    state_cache: dict[str, tuple[float, dict[str, Any]]] = {}

    @app.get("/alerts/device-states")
    def device_states(area: str = Q(..., pattern=r"^[A-Z0-9_]{2,8}$", description="SLDC code"),
                      p: Principal = Depends(require("hierarchy:read"))) -> dict[str, Any]:
        """Per-device RAG inside one control area (the hierarchy below the state): red/amber devices, the devices
        reporting, and open alerts per device. Out-of-scope areas answer 404 like a missing one."""
        region = next((d.region for d in devices.values() if d.sldc_code == area), None)
        if region is None or not p.sees_area(area, region):
            raise HTTPException(404, detail="not_found")
        hit = state_cache.get(area)
        if hit and time.time() - hit[0] < 5:
            return hit[1]
        mine = {k for k, d in devices.items() if d.sldc_code == area}
        drag = book.device_rag(tuple(thresholds["rollup"].get("exclude_rules", ())))
        open_n = {r[0]: r[1] for r in book.c.execute(
            f"SELECT device_id, count(*) FROM al_alert WHERE sldc_code = ? AND device_id IS NOT NULL AND suppressed = 0 "
            f"AND state IN ({','.join('?' * len(OPEN))}) GROUP BY 1", [area, *OPEN])}
        out = {"area": area, "evaluated_at": time.time(), "live_devices": len(mine),
               "rag": {k: v for k, v in drag.items() if k in mine and v != "green"},
               "reporting": sorted(k for k in mine if k in reporting),
               "open_alerts": {k: v for k, v in open_n.items() if k in mine}}
        state_cache[area] = (time.time(), out)
        return out

    @app.get("/alerts/groups")
    def groups(domain: str | None = Q(None, description="grid|its|water|ami|muni"), limit: int = Q(30, le=200),
               p: Principal = Depends(require("alert:read"))) -> dict[str, Any]:
        """Open alerts grouped into failure clusters (rule x target) instead of one row per device."""
        w, prm = scope_sql(p)
        w += f" AND state IN ({','.join('?' * len(OPEN))}) AND rule != 'SITE'"
        prm += list(OPEN)
        if domain:
            w += " AND domain = ?"
            prm.append(domain)
        sev = "CASE severity WHEN 'critical' THEN 1 WHEN 'high' THEN 2 WHEN 'medium' THEN 3 WHEN 'low' THEN 4 ELSE 5 END"
        rows = book.c.execute(
            f"SELECT rule, coalesce(domain,'grid') AS domain, max(title) AS title, count(*) AS alerts, "
            f"count(DISTINCT sldc_code) AS areas, group_concat(DISTINCT sldc_code) AS area_codes, min({sev}) AS worst, "
            f"min(ts_open) AS oldest, sum(sla_breached) AS sla_breached, sum(CASE WHEN task_id IS NOT NULL THEN 1 ELSE 0 END) AS dispatched "
            f"FROM al_alert WHERE {w} GROUP BY 1, 2 ORDER BY worst, alerts DESC LIMIT ?", [*prm, limit]).fetchall()
        names = {1: "critical", 2: "high", 3: "medium", 4: "low", 5: "info"}
        out = []
        for r in rows:
            d = dict(r)
            d["worst"] = names[d["worst"]]
            d["area_codes"] = sorted((d["area_codes"] or "").split(","))[:12]
            d["sample_devices"] = [x[0] for x in book.c.execute(
                f"SELECT device_id FROM al_alert WHERE {w} AND rule=? AND coalesce(domain,'grid')=? AND device_id IS NOT NULL "
                f"ORDER BY {sev}, ts_open LIMIT 40", [*prm, d["rule"], d["domain"]])]
            out.append(d)
        return {"groups": out}

    @app.post("/alerts/groups/ack")
    def ack_group(body: dict[str, Any] = Body(...), p: Principal = Depends(require("alert:act"))) -> dict[str, Any]:
        """Acknowledge every new alert of one failure cluster (rule x target) in scope; each transition is audited."""
        w, prm = scope_sql(p)
        ids = [r[0] for r in book.c.execute(
            f"SELECT alert_id FROM al_alert WHERE {w} AND state='new' AND rule=? AND coalesce(domain,'grid')=? LIMIT 2000",
            [*prm, str(body.get("rule")), str(body.get("domain"))])]
        done = 0
        for aid in ids:
            try:
                book.transition(aid, "ack", p.username, body.get("note") or "acknowledged as a cluster")
                done += 1
            except TransitionError:
                pass
        return {"acknowledged": done}

    @app.get("/alerts/stats")
    def stats(p: Principal = Depends(require("alert:read"))) -> dict[str, Any]:
        w, prm = scope_sql(p)
        by = book.c.execute(f"SELECT state, severity, count(*) n FROM al_alert WHERE {w} AND suppressed=0 GROUP BY 1,2", prm).fetchall()
        breached = book.c.execute(f"SELECT count(*) FROM al_alert WHERE {w} AND sla_breached=1 AND state IN ('new','ack')", prm).fetchone()[0]
        return {"by_state_severity": [dict(r) for r in by], "sla_breached_open": breached}

    @app.get("/alerts/domains")
    def by_domain(p: Principal = Depends(require("alert:read"))) -> dict[str, Any]:
        """Per target domain: open alerts by severity (failures and anomalies), resolved count, MTTR."""
        w, prm = scope_sql(p)
        out: dict[str, Any] = {}
        for r in book.c.execute(f"SELECT coalesce(domain, 'grid') d, severity, state, count(*) n, avg(ts_resolved - ts_open) mttr "
                                f"FROM al_alert WHERE {w} AND suppressed=0 GROUP BY 1, 2, 3", prm):
            d = out.setdefault(r["d"], {"open": {}, "resolved": 0, "mttr_s": None, "_m": []})
            if r["state"] in ("resolved", "false_positive"):
                d["resolved"] += r["n"]
                if r["mttr"] is not None:
                    d["_m"].append((r["mttr"], r["n"]))
            else:
                d["open"][r["severity"]] = d["open"].get(r["severity"], 0) + r["n"]
        for d in out.values():
            m = d.pop("_m")
            d["mttr_s"] = round(sum(a * n for a, n in m) / sum(n for _, n in m), 1) if m else None
        return out

    @app.get("/alerts/{alert_id}")
    def get_alert(alert_id: str, p: Principal = Depends(require("alert:read"))) -> dict[str, Any]:
        a = get_scoped(alert_id, p)
        a["reviews"] = [dict(r) for r in book.c.execute("SELECT * FROM al_review WHERE alert_id=? ORDER BY ts", (alert_id,))]
        a["children"] = [dict(r) for r in book.c.execute("SELECT alert_id, rule, severity, device_id, title FROM al_alert "
                                                          "WHERE parent_id=?", (alert_id,))]
        return a

    @app.post("/alerts/{alert_id}/dispatch")
    def dispatch(alert_id: str, p: Principal = Depends(require("task:act"))) -> dict[str, Any]:
        a = get_scoped(alert_id, p)
        if a["task_id"]:
            raise HTTPException(409, detail="already_dispatched")
        req = {"request_id": f"TR-{uuid.uuid4().hex[:10]}", "alert_id": alert_id, "asset_id": a["site_id"],
               "device_id": a["device_id"], "site_id": a["site_id"], "kind": "incident", "priority": a["severity"],
               "sla_due": a["sla_due"], "title": a["title"], "region": a["region"], "sldc_code": a["sldc_code"],
               "requested_by": p.username}
        bus.publish("task.requested", req, region=a["region"], sldc_code=a["sldc_code"])
        book.link(alert_id, task_id=f"pending:{req['request_id']}")
        audit.append(p.username, "ALERT_DISPATCH", target=alert_id, detail={"request_id": req["request_id"]})
        return req

    @app.post("/alerts/{alert_id}/{action}")
    def act(alert_id: str, action: str, body: ActionBody | None = Body(default=None),
            p: Principal = Depends(require("alert:act"))) -> dict[str, Any]:
        get_scoped(alert_id, p)
        try:
            return book.transition(alert_id, action, p.username, body.note if body else None, body.assignee if body else None)
        except TransitionError as e:
            raise HTTPException(409, detail=str(e)) from None

    @app.get("/rollup")
    def rollup(p: Principal = Depends(require("hierarchy:read"))) -> dict[str, Any]:
        key = (p.scope.level, p.scope.code)
        hit = rollup_cache.get(key)
        if hit and time.time() - hit[0] < 5:   # rollup over 35k devices: cached 5 s per scope
            return hit[1]
        mine = {k: d for k, d in devices.items() if p.sees_area(d.sldc_code, d.region)}
        nodes = book.rollup(mine, reporting, thresholds["rollup"])
        out = {"nodes": nodes, "evaluated_at": time.time(), "live_devices": len(mine),
               "reporting": sum(1 for k in mine if k in reporting)}
        rollup_cache[key] = (time.time(), out)
        return out

    @app.get("/rules")
    def rules(p: Principal = Depends(require("alert:read"))) -> list[dict[str, Any]]:
        return engine.rules

    return app
