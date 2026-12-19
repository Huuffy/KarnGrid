"""compliance service (port 8009): the 50 CERT-In controls evaluated per scope from real evidence, scores rolled up
NLDC -> RLDC -> SLDC, attestations with uploads, NTP drift (w32tm / ntplib), the ATT&CK for ICS monitoring-coverage
matrix, the ASVS 5.0 self-assessment, the precautions catalogue crosswalk and grid-stability KPI context.

Run: .venv/Scripts/python -m uvicorn karna_compliance.main:build_app --factory --host 127.0.0.1 --port 8009
Subscribes connector.loaded (feed freshness, MON-06) and incident.> (re-evaluate IR controls).
"""
from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
from datetime import datetime
from pathlib import Path
from typing import Any, Callable

import httpx
import structlog
from fastapi import Depends, File, Form, HTTPException, Query as Q, UploadFile

from karna_common.app import create_app
from karna_common.audit import AuditLog
from karna_common.auth import Principal, require
from karna_common.bus import Bus, payload
from karna_common.lake import LakeReader
from karna_common.oltp import Oltp
from karna_common.service_auth import service_headers
from karna_common.settings import SERVICE_PORTS, get_settings, load_toml

from . import evidence
from .domain import Clock, ComplianceService, NotFound, Unavailable
from .ntp import Sampler

log = structlog.get_logger("compliance")
MAX_DOC = 20 * 1024 * 1024


def http_ir_fetch(url: str | None = None) -> Callable[[], dict[str, Any] | None]:
    base = url or f"http://127.0.0.1:{SERVICE_PORTS['incidents']}"

    def fetch() -> dict[str, Any] | None:
        try:
            r = httpx.get(f"{base}/internal/ir-evidence", headers=service_headers("compliance", "incidents"), timeout=10)
            return r.json() if r.status_code == 200 else None
        except httpx.HTTPError:
            return None
    return fetch


def build_app(oltp: Oltp | None = None, lake: LakeReader | None = None, bus: Any | None = None, clock: Clock | None = None,
              sampler: Sampler | None = None, ir_fetch: Callable[[], dict[str, Any] | None] | None = None,
              doc_dir: Path | None = None, jobs: bool = True) -> Any:
    s = get_settings()
    oltp = oltp or Oltp()
    lake = lake or LakeReader()
    bus = bus if bus is not None else Bus(oltp, "compliance")
    cfg = load_toml("thresholds")["compliance"]
    svc = ComplianceService(oltp, AuditLog(oltp, "compliance"), lake, cfg, sampler or Sampler(), ir_fetch or http_ir_fetch(),
                            doc_dir or (s.root / "store" / "evidence" / "compliance"), clock)
    dirty = asyncio.Event()

    async def _handle(env: Any) -> None:
        if env.subject == "connector.loaded":
            await asyncio.to_thread(svc.on_connector_loaded, payload(env))
        dirty.set()

    async def _evaluator(stop: asyncio.Event) -> None:
        dirty.set()  # evaluate at start
        while not stop.is_set():
            try:
                await asyncio.wait_for(dirty.wait(), timeout=cfg["evaluation_interval_s"])
            except asyncio.TimeoutError:
                pass
            dirty.clear()
            try:
                await asyncio.to_thread(svc.evaluate, "schedule")
            except Exception:
                log.exception("evaluation_failed")
            try:
                await asyncio.wait_for(stop.wait(), timeout=60)  # debounce bursts of events
            except asyncio.TimeoutError:
                pass

    async def _ntp(stop: asyncio.Event) -> None:
        while not stop.is_set():
            try:
                await asyncio.to_thread(svc.sample_ntp)
            except Exception:
                log.exception("ntp_failed")
            try:
                await asyncio.wait_for(stop.wait(), timeout=cfg["ntp_sample_interval_s"])
            except asyncio.TimeoutError:
                pass

    @asynccontextmanager
    async def lifespan(app: Any):
        stop, tasks = asyncio.Event(), []
        if jobs:
            await bus.subscribe("connector.loaded", "compliance.connectors", _handle)
            await bus.subscribe("incident.>", "compliance.incidents", _handle)
            tasks = [asyncio.create_task(_evaluator(stop)), asyncio.create_task(_ntp(stop)),
                     asyncio.create_task(bus.relay_forever())]
        yield
        stop.set()
        for t in tasks:
            t.cancel()

    app = create_app("compliance", ready_checks={"oltp": lambda: oltp.con().execute("SELECT 1").fetchone() is not None},
                     lifespan=lifespan)
    app.state.svc = svc

    def call(fn: Any, *a: Any, **kw: Any) -> Any:
        try:
            return fn(*a, **kw)
        except NotFound:
            raise HTTPException(404, detail="not_found") from None
        except Unavailable as e:
            raise HTTPException(503, detail={"status": "not_evaluated", "reason": str(e)}) from None
        except ValueError as e:
            raise HTTPException(422, detail=str(e)) from None

    def scope_of(p: Principal, scope: str | None) -> tuple[str, str, str | None]:
        return call(svc.resolve_scope, p, scope)

    # ---------------- controls and scores
    @app.get("/controls")
    def controls(_: Principal = Depends(require("compliance:read"))) -> list[dict[str, Any]]:
        return svc.controls()

    @app.post("/evaluate")
    def evaluate(p: Principal = Depends(require("compliance:attest"))) -> dict[str, Any]:
        return call(svc.evaluate, p.username)

    @app.get("/scores")
    def scores(scope: str | None = Q(default=None, max_length=8), p: Principal = Depends(require("compliance:read"))) -> dict[str, Any]:
        _, sid, _ = scope_of(p, scope)
        return svc.scores(sid)

    @app.get("/scores/tree")
    def tree(p: Principal = Depends(require("compliance:read"))) -> dict[str, Any]:
        return svc.tree(p)

    @app.get("/scores/csf")
    def csf(scope: str | None = Q(default=None, max_length=8), p: Principal = Depends(require("compliance:read"))) -> dict[str, Any]:
        _, sid, _ = scope_of(p, scope)
        return svc.csf_rollup(sid)

    @app.get("/evaluations")
    def evaluations(scope: str | None = Q(default=None, max_length=8), p: Principal = Depends(require("compliance:read"))) -> dict[str, Any]:
        _, sid, _ = scope_of(p, scope)
        run = svc.latest_run()
        rows = [dict(r) for r in svc.oltp.con().execute(
            "SELECT control_id, status, score, ts FROM cp_evaluation WHERE run_id=? AND scope_id=? ORDER BY control_id",
            (run, sid))] if run else []
        return {"scope": sid, "run_id": run, "rows": rows}

    @app.get("/evidence/{control_id}")
    def evidence_ep(control_id: str, scope: str | None = Q(default=None, max_length=8),
                    p: Principal = Depends(require("compliance:read"))) -> dict[str, Any]:
        _, sid, _ = scope_of(p, scope)
        return call(svc.evidence_for, control_id, sid)

    # ---------------- attestations
    @app.get("/attestations")
    def attestations(p: Principal = Depends(require("compliance:read"))) -> list[dict[str, Any]]:
        return svc.list_attestations(p)

    @app.post("/attestations", status_code=201)
    async def attest(control_id: str = Form(..., pattern=r"^[A-Z]{2,3}-\d{2}$"), statement: str = Form(..., min_length=5, max_length=2000),
                     valid_until: datetime = Form(...), scope: str | None = Form(default=None, max_length=8),
                     document: UploadFile | None = File(default=None),
                     p: Principal = Depends(require("compliance:attest"))) -> dict[str, Any]:
        doc = None
        if document is not None:
            data = await document.read(MAX_DOC + 1)
            if len(data) > MAX_DOC:
                raise HTTPException(413, detail="document too large (20 MB)")
            doc = (Path(document.filename or "attestation.bin").name[:200], data)
        return await asyncio.to_thread(call, svc.add_attestation, p, control_id, scope, statement, valid_until.timestamp(), doc)

    @app.post("/attestations/{aid}/revoke")
    def revoke(aid: str, p: Principal = Depends(require("compliance:attest"))) -> dict[str, Any]:
        return call(svc.revoke_attestation, p, aid)

    # ---------------- monitoring coverage, NTP
    @app.get("/coverage")
    def coverage(scope: str | None = Q(default=None, max_length=8), p: Principal = Depends(require("compliance:read"))) -> dict[str, Any]:
        st, sid, _ = scope_of(p, scope)
        try:
            rows = evidence.fleet_by_area(svc.lake, cfg)
        except evidence.EvidenceError as e:
            raise HTTPException(503, detail={"status": "not_evaluated", "reason": str(e)}) from None
        fleet = evidence.sum_rows(svc._area_rows(rows, st, sid))
        out = svc.coverage_for(fleet)
        children = []
        if st != "sldc":
            keys = sorted({(r["region"], r["sldc_code"]) for r in svc._area_rows(rows, st, sid)}, key=str)
            groups = sorted({k[0] for k in keys if k[0]}) if st == "nldc" else [k[1] for k in keys]
            for g in groups:
                sub = [r for r in rows if (r["region"] == g if st == "nldc" else r["sldc_code"] == g)]
                children.append({"scope": g, **svc.coverage_summary(evidence.sum_rows(sub))})
        return {"scope": sid, "provenance": "real ATT&CK for ICS model x synthetic fleet", **out, "children": children}

    @app.get("/ntp")
    def ntp(limit: int = Q(default=100, le=1000), _: Principal = Depends(require("compliance:read"))) -> dict[str, Any]:
        rows = [dict(r) for r in svc.oltp.con().execute("SELECT * FROM cp_ntp_drift_sample ORDER BY ts DESC LIMIT ?", (limit,))]
        return {"latest": svc.ntp_latest(), "servers": cfg["ntp_servers"], "warn_ms": cfg["ntp_warn_ms"],
                "crit_ms": cfg["ntp_crit_ms"], "samples": rows}

    @app.post("/ntp/sample")
    def ntp_sample(_: Principal = Depends(require("compliance:attest"))) -> list[dict[str, Any]]:
        return svc.sample_ntp()

    @app.get("/feeds")
    def feeds(_: Principal = Depends(require("compliance:read"))) -> list[dict[str, Any]]:
        return svc.feeds()

    # ---------------- reference views
    @app.get("/asvs")
    def asvs(_: Principal = Depends(require("compliance:read"))) -> dict[str, Any]:
        return svc.asvs()

    @app.get("/catalog/controls")
    def catalog(framework: str | None = Q(default=None, pattern=r"^[a-z0-9\-]+$"), q: str | None = Q(default=None, max_length=80),
                limit: int = Q(default=100, le=1000), offset: int = Q(default=0, ge=0),
                _: Principal = Depends(require("compliance:read"))) -> dict[str, Any]:
        return svc.catalog(framework, q, limit, offset)

    @app.get("/catalog/controls/{uid}")
    def catalog_item(uid: str, _: Principal = Depends(require("compliance:read"))) -> dict[str, Any]:
        return call(svc.catalog_item, uid)

    @app.get("/kpi/grid-stability")
    def grid_kpi(days: int = Q(default=365, ge=7, le=2000), _: Principal = Depends(require("compliance:read"))) -> dict[str, Any]:
        return svc.grid_kpi(days)

    @app.get("/advisories")
    def advisories(limit: int = Q(default=50, le=500), _: Principal = Depends(require("compliance:read"))) -> list[dict[str, Any]]:
        return svc.advisories(limit)

    return app
