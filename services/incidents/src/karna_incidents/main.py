"""incidents service (port 8005): incident lifecycle, CERT-In 20 categories, 6 h / 24 h clocks, playbooks,
evidence with custody and Merkle root, CERT-In report (ReportLab PDF, email drafted only), RCA, lessons, C-CMP,
drills, attribution and the real grid-event history.

Run: .venv/Scripts/python -m uvicorn karna_incidents.main:build_app --factory --host 127.0.0.1 --port 8005
Subscribes alert.> (escalations) and cyber.story.* (sentinel reportable stories); publishes incident.*,
task.requested (field steps) and ledger.append (IncidentNotary). No automatic actuation, never sends email.
"""
from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
from datetime import datetime
from pathlib import Path
from typing import Any, Literal

import structlog
from fastapi import Depends, File, Form, HTTPException, Query as Q, UploadFile
from fastapi.responses import Response
from pydantic import Field

from karna_common.app import create_app
from karna_common.audit import AuditLog
from karna_common.auth import Principal, require
from karna_common.bus import Bus, payload
from karna_common.lake import LakeReader, Query
from karna_common.oltp import Oltp
from karna_common.service_auth import require_service
from karna_common.settings import get_settings, load_toml
from karna_contracts.common import Strict
from karna_security.fieldcrypto import FieldCrypto

from . import catalog as catalog_mod
from . import certin as certin_mod
from . import isolation as isolation_mod
from .domain import Clock, Conflict, IncidentService, IrConfig, NotFound
from .lakeviews import NATIONAL, NotEvaluated, missing_views, not_evaluated, scoped

log = structlog.get_logger("incidents")
MAX_EVIDENCE = 50 * 1024 * 1024
Sev = Literal["info", "low", "medium", "high", "critical"]


class IncidentIn(Strict):
    title: str = Field(min_length=3, max_length=200)
    summary: str = Field(default="", max_length=4000)
    severity: Sev = "high"
    techniques: list[str] = Field(default_factory=list, max_length=50)
    device_ids: list[str] = Field(default_factory=list, max_length=200)
    certin_category: int | None = Field(default=None, ge=1, le=20)
    occurred_at: datetime | None = None
    detected_at: datetime | None = None
    noticed_at: datetime | None = None
    is_sabotage: bool = False
    on_protected_system: bool = False
    on_critical_system: bool | None = None
    alert_id: str | None = Field(default=None, max_length=96)
    owner: str | None = Field(default=None, max_length=120)


class IncidentPatch(Strict):
    title: str | None = Field(default=None, max_length=200)
    summary: str | None = Field(default=None, max_length=4000)
    severity: Sev | None = None
    owner: str | None = Field(default=None, max_length=120)
    certin_category: int | None = Field(default=None, ge=1, le=20)
    is_sabotage: bool | None = None
    on_protected_system: bool | None = None
    on_critical_system: bool | None = None
    is_cyber_crisis: bool | None = None


class StatusIn(Strict):
    status: Literal["triage", "contained", "eradicated", "recovered", "closed"]
    note: str = Field(default="", max_length=1000)


class MilestoneIn(Strict):
    ref: str | None = Field(default=None, max_length=120)
    at: datetime | None = None


class StepIn(Strict):
    status: Literal["done", "skipped", "in_progress"]
    note: str | None = Field(default=None, max_length=1000)


class CustodyIn(Strict):
    to_actor: str = Field(min_length=2, max_length=120)
    reason: str = Field(min_length=3, max_length=500)


class RcaIn(Strict):
    root_cause: str = Field(min_length=5, max_length=4000)
    attack_techniques: list[str] = Field(default_factory=list, max_length=50)
    corrective_actions: str = Field(min_length=5, max_length=4000)


class CertinFieldsIn(Strict):
    fields: dict[str, str] = Field(max_length=40)


class LessonsIn(Strict):
    summary: str = Field(min_length=5, max_length=4000)
    control_changes: str = Field(default="", max_length=4000)
    shared_with: list[Literal["ISAC-Power", "CERT-In", "CSIRT-Power", "Sectoral CERT", "NCIIPC"]] = Field(default_factory=list)
    shared: bool = False


class CcmpVersionIn(Strict):
    version: str = Field(min_length=1, max_length=40)
    sectoral_cert_reviewed_at: datetime | None = None
    certin_vetted_at: datetime | None = None
    board_approved_at: datetime | None = None
    next_review_due: datetime | None = None
    doc_sha256: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")
    notes: str | None = Field(default=None, max_length=2000)
    drill_id: str | None = Field(default=None, max_length=64)


class ContactIn(Strict):
    name: str = Field(min_length=2, max_length=120)
    designation: str = Field(min_length=2, max_length=120)
    organisation: str = Field(min_length=2, max_length=200)
    address: str = Field(min_length=2, max_length=400)
    email: str = Field(pattern=r"^[^@\s]+@[^@\s]+\.[^@\s]+$", max_length=200)
    phone: str = Field(pattern=r"^\+?[0-9 \-]{8,16}$")
    synthetic: bool = True


class DrillIn(Strict):
    type: Literal["tabletop", "mock", "functional"]
    scenario: str = Field(min_length=3, max_length=400)
    held_on: datetime
    grid_event_id: str | None = Field(default=None, max_length=40)
    techniques: list[str] = Field(default_factory=list, max_length=20)
    certin_category: int | None = Field(default=None, ge=1, le=20)
    participants: list[str] = Field(default_factory=list, max_length=50)
    with_certin: bool = False
    with_sectoral_cert: bool = False
    ccmp_version_id: str | None = Field(default=None, max_length=64)


class DrillStatusIn(Strict):
    status: Literal["planned", "held", "closed"]
    report_sha256: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")


class FindingIn(Strict):
    gap: str = Field(min_length=3, max_length=1000)
    owner: str = Field(min_length=2, max_length=120)
    due: datetime


def build_app(oltp: Oltp | None = None, lake: LakeReader | None = None, bus: Any | None = None,
              clock: Clock | None = None, evidence_dir: Path | None = None, jobs: bool = True,
              playbook_dir: Path | None = None, ingest: Any | None = None) -> Any:
    s = get_settings()
    oltp = oltp or Oltp()
    lake = lake or LakeReader()
    bus = bus if bus is not None else Bus(oltp, "incidents")
    audit = AuditLog(oltp, "incidents")
    cat = catalog_mod.load(playbook_dir or catalog_mod.PLAYBOOK_DIR)
    cfg = IrConfig.from_toml(load_toml("thresholds"))
    tick_s = load_toml("thresholds")["incidents"]["clock_tick_s"]
    iso = isolation_mod.IsolationService(oltp, audit, bus, lake, ingest=ingest)
    svc = IncidentService(oltp, audit, bus, lake, cat, cfg, evidence_dir or (s.root / "store" / "evidence"),
                          FieldCrypto.from_dir(s.keys_dir), clock)

    async def _handle(env: Any) -> None:
        data = payload(env)
        try:
            if env.subject.startswith("alert."):
                await asyncio.to_thread(svc.on_alert, env.subject, data, env.region, env.sldc_code)
            elif env.subject.startswith("cyber.story."):
                await asyncio.to_thread(svc.on_story, env.subject, data, env.region, env.sldc_code)
        except Exception:
            log.exception("event_failed", subject=env.subject)

    async def _ticker(stop: asyncio.Event) -> None:
        while not stop.is_set():
            try:
                await asyncio.to_thread(svc.tick)
                await asyncio.to_thread(iso.tick)
            except Exception:
                log.exception("tick_failed")
            try:
                await asyncio.wait_for(stop.wait(), timeout=tick_s)
            except asyncio.TimeoutError:
                pass

    @asynccontextmanager
    async def lifespan(app: Any):
        stop, tasks = asyncio.Event(), []
        if jobs:
            await bus.subscribe("alert.>", "incidents.alerts", _handle)
            await bus.subscribe("cyber.story.*", "incidents.stories", _handle)
            tasks = [asyncio.create_task(_ticker(stop)), asyncio.create_task(bus.relay_forever())]
        yield
        stop.set()
        for t in tasks:
            t.cancel()

    app = create_app("incidents", ready_checks={"oltp": lambda: oltp.con().execute("SELECT 1").fetchone() is not None,
                                                "lake_views": lambda: not missing_views()}, lifespan=lifespan)
    app.state.svc = svc
    app.state.iso = iso
    isolation_mod.register(app, iso)

    def call(fn: Any, *a: Any, **kw: Any) -> Any:
        try:
            return fn(*a, **kw)
        except NotFound:
            raise HTTPException(404, detail="not_found") from None
        except Conflict as e:
            raise HTTPException(409, detail=str(e)) from None
        except NotEvaluated as e:
            raise HTTPException(503, detail=not_evaluated(str(e))) from None
        except (ValueError, KeyError) as e:
            raise HTTPException(422, detail=str(e)) from None

    from . import brief as brief_mod
    brief_mod.register(app, svc, iso, call)

    # ---------------- catalogue
    @app.get("/categories")
    def categories(_: Principal = Depends(require("incident:read"))) -> dict[str, Any]:
        return {"source": "CERT-In Directions 28-Apr-2022 Annexure I", "categories": list(cat.categories.values())}

    @app.get("/playbooks")
    def playbooks(_: Principal = Depends(require("incident:read"))) -> list[dict[str, Any]]:
        return [{k: pb[k] for k in ("id", "name", "kind", "certin_categories", "attack_techniques", "version")}
                | {"steps": len(pb["steps"])} for pb in cat.playbooks.values()]

    @app.get("/playbooks/{pb_id}")
    def playbook(pb_id: str, _: Principal = Depends(require("incident:read"))) -> dict[str, Any]:
        if pb_id not in cat.playbooks:
            raise HTTPException(404, detail="not_found")
        return cat.playbooks[pb_id]

    # ---------------- incidents
    @app.get("/incidents")
    def list_incidents(status: str | None = None, open_only: bool = Q(default=False, alias="open"),
                       limit: int = Q(default=200, le=1000), p: Principal = Depends(require("incident:read"))) -> list[dict[str, Any]]:
        return svc.list(p, status=status, open_only=open_only, limit=limit)

    @app.post("/incidents", status_code=201)
    def create_incident(body: IncidentIn, p: Principal = Depends(require("incident:act"))) -> dict[str, Any]:
        d = body.model_dump()
        alert_id = d.pop("alert_id")
        return call(svc.create, p.username, **d, source_kind="alert" if alert_id else "manual", source_id=alert_id,
                    principal=p, extra_event={"alert_id": alert_id} if alert_id else None)

    @app.get("/incidents/{iid}")
    def get_incident(iid: str, p: Principal = Depends(require("incident:read"))) -> dict[str, Any]:
        return call(svc.detail, p, iid)

    @app.patch("/incidents/{iid}")
    def patch_incident(iid: str, body: IncidentPatch, p: Principal = Depends(require("incident:act"))) -> dict[str, Any]:
        return call(svc.update_flags, p, iid, body.model_dump())

    @app.post("/incidents/{iid}/status")
    def set_status(iid: str, body: StatusIn, p: Principal = Depends(require("incident:act"))) -> dict[str, Any]:
        return call(svc.transition, p, iid, body.status, body.note)

    @app.post("/incidents/{iid}/milestones/{kind}")
    def milestone(iid: str, kind: Literal["certin", "csirt_power", "sectoral_cert", "nciipc", "isac_power"],
                  body: MilestoneIn, p: Principal = Depends(require("incident:submit"))) -> dict[str, Any]:
        """Record that the PoC submitted a report (stops the clock). Karna itself never sends."""
        return call(svc.milestone, p, iid, kind, body.ref, body.at)

    # ---------------- playbooks
    @app.get("/incidents/{iid}/playbooks")
    def inc_playbooks(iid: str, p: Principal = Depends(require("incident:read"))) -> dict[str, Any]:
        return call(svc.playbooks, p, iid)

    @app.post("/incidents/{iid}/playbooks/{pb_id}/steps/{step_no}")
    def run_step(iid: str, pb_id: str, step_no: int, body: StepIn,
                 p: Principal = Depends(require("incident:act"))) -> dict[str, Any]:
        return call(svc.run_step, p, iid, pb_id, step_no, body.status, body.note)

    # ---------------- evidence
    @app.post("/incidents/{iid}/evidence", status_code=201)
    async def add_evidence(iid: str, file: UploadFile = File(...),
                           kind: Literal["log", "pcap", "disk_image", "memory", "screenshot", "config", "report", "other"] = Form(...),
                           device_id: str | None = Form(default=None, max_length=64), note: str | None = Form(default=None, max_length=1000),
                           p: Principal = Depends(require("incident:act"))) -> dict[str, Any]:
        data = await file.read(MAX_EVIDENCE + 1)
        if len(data) > MAX_EVIDENCE:
            raise HTTPException(413, detail="evidence file too large (50 MB)")
        name = Path(file.filename or "evidence.bin").name[:200]
        return await asyncio.to_thread(call, svc.add_evidence, p, iid, data=data, filename=name, kind=kind,
                                       device_id=device_id, note=note)

    @app.get("/incidents/{iid}/evidence")
    def evidence(iid: str, p: Principal = Depends(require("incident:read"))) -> dict[str, Any]:
        return call(svc.evidence, p, iid)

    @app.get("/incidents/{iid}/evidence/{eid}")
    def evidence_item(iid: str, eid: str, p: Principal = Depends(require("incident:read"))) -> dict[str, Any]:
        return call(svc.evidence_item, p, iid, eid)

    @app.post("/incidents/{iid}/evidence/{eid}/custody")
    def custody(iid: str, eid: str, body: CustodyIn, p: Principal = Depends(require("incident:act"))) -> dict[str, Any]:
        return call(svc.transfer, p, iid, eid, body.to_actor, body.reason)

    # ---------------- RCA / lessons
    @app.put("/incidents/{iid}/rca")
    def rca(iid: str, body: RcaIn, p: Principal = Depends(require("incident:act"))) -> dict[str, Any]:
        return call(svc.set_rca, p, iid, body.root_cause, body.attack_techniques, body.corrective_actions)

    @app.post("/incidents/{iid}/rca/approve")
    def rca_approve(iid: str, p: Principal = Depends(require("incident:act"))) -> dict[str, Any]:
        return call(svc.approve_rca, p, iid)

    @app.put("/incidents/{iid}/lessons")
    def lessons(iid: str, body: LessonsIn, p: Principal = Depends(require("incident:act"))) -> dict[str, Any]:
        return call(svc.set_lessons, p, iid, body.summary, body.control_changes, list(body.shared_with), body.shared)

    # ---------------- CERT-In report
    @app.get("/incidents/{iid}/certin-report")
    def report_preview(iid: str, p: Principal = Depends(require("incident:act"))) -> dict[str, Any]:
        return call(svc.report_preview, p, iid)

    @app.put("/incidents/{iid}/certin-report/fields")
    def report_fields(iid: str, body: CertinFieldsIn, p: Principal = Depends(require("incident:act"))) -> dict[str, Any]:
        return call(svc.report_fields, p, iid, body.fields)

    @app.post("/incidents/{iid}/certin-report/demo-fill")
    def report_demo_fill(iid: str, p: Principal = Depends(require("incident:act"))) -> dict[str, Any]:
        """Fill the fields Karna cannot fill with the configured demo defaults (not in prod; audited)."""
        return call(svc.report_demo_fill, p, iid)

    @app.get("/incidents/{iid}/certin-report/versions")
    def report_versions(iid: str, p: Principal = Depends(require("incident:read"))) -> list[dict[str, Any]]:
        return call(svc.report_versions, p, iid)

    @app.get("/certin/standards")
    def standards(p: Principal = Depends(require("incident:read"))) -> dict[str, Any]:
        """The rules Karna reports under and how each is met (config/regulations.yaml + the 20 Annexure-I categories)."""
        import yaml
        from karna_common.settings import ROOT
        regs = yaml.safe_load((ROOT / "config" / "regulations.yaml").read_text(encoding="utf-8"))
        cats = yaml.safe_load((ROOT / "config" / "certin_categories.yaml").read_text(encoding="utf-8"))["categories"]
        return regs | {"categories": [{"no": int(k), "title": v} for k, v in cats.items()],
                       "form_sections": [{"title": s, "keys": ks} for s, ks in certin_mod.SECTIONS]}

    @app.post("/incidents/{iid}/certin-report", status_code=201)
    def report_generate(iid: str, p: Principal = Depends(require("incident:submit"))) -> dict[str, Any]:
        return call(svc.report_generate, p, iid)

    @app.get("/incidents/{iid}/certin-report/{version}.pdf")
    def report_pdf(iid: str, version: int, p: Principal = Depends(require("incident:read"))) -> Response:
        data, name = call(svc.report_pdf, p, iid, version)
        return Response(data, media_type="application/pdf", headers={"Content-Disposition": f'attachment; filename="{name}"'})

    # ---------------- threat context
    def _techs(raw: str) -> list[str]:
        return [t for t in (x.strip() for x in raw.split(",")) if t][:50]

    @app.get("/attribution")
    def attribution(techniques: str = Q(..., min_length=5), _: Principal = Depends(require("incident:read"))) -> dict[str, Any]:
        return call(svc.intel.attribution, _techs(techniques))

    @app.get("/defend")
    def defend(techniques: str = Q(..., min_length=5), _: Principal = Depends(require("incident:read"))) -> dict[str, Any]:
        return call(svc.intel.defend, _techs(techniques))

    @app.get("/incidents/{iid}/attribution")
    def inc_attribution(iid: str, p: Principal = Depends(require("incident:read"))) -> dict[str, Any]:
        inc = call(svc.get, p, iid)
        return call(svc.intel.attribution, inc["techniques"]) | {"incident_id": iid}

    @app.get("/incidents/{iid}/defend")
    def inc_defend(iid: str, p: Principal = Depends(require("incident:read"))) -> dict[str, Any]:
        inc = call(svc.get, p, iid)
        return call(svc.intel.defend, inc["techniques"]) | {"incident_id": iid}

    @app.get("/incidents/{iid}/grid-history")
    def grid_history(iid: str, limit: int = Q(default=20, le=100), p: Principal = Depends(require("incident:read"))) -> dict[str, Any]:
        """Real grid events in the incident's region whose text names the affected substations (text match,
        not a model; M34 precedents come from risk-ml)."""
        inc = call(svc.get, p, iid)
        dev = [r["device_id"] for r in svc.oltp.con().execute("SELECT device_id FROM inc_asset WHERE incident_id=?", (iid,))]
        names: list[str] = []
        try:
            sites = {d["site_id"] for d in svc.devices(dev) if d.get("site_type") == "substation"}
            if sites:
                names = [r["name"] for r in scoped(svc.lake, "grid__substations", NATIONAL, Query(
                    columns=["name"], where="id IN (SELECT unnest(?)) AND name IS NOT NULL", params=[list(sites)], limit=20))]
        except NotEvaluated:
            names = []
        out: list[dict[str, Any]] = []
        for n in names:
            word = n.split()[0] if n else ""
            if len(word) < 4:
                continue
            res = call(svc.intel.grid_events, region=inc["region"], category=None, since=None, until=None, q=word,
                       limit=limit, offset=0)
            out += [r | {"matched": word} for r in res["rows"]]
        return {"incident_id": iid, "region": inc["region"], "matched_names": names, "provenance": "historical",
                "method": "text match of affected substation names in NLDC GD/GI event text", "rows": out[:limit]}

    def _region(p: Principal, region: str | None) -> str | None:
        if p.scope.level.value == "national":
            return region
        mine = p.scope.region or p.scope.code
        if region and region != mine:
            raise HTTPException(404, detail="not_found")
        return mine

    @app.get("/grid-events")
    def grid_events(region: str | None = Q(default=None, pattern=r"^(NR|WR|SR|ER|NER)$"),
                    category: str | None = Q(default=None, max_length=12), since: datetime | None = None,
                    until: datetime | None = None, q: str | None = Q(default=None, max_length=80),
                    limit: int = Q(default=100, le=1000), offset: int = Q(default=0, ge=0),
                    p: Principal = Depends(require("incident:read"))) -> dict[str, Any]:
        return call(svc.intel.grid_events, region=_region(p, region), category=category, since=since, until=until,
                    q=q, limit=limit, offset=offset)

    @app.get("/grid-events/summary")
    def grid_events_summary(region: str | None = Q(default=None, pattern=r"^(NR|WR|SR|ER|NER)$"),
                            p: Principal = Depends(require("incident:read"))) -> dict[str, Any]:
        return call(svc.intel.grid_event_summary, _region(p, region))

    @app.get("/grid-events/{event_id}")
    def grid_event(event_id: str, p: Principal = Depends(require("incident:read"))) -> dict[str, Any]:
        ev = call(svc.intel.grid_event, event_id)
        if ev is None:
            raise HTTPException(404, detail="not_found")
        if p.scope.level.value != "national" and ev.get("region") != (p.scope.region or p.scope.code):
            raise HTTPException(404, detail="not_found")
        return ev | {"provenance": "historical"}

    # ---------------- C-CMP
    @app.get("/ccmp")
    def ccmp(_: Principal = Depends(require("incident:read"))) -> dict[str, Any]:
        return svc.ccmp()

    @app.post("/ccmp/versions", status_code=201)
    def ccmp_version(body: CcmpVersionIn, p: Principal = Depends(require("incident:act"))) -> dict[str, Any]:
        return call(svc.add_ccmp, p, body.model_dump())

    @app.put("/ccmp/contacts/{role}")
    def ccmp_contact(role: Literal["CISO", "alt_CISO", "crisis_officer", "standby", "certin_poc"], body: ContactIn,
                     p: Principal = Depends(require("incident:act"))) -> dict[str, Any]:
        return call(svc.set_contact, p, role, body.model_dump())

    # ---------------- drills
    @app.get("/drills")
    def drills(p: Principal = Depends(require("incident:read"))) -> list[dict[str, Any]]:
        return svc.drills(p)

    @app.post("/drills", status_code=201)
    def create_drill(body: DrillIn, p: Principal = Depends(require("incident:act"))) -> dict[str, Any]:
        return call(svc.create_drill, p, body.model_dump())

    @app.get("/drills/{did}")
    def drill(did: str, p: Principal = Depends(require("incident:read"))) -> dict[str, Any]:
        return call(svc.drill, p, did)

    @app.post("/drills/{did}/status")
    def drill_status(did: str, body: DrillStatusIn, p: Principal = Depends(require("incident:act"))) -> dict[str, Any]:
        return call(svc.update_drill, p, did, body.status, body.report_sha256)

    @app.post("/drills/{did}/findings", status_code=201)
    def drill_finding(did: str, body: FindingIn, p: Principal = Depends(require("incident:act"))) -> dict[str, Any]:
        return call(svc.add_finding, p, did, body.gap, body.owner, body.due)

    @app.post("/drills/{did}/findings/{fid}/close")
    def drill_finding_close(did: str, fid: str, p: Principal = Depends(require("incident:act"))) -> dict[str, Any]:
        return call(svc.close_finding, p, did, fid)

    # ---------------- service-to-service
    @app.get("/internal/ir-evidence")
    def ir_evidence(_: str = Depends(require_service("incidents"))) -> dict[str, Any]:
        return svc.ir_evidence()

    return app
