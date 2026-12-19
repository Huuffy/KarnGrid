"""ledger service (port 8011): permissioned Besu QBFT ledger for audit checkpoints, firmware trust, incident
reports, evidence and code-scan attestations. Tamper-evident; no cryptocurrency.

Run: .venv/Scripts/python -m uvicorn ledger.main:build_app --factory --host 127.0.0.1 --port 8011
Backend: KARNA_LEDGER_BACKEND=besu (default, 4 validators via scripts/besu-4node.ps1) | anvil (single node, disclosed)
"""
from __future__ import annotations

import asyncio
import re
from contextlib import asynccontextmanager
from typing import Any

from fastapi import Depends, HTTPException, Query
from typing import Annotated

from pydantic import Field, StringConstraints

from karna_common.app import create_app
from karna_common.audit import AuditLog
from karna_common.auth import Principal, require
from karna_common.oltp import Oltp
from karna_common.service_auth import require_service
from karna_common.settings import get_settings
from karna_contracts.common import Strict

from .adapter import LedgerAdapter, LedgerOffline, LedgerRevert, Web3Adapter
from .config import ORGS, LedgerSettings, get_ledger_settings
from .consumer import checkpoint_loop, nats_loop
from .domain import ANPR_BATCH, LedgerService, NotFound
from .keys import CheckpointSigner, OrgKeys
from .repo import LedgerRepo

HEX64 = re.compile(r"^(0x)?[0-9a-fA-F]{64}$")
HEX_SHA = re.compile(r"^(0x)?([0-9a-fA-F]{40}|[0-9a-fA-F]{64})$")
ID = re.compile(r"^[A-Za-z0-9._:\-]{1,96}$")


Hex64 = Annotated[str, StringConstraints(pattern=HEX64.pattern)]
HexSha = Annotated[str, StringConstraints(pattern=HEX_SHA.pattern)]


class FirmwareIn(Strict):
    vendor: str = Field(pattern=r"^[A-Za-z0-9_\-]{2,24}$")
    sha256: Hex64
    model: str = Field(max_length=64)
    version: str = Field(max_length=32)
    sbom_hash: Hex64 | None = None
    vex_hash: Hex64 | None = None


class RevokeIn(Strict):
    sha256: Hex64
    org: str
    reason: str = Field(max_length=200)


class VendorApproveIn(Strict):
    org: str


class IncidentIn(Strict):
    report_id: str = Field(pattern=ID.pattern)
    report_hash: Hex64
    evidence_root: Hex64 | None = None
    detected_at: int = Field(ge=0)
    org: str = "CERT-IN"


class EvidenceIn(Strict):
    report_id: str = Field(pattern=ID.pattern)
    evidence_root: Hex64
    org: str = "CERT-IN"


class ScanIn(Strict):
    scan_id: str = Field(pattern=ID.pattern)
    commit_sha: HexSha
    sbom_hash: Hex64 | None = None
    results_hash: Hex64
    fix_pr_hash: Hex64 | None = None
    org: str = "NLDC"


class ScanFixIn(Strict):
    scan_id: str = Field(pattern=ID.pattern)
    fix_pr_hash: Hex64
    org: str = "NLDC"


class AnprIn(Strict):
    org: str = "NLDC"
    limit: int | None = Field(default=None, ge=1)


def build_app(oltp: Oltp | None = None, adapter: LedgerAdapter | None = None, settings: LedgerSettings | None = None,
              lake: Any | None = None) -> Any:
    s = get_settings()
    ls = settings or get_ledger_settings()
    oltp = oltp or Oltp()
    keys = OrgKeys(s.keys_dir)
    adapter = adapter or Web3Adapter(ls, keys)
    audit = AuditLog(oltp, "ledger")
    if lake is None:
        try:
            from karna_common.lake import LakeReader
            lake = LakeReader() if s.lake_db.exists() else None
        except Exception:
            lake = None
    svc = LedgerService(adapter, LedgerRepo(oltp), oltp, CheckpointSigner(s.keys_dir), ls, audit, s.root, lake)

    @asynccontextmanager
    async def lifespan(app: Any):
        stop = asyncio.Event()
        tasks = []
        if ls.jobs_enabled:
            tasks.append(asyncio.create_task(checkpoint_loop(svc, ls.checkpoint_interval_s, stop)))
            if ls.nats_enabled:
                tasks.append(asyncio.create_task(nats_loop(svc, ls.nats_url, stop)))
        yield
        stop.set()
        for t in tasks:
            try:
                await asyncio.wait_for(t, timeout=10)
            except Exception:
                t.cancel()

    def chain_ready() -> bool:
        try:
            return adapter.health().online
        except Exception:
            return False

    app = create_app("ledger", ready_checks={"oltp": lambda: oltp.con().execute("SELECT 1").fetchone() is not None,
                                             "chain": chain_ready}, lifespan=lifespan)
    app.state.ledger = svc

    def run(fn: Any, *args: Any, **kw: Any) -> Any:
        """Map ledger failures to HTTP: offline -> 200 grey badge for reads / 503 for writes, revert -> 409."""
        try:
            return fn(*args, **kw)
        except NotFound as e:
            raise HTTPException(404, detail="not_found") from e
        except LedgerRevert as e:
            raise HTTPException(409, detail={"error": "ledger_revert", "reason": e.error}) from None
        except ValueError as e:
            raise HTTPException(422, detail=str(e)) from None

    def read(fn: Any, *args: Any) -> dict[str, Any]:
        try:
            return run(fn, *args)
        except LedgerOffline as e:
            return {"badge": svc.offline_badge(str(e)[:200])}

    def write(fn: Any, actor: Principal, action: str, target: str, *args: Any, **kw: Any) -> dict[str, Any]:
        try:
            res = run(fn, *args, **kw)
        except LedgerOffline as e:
            audit.append(actor.username, action, target=target, outcome="ledger_offline")
            raise HTTPException(503, detail="ledger_offline") from e
        except HTTPException as e:
            audit.append(actor.username, action, target=target, outcome=f"http_{e.status_code}")
            raise
        audit.append(actor.username, action, target=target, outcome="ok",
                     detail={"tx_hash": res.get("tx_hash"), "block": res.get("block")})
        return res

    def org_ok(org: str) -> str:
        if org not in ORGS:
            raise HTTPException(422, detail=f"org must be one of {list(ORGS)}")
        return org

    # ---------------- reads (ledger:read) ----------------
    @app.get("/status")
    def status(_: Principal = Depends(require("ledger:read"))) -> dict[str, Any]:
        try:
            return run(svc.status)
        except LedgerOffline as e:
            return {"badge": svc.offline_badge(str(e)[:200]), "health": svc.health()}

    @app.get("/verify/audit/{seq}")
    def verify_audit(seq: int, _: Principal = Depends(require("ledger:read"))) -> dict[str, Any]:
        return read(svc.verify_audit, seq)

    @app.get("/verify/firmware/{sha256}")
    def verify_firmware(sha256: str, _: Principal = Depends(require("ledger:read"))) -> dict[str, Any]:
        if not HEX64.match(sha256):
            raise HTTPException(422, detail="expected a SHA-256 hex digest")
        return read(svc.verify_firmware, sha256)

    @app.get("/verify/incident/{report_id}")
    def verify_incident(report_id: str, report_hash: str | None = Query(None, pattern=HEX64.pattern),
                        evidence_root: str | None = Query(None, pattern=HEX64.pattern),
                        _: Principal = Depends(require("ledger:read"))) -> dict[str, Any]:
        if not ID.match(report_id):
            raise HTTPException(422, detail="bad report id")
        return read(svc.verify_incident, report_id, report_hash, evidence_root)

    @app.get("/verify/scan/{scan_id}")
    def verify_scan(scan_id: str, results_hash: str | None = Query(None, pattern=HEX64.pattern),
                    _: Principal = Depends(require("ledger:read"))) -> dict[str, Any]:
        if not ID.match(scan_id):
            raise HTTPException(422, detail="bad scan id")
        return read(svc.verify_scan, scan_id, results_hash)

    @app.get("/verify/evidence/{batch_id}/{item}")
    def verify_evidence(batch_id: str, item: str, _: Principal = Depends(require("ledger:read"))) -> dict[str, Any]:
        if not ID.match(batch_id) or not ID.match(item):
            raise HTTPException(422, detail="bad id")
        return read(svc.verify_evidence, batch_id, item)

    # ---------------- service-to-service reads (client-credential JWT, aud svc:ledger) ----------------
    # e.g. cyber's firmware install gate: GET /svc/verify/firmware/<sha256> with service_headers("cyber", "ledger")
    @app.get("/svc/verify/firmware/{sha256}")
    def svc_verify_firmware(sha256: str, caller: str = Depends(require_service("ledger"))) -> dict[str, Any]:
        if not HEX64.match(sha256):
            raise HTTPException(422, detail="expected a SHA-256 hex digest")
        return read(svc.verify_firmware, sha256) | {"caller": caller}

    @app.get("/svc/verify/incident/{report_id}")
    def svc_verify_incident(report_id: str, report_hash: str | None = Query(None, pattern=HEX64.pattern),
                            evidence_root: str | None = Query(None, pattern=HEX64.pattern),
                            caller: str = Depends(require_service("ledger"))) -> dict[str, Any]:
        if not ID.match(report_id):
            raise HTTPException(422, detail="bad report id")
        return read(svc.verify_incident, report_id, report_hash, evidence_root) | {"caller": caller}

    @app.get("/svc/verify/scan/{scan_id}")
    def svc_verify_scan(scan_id: str, results_hash: str | None = Query(None, pattern=HEX64.pattern),
                        caller: str = Depends(require_service("ledger"))) -> dict[str, Any]:
        if not ID.match(scan_id):
            raise HTTPException(422, detail="bad scan id")
        return read(svc.verify_scan, scan_id, results_hash) | {"caller": caller}

    @app.get("/proof")
    def proof(keys: str = Query(..., min_length=3, max_length=400), limit: int = Query(25, ge=1, le=100),
              _: Principal = Depends(require("ledger:read"))) -> dict[str, Any]:
        """The audit-log rows about these ids (alert, device, incident, isolation; comma-separated) and, for each, the
        on-chain seal that covers it: AuditAnchor id, block, transaction and the other orgs' attestations. Rows not
        sealed yet are marked pending (sealed at the next checkpoint). GET /verify/audit/{seq} re-checks one on chain."""
        ks = [k.strip() for k in keys.split(",") if k.strip()][:10]
        if not ks or not all(ID.match(k) for k in ks):
            raise HTTPException(422, detail="bad keys")
        con = svc.audit.oltp.con()
        rows = con.execute(f"SELECT seq, ts, service, actor, action, target, outcome, detail, prev_hash, hash FROM audit_log "
                           f"WHERE target IN ({','.join('?' * len(ks))}) ORDER BY seq DESC LIMIT ?", [*ks, limit]).fetchall()
        try:
            ck = svc.chain_key
        except LedgerOffline as e:
            return {"items": [dict(r) for r in rows], "badge": svc.offline_badge(str(e)[:200])}
        lcon = svc.repo.oltp.con()
        anchors: dict[int, dict[str, Any]] = {}
        out = []
        for r in rows:
            leaf = lcon.execute("SELECT anchor_id, hash FROM lg_anchor_leaf WHERE chain_key=? AND seq=?", (ck, r["seq"])).fetchone()
            item = dict(r)
            if leaf is None:
                item["seal"] = {"state": "pending", "note": f"sealed at the next checkpoint (every {ls.checkpoint_interval_s // 60} min)"}
            else:
                aid = leaf["anchor_id"]
                if aid not in anchors:
                    cp = svc.repo.checkpoint(ck, aid) or {}
                    ref = f"audit:{cp.get('from_seq')}-{cp.get('to_seq')}"
                    tx = lcon.execute("SELECT tx_hash, block, status, org FROM lg_tx WHERE chain_key=? AND ref=? "
                                      "ORDER BY id DESC LIMIT 1", (ck, ref)).fetchone()
                    att = lcon.execute("SELECT org, tx_hash, block, status FROM lg_tx WHERE chain_key=? AND ref LIKE ? "
                                       "ORDER BY id", (ck, f"attest:{aid}:%")).fetchall()
                    anchors[aid] = {"anchor_id": aid, "from_seq": cp.get("from_seq"), "to_seq": cp.get("to_seq"),
                                    "rows_root": cp.get("rows_root"), "contract": "AuditAnchor",
                                    "tx_hash": tx["tx_hash"] if tx else None, "block": tx["block"] if tx else None,
                                    "status": tx["status"] if tx else None, "by": tx["org"] if tx else None,
                                    "attestations": [dict(a) for a in att]}
                item["seal"] = {"state": "sealed" if leaf["hash"] == r["hash"] else "mismatch", **anchors[aid]}
            out.append(item)
        return {"items": out, "contract_address": (svc.deployment().get("addresses") or {}).get("AuditAnchor"),
                "checkpoint_interval_s": ls.checkpoint_interval_s}

    @app.get("/tx")
    def recent_tx(limit: int = Query(50, ge=1, le=500), kind: str | None = Query(None, pattern=r"^[a-z_]{2,24}$"),
                  _: Principal = Depends(require("ledger:read"))) -> dict[str, Any]:
        try:
            return {"items": svc.repo.recent(svc.chain_key, limit, kind)}
        except LedgerOffline as e:
            return {"items": [], "badge": svc.offline_badge(str(e)[:200])}

    # ---------------- writes (ledger:anchor; service-to-service or admin) ----------------
    @app.post("/anchor/audit")
    def anchor_audit(p: Principal = Depends(require("ledger:anchor"))) -> dict[str, Any]:
        return write(svc.anchor_audit, p, "ledger.anchor.audit", "audit")

    @app.post("/anchor/firmware")
    def anchor_firmware(body: FirmwareIn, p: Principal = Depends(require("ledger:anchor"))) -> dict[str, Any]:
        return write(svc.publish_firmware, p, "ledger.anchor.firmware", f"firmware:{body.sha256}", body.vendor,
                     body.sha256, body.model, body.version, body.sbom_hash, body.vex_hash)

    @app.post("/anchor/firmware/revoke")
    def anchor_revoke(body: RevokeIn, p: Principal = Depends(require("ledger:anchor"))) -> dict[str, Any]:
        return write(svc.revoke_firmware, p, "ledger.anchor.firmware_revoke", f"firmware:{body.sha256}", body.sha256,
                     body.org, body.reason)

    @app.post("/vendors/{vendor}/approve")
    def approve_vendor(vendor: str, body: VendorApproveIn,
                       p: Principal = Depends(require("ledger:anchor"))) -> dict[str, Any]:
        if not re.match(r"^[A-Za-z0-9_\-]{2,24}$", vendor):
            raise HTTPException(422, detail="bad vendor code")
        return write(svc.approve_vendor, p, "ledger.vendor.approve", f"vendor:{vendor}", vendor, org_ok(body.org))

    @app.post("/anchor/incident")
    def anchor_incident(body: IncidentIn, p: Principal = Depends(require("ledger:anchor"))) -> dict[str, Any]:
        return write(svc.notarise_incident, p, "ledger.anchor.incident", f"incident:{body.report_id}", body.report_id,
                     body.report_hash, body.evidence_root, body.detected_at, org=org_ok(body.org))

    @app.post("/anchor/incident/evidence")
    def anchor_evidence(body: EvidenceIn, p: Principal = Depends(require("ledger:anchor"))) -> dict[str, Any]:
        return write(svc.add_incident_evidence, p, "ledger.anchor.evidence", f"incident:{body.report_id}",
                     body.report_id, body.evidence_root, org=org_ok(body.org))

    @app.post("/anchor/scan")
    def anchor_scan(body: ScanIn, p: Principal = Depends(require("ledger:anchor"))) -> dict[str, Any]:
        return write(svc.attest_scan, p, "ledger.anchor.scan", f"scan:{body.scan_id}", body.scan_id, body.commit_sha,
                     body.sbom_hash, body.results_hash, body.fix_pr_hash, org=org_ok(body.org))

    @app.post("/anchor/scan/fix")
    def anchor_scan_fix(body: ScanFixIn, p: Principal = Depends(require("ledger:anchor"))) -> dict[str, Any]:
        return write(svc.record_scan_fix, p, "ledger.anchor.scan_fix", f"scan:{body.scan_id}", body.scan_id,
                     body.fix_pr_hash, org=org_ok(body.org))

    @app.post("/anchor/evidence/anpr")
    def anchor_anpr(body: AnprIn, p: Principal = Depends(require("ledger:anchor"))) -> dict[str, Any]:
        return write(svc.anchor_anpr_evidence, p, "ledger.anchor.anpr", ANPR_BATCH, org=org_ok(body.org),
                     limit=body.limit)

    return app
