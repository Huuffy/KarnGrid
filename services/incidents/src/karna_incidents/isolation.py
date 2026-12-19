"""Asset isolation L1-L4 (policy in config/isolation.yaml).

Every isolation is previewed, operator-approved (step-up via `device:isolate`), two-person above a criticality
threshold, reversible (auto-release timer or manual) and audited. Nothing trips grid equipment or stops a water
process automatically: the effect is applied where Karñ has authority:

- L1 identity:      ingest quarantine (keys/session refused, telemetry ignored, commands refused)
- L2 network:       a deny rule recorded by the firewall/NAC adapter (simulated in the demo) + ingest quarantine
- L3 control plane: commands refused at ingest, telemetry still accepted (monitoring continues)
- L4 physical:      L2 now + a `task.requested` so maintenance dispatches the nearest crew with a route

The simulator honours active isolations (the attacker cannot move through an isolated device), so the effect of
an isolation is visible in the replayed attack.
"""
from __future__ import annotations

import json
import time
import uuid
from typing import Any, Callable

import httpx
import structlog
import yaml
from fastapi import Depends, FastAPI, HTTPException, Query as Q
from pydantic import Field

from karna_common.audit import AuditLog
from karna_common.auth import Principal, require
from karna_common.lake import LakeReader, Query
from karna_common.oltp import Oltp
from karna_contracts.common import ScopeLevel
from karna_common.service_auth import require_service, service_headers
from karna_common.settings import ROOT, SERVICE_PORTS
from karna_contracts.common import Strict

log = structlog.get_logger("isolation")

DDL = """
CREATE TABLE IF NOT EXISTS iso_action (
  id            TEXT PRIMARY KEY,
  device_id     TEXT NOT NULL,
  level         TEXT NOT NULL,
  state         TEXT NOT NULL,        -- pending_approval | active | released | rejected | failed
  reason        TEXT NOT NULL,
  requested_by  TEXT NOT NULL,
  approved_by   TEXT,
  released_by   TEXT,
  ts_requested  REAL NOT NULL,
  ts_active     REAL,
  release_due   REAL,
  ts_released   REAL,
  ttl_s         INTEGER NOT NULL,
  criticality   INTEGER,
  device_class  TEXT,
  region        TEXT,
  sldc_code     TEXT,
  alert_id      TEXT,
  incident_id   TEXT,
  effects       TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS iso_action_dev ON iso_action(device_id, state);
CREATE TABLE IF NOT EXISTS iso_site_report (
  report_id      TEXT PRIMARY KEY,
  action_id      TEXT NOT NULL,
  device_id      TEXT NOT NULL,
  reporter       TEXT NOT NULL,
  crew_id        TEXT,
  ts             REAL NOT NULL,
  cause          TEXT NOT NULL,        -- attack_confirmed | false_alarm | equipment_fault | inconclusive
  findings       TEXT NOT NULL,
  actions_taken  TEXT NOT NULL,
  verified_clean INTEGER NOT NULL,
  outcome        TEXT NOT NULL,        -- released | kept_isolated
  downtime_s     REAL
);
CREATE INDEX IF NOT EXISTS iso_site_report_action ON iso_site_report(action_id);
CREATE TABLE IF NOT EXISTS iso_fw_rule (
  rule_id     TEXT PRIMARY KEY,
  action_id   TEXT NOT NULL,
  device_id   TEXT NOT NULL,
  rule        TEXT NOT NULL,
  adapter     TEXT NOT NULL,
  ts_added    REAL NOT NULL,
  ts_removed  REAL
);
"""

DEVICE_COLS = ["device_id", "class", "name", "site_id", "region", "sldc_code", "criticality", "network_zone",
               "purdue_level", "protocols", "internet_exposed", "lon", "lat"]


def load_config() -> dict[str, Any]:
    return yaml.safe_load((ROOT / "config" / "isolation.yaml").read_text(encoding="utf-8"))


class IsolateIn(Strict):
    device_id: str = Field(min_length=3, max_length=64)
    level: str = Field(pattern=r"^L[1-4]$")
    reason: str = Field(min_length=3, max_length=500)
    ttl_s: int | None = Field(default=None, ge=60)
    alert_id: str | None = Field(default=None, max_length=64)
    incident_id: str | None = Field(default=None, max_length=64)


class ReleaseIn(Strict):
    note: str = Field(default="", max_length=500)


class AdminReleaseIn(Strict):
    reason: str = Field(min_length=10, max_length=1000)


class SiteReportIn(Strict):
    """What the field team found on site. Only a report that verifies the device clean releases the isolation."""
    cause: str = Field(pattern="^(attack_confirmed|false_alarm|equipment_fault|inconclusive)$")
    findings: str = Field(min_length=10, max_length=2000)
    actions_taken: str = Field(default="", max_length=2000)
    verified_clean: bool
    crew_id: str | None = Field(default=None, max_length=64)


class Ingest:
    """The ingest internal API (service JWT). Swappable in tests."""

    def __init__(self, base: str | None = None):
        self.base = base or f"http://127.0.0.1:{SERVICE_PORTS['ingest']}"

    def isolate(self, device_id: str, level: str, actor: str) -> dict[str, Any]:
        r = httpx.post(f"{self.base}/ingest/internal/isolate", json={"device_id": device_id, "level": level, "actor": actor},
                       headers=service_headers("incidents", "ingest"), timeout=10)
        if r.status_code == 404:
            return {"device_id": device_id, "skipped": "device is not on the live telemetry path (no ingest session to cut)"}
        r.raise_for_status()
        return r.json()

    def release(self, device_id: str, actor: str) -> dict[str, Any]:
        r = httpx.post(f"{self.base}/ingest/internal/release", json={"device_id": device_id, "actor": actor},
                       headers=service_headers("incidents", "ingest"), timeout=10)
        if r.status_code == 404:
            return {"device_id": device_id, "released": False}
        r.raise_for_status()
        return r.json()


class IsolationService:
    def __init__(self, oltp: Oltp, audit: AuditLog, bus: Any, lake: LakeReader, ingest: Any | None = None,
                 clock: Callable[[], float] = time.time, cfg: dict[str, Any] | None = None):
        self.oltp, self.audit, self.bus, self.lake, self.clock = oltp, audit, bus, lake, clock
        self.ingest = ingest or Ingest()
        self.cfg = cfg or load_config()
        oltp.migrate(DDL)

    # ------------------------------------------------------------------ helpers
    def device(self, p: Principal, device_id: str) -> dict[str, Any]:
        rows = self.lake.scoped("fleet__device", p.scope, Query(columns=DEVICE_COLS, where="device_id = ?",
                                                                 params=[device_id], limit=1))
        if not rows:
            raise HTTPException(404, detail="not_found")   # out of scope looks the same as missing
        return rows[0]

    def neighbours(self, p: Principal, device_id: str) -> list[dict[str, Any]]:
        try:
            return self.lake.sql_scoped(
                "fleet__topology_edge", p.scope, "src, dst, kind",
                tail="AND (src = ? OR dst = ?) LIMIT 50", params=[device_id, device_id])
        except Exception:
            return []

    @staticmethod
    def _row(r: Any) -> dict[str, Any]:
        d = dict(r)
        d["effects"] = json.loads(d.get("effects") or "{}")
        return d

    def _visible(self, p: Principal, row: dict[str, Any]) -> bool:
        if p.scope.level == ScopeLevel.national:
            return True
        if p.scope.level == ScopeLevel.region:
            return row.get("region") == p.scope.code
        return row.get("sldc_code") == p.scope.code

    def get(self, p: Principal, iid: str) -> dict[str, Any]:
        r = self.oltp.con().execute("SELECT * FROM iso_action WHERE id=?", (iid,)).fetchone()
        if r is None or not self._visible(p, dict(r)):
            raise HTTPException(404, detail="not_found")
        return self._row(r)

    def list(self, p: Principal, state: str | None, device_id: str | None, limit: int) -> list[dict[str, Any]]:
        sql, args = "SELECT * FROM iso_action WHERE 1=1", []
        if state:
            sql += " AND state = ?"
            args.append(state)
        if device_id:
            sql += " AND device_id = ?"
            args.append(device_id)
        sql += " ORDER BY ts_requested DESC LIMIT ?"
        args.append(limit * 4)
        rows = [self._row(r) for r in self.oltp.con().execute(sql, args)]
        return [r for r in rows if self._visible(p, r)][:limit]

    def active_levels(self) -> dict[str, str]:
        return {r["device_id"]: r["level"] for r in self.oltp.con().execute(
            "SELECT device_id, level FROM iso_action WHERE state='active'")}

    # ------------------------------------------------------------------ preview
    def preview(self, p: Principal, device_id: str) -> dict[str, Any]:
        d = self.device(p, device_id)
        crit = int(d.get("criticality") or 0)
        nb = self.neighbours(p, device_id)
        active = self.oltp.con().execute(
            "SELECT id, level, state, requested_by, release_due, ts_active FROM iso_action WHERE device_id=? AND state IN ('active','pending_approval')", (device_id,)).fetchone()
        safety = self.cfg["safety"].get(d["class"], self.cfg["safety"]["default"])
        return {
            "device": d,
            "levels": {k: {**v} for k, v in self.cfg["levels"].items()},
            "safety_note": safety,
            "two_person": crit >= int(self.cfg["two_person_min_criticality"]) and not self._demo_single(),
            "release": "the field team releases it with a site report (verified clean)",
            "connected": {"links": len(nb), "upstream": sorted({e["src"] for e in nb if e["dst"] == device_id})[:10],
                          "downstream": sorted({e["dst"] for e in nb if e["src"] == device_id})[:10]},
            "current": dict(active) if active else None,
            "blast_radius": f"/api/risk_ml/blast-radius/{device_id}",
            "attack_paths_cut": f"/api/risk_ml/risk/what-if (fixes=['isolate'])",
        }

    # ------------------------------------------------------------------ request / approve / release
    def request(self, p: Principal, body: IsolateIn) -> dict[str, Any]:
        d = self.device(p, body.device_id)
        if self.oltp.con().execute("SELECT 1 FROM iso_action WHERE device_id=? AND state IN ('active','pending_approval')",
                                   (body.device_id,)).fetchone():
            raise HTTPException(409, detail="already_isolated_or_pending")
        # no timer by default: an isolation stays until the field team's site report verifies the device clean
        ttl = min(int(body.ttl_s), int(self.cfg["max_ttl_s"])) if body.ttl_s else int(self.cfg.get("default_ttl_s") or 0)
        crit = int(d.get("criticality") or 0)
        two = crit >= int(self.cfg["two_person_min_criticality"]) and not self._demo_single()
        iid = "ISO-" + uuid.uuid4().hex[:10].upper()
        now = self.clock()
        with self.oltp.tx() as c:
            c.execute("INSERT INTO iso_action (id, device_id, level, state, reason, requested_by, ts_requested, ttl_s, "
                      "criticality, device_class, region, sldc_code, alert_id, incident_id) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                      (iid, body.device_id, body.level, "pending_approval", body.reason, p.username, now, ttl, crit,
                       d["class"], d["region"], d["sldc_code"], body.alert_id, body.incident_id))
            self.bus.publish("device.isolation.requested", {"id": iid, "device_id": body.device_id, "level": body.level,
                             "by": p.username, "two_person": two}, region=d["region"], sldc_code=d["sldc_code"], con=c)
        self.audit.append(p.username, "isolation.request", target=body.device_id,
                          detail={"id": iid, "level": body.level, "ttl_s": ttl, "two_person": two, "reason": body.reason})
        if two:
            return self.get(p, iid)
        return self._activate(p, iid, approver=p.username)

    def _demo_single(self) -> bool:
        """Demo only (isolation.yaml demo_single_officer): one officer may isolate a critical device. Honoured only
        in KARNA_ENV=dev with demo accounts on; the request is still audited with that flag."""
        from karna_common.settings import get_settings
        st = get_settings()
        return bool(self.cfg.get("demo_single_officer")) and st.demo_accounts_enabled and st.env == "dev"

    def approve(self, p: Principal, iid: str) -> dict[str, Any]:
        row = self.get(p, iid)
        if row["state"] != "pending_approval":
            raise HTTPException(409, detail="not_pending")
        if row["requested_by"] == p.username:
            raise HTTPException(409, detail="second_person_required")
        self.audit.append(p.username, "isolation.approve", target=row["device_id"], detail={"id": iid})
        return self._activate(p, iid, approver=p.username)

    def reject(self, p: Principal, iid: str, note: str) -> dict[str, Any]:
        row = self.get(p, iid)
        if row["state"] != "pending_approval":
            raise HTTPException(409, detail="not_pending")
        with self.oltp.tx() as c:
            c.execute("UPDATE iso_action SET state='rejected', released_by=?, ts_released=? WHERE id=?", (p.username, self.clock(), iid))
        self.audit.append(p.username, "isolation.reject", target=row["device_id"], detail={"id": iid, "note": note})
        return self.get(p, iid)

    def _activate(self, p: Principal, iid: str, approver: str) -> dict[str, Any]:
        row = self.get(p, iid)
        dev, level = row["device_id"], row["level"]
        lv = self.cfg["levels"][level]
        effects: dict[str, Any] = {"telemetry": lv["telemetry"], "commands": lv["commands"],
                                   "lateral_movement": lv["lateral_movement"]}
        now = self.clock()
        try:
            ing_level = "L2" if level == "L4" else level
            effects["ingest"] = self.ingest.isolate(dev, ing_level, actor=f"{approver} ({iid})")
        except Exception as e:
            with self.oltp.tx() as c:
                c.execute("UPDATE iso_action SET state='failed', effects=? WHERE id=?",
                          (json.dumps({"error": f"ingest: {type(e).__name__}"}), iid))
            self.audit.append(approver, "isolation.failed", target=dev, outcome="error", detail={"id": iid, "error": str(e)[:200]})
            raise HTTPException(502, detail="ingest_unreachable") from None
        with self.oltp.tx() as c:
            if level in ("L2", "L4"):
                rule_id = "FW-" + uuid.uuid4().hex[:8].upper()
                rule = f"deny any <-> {dev}; vlan quarantine; allow mgmt-jump -> {dev}:22 (forensics)"
                c.execute("INSERT INTO iso_fw_rule VALUES (?,?,?,?,?,?,NULL)",
                          (rule_id, iid, dev, rule, lv.get("adapter", "simulated"), now))
                effects["firewall"] = {"rule_id": rule_id, "rule": rule, "adapter": lv.get("adapter", "simulated")}
            if lv.get("dispatch"):
                rid = f"iso:{iid}"
                self.bus.publish("task.requested", {
                    "request_id": rid, "device_id": dev, "priority": "critical",
                    "title": f"Physical isolation of {dev} ({row['device_class']}): disconnect on site",
                    "incident_id": row.get("incident_id"), "alert_id": row.get("alert_id"),
                    "region": row["region"], "sldc_code": row["sldc_code"]},
                    region=row["region"], sldc_code=row["sldc_code"], con=c)
                effects["dispatch"] = {"request_id": rid}
            c.execute("UPDATE iso_action SET state='active', approved_by=?, ts_active=?, release_due=?, effects=? WHERE id=?",
                      (approver, now, now + row["ttl_s"] if row["ttl_s"] else None, json.dumps(effects), iid))
            self.bus.publish("device.isolation.active", {"id": iid, "device_id": dev, "level": level, "by": approver,
                             "effects": effects}, region=row["region"], sldc_code=row["sldc_code"], con=c)
        self.audit.append(approver, "isolation.activate", target=dev, detail={"id": iid, "level": level, "effects": effects})
        return self.get(p, iid)

    def _release_row(self, row: dict[str, Any], actor: str, note: str) -> None:
        dev = row["device_id"]
        try:
            self.ingest.release(dev, actor=f"{actor} ({row['id']})")
        except Exception as e:
            log.warning("ingest_release_failed", device=dev, error=str(e)[:200])
            raise
        now = self.clock()
        with self.oltp.tx() as c:
            c.execute("UPDATE iso_fw_rule SET ts_removed=? WHERE action_id=? AND ts_removed IS NULL", (now, row["id"]))
            c.execute("UPDATE iso_action SET state='released', released_by=?, ts_released=? WHERE id=?", (actor, now, row["id"]))
            self.bus.publish("device.isolation.released", {"id": row["id"], "device_id": dev, "by": actor, "note": note},
                             region=row["region"], sldc_code=row["sldc_code"], con=c)
        self.audit.append(actor, "isolation.release", target=dev, detail={"id": row["id"], "note": note})

    def site_report(self, p: Principal, iid: str, body: SiteReportIn) -> dict[str, Any]:
        """The field team reports from site. A report that verifies the device clean releases the isolation (and
        records the downtime); any other report keeps it isolated and is attached for the control room."""
        row = self.get(p, iid)
        if row["state"] != "active":
            raise HTTPException(409, detail="not_active")
        now = self.clock()
        release = body.verified_clean
        downtime = now - row["ts_active"] if row.get("ts_active") else None
        if release:
            try:
                self._release_row(row, p.username, f"site report: {body.cause.replace('_', ' ')}, verified clean")
            except Exception:
                raise HTTPException(502, detail="ingest_unreachable") from None
        rid = "SR-" + uuid.uuid4().hex[:10].upper()
        with self.oltp.tx() as c:
            c.execute("INSERT INTO iso_site_report VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                      (rid, iid, row["device_id"], p.username, body.crew_id, now, body.cause, body.findings,
                       body.actions_taken, int(body.verified_clean), "released" if release else "kept_isolated", downtime))
            self.bus.publish("device.isolation.site_report", {
                "id": iid, "report_id": rid, "device_id": row["device_id"], "cause": body.cause, "released": release,
                "alert_id": row.get("alert_id"), "downtime_s": downtime},
                region=row["region"], sldc_code=row["sldc_code"], con=c)
        self.audit.append(p.username, "isolation.site_report", target=row["device_id"],
                          detail={"id": iid, "report_id": rid, "cause": body.cause, "verified_clean": body.verified_clean,
                                  "released": release, "downtime_s": downtime})
        return self.get(p, iid) | {"site_reports": self.reports(iid)}

    def admin_release(self, p: Principal, iid: str, reason: str) -> dict[str, Any]:
        """An administrator releases without a site report (e.g. a confirmed false alarm before the crew arrives).
        Step-up, written reason, recorded as an override with the downtime."""
        row = self.get(p, iid)
        if row["state"] != "active":
            raise HTTPException(409, detail="not_active")
        downtime = self.clock() - row["ts_active"] if row.get("ts_active") else None
        try:
            self._release_row(row, p.username, f"admin override: {reason}")
        except Exception:
            raise HTTPException(502, detail="ingest_unreachable") from None
        with self.oltp.tx() as c:
            c.execute("INSERT INTO iso_site_report VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                      ("SR-" + uuid.uuid4().hex[:10].upper(), iid, row["device_id"], p.username, None, self.clock(),
                       "admin_override", reason, "", 0, "released", downtime))
        self.audit.append(p.username, "isolation.admin_release", target=row["device_id"],
                          detail={"id": iid, "reason": reason, "downtime_s": downtime})
        return self.get(p, iid) | {"site_reports": self.reports(iid)}

    def reports(self, iid: str) -> list[dict[str, Any]]:
        return [dict(r) for r in self.oltp.con().execute(
            "SELECT * FROM iso_site_report WHERE action_id=? ORDER BY ts", (iid,))]

    def tick(self) -> int:
        """Release isolations that were given an explicit time limit (none by default: see site_report)."""
        due = [dict(r) for r in self.oltp.con().execute(
            "SELECT * FROM iso_action WHERE state='active' AND release_due IS NOT NULL AND release_due <= ?", (self.clock(),))]
        n = 0
        for r in due:
            try:
                self._release_row(r, "system:isolation-timer", "auto-release: timer expired")
                n += 1
            except Exception:
                pass
        return n


def register(app: FastAPI, svc: IsolationService) -> None:
    @app.get("/isolation/levels")
    def levels(p: Principal = Depends(require("asset:read"))) -> dict[str, Any]:
        return {"levels": svc.cfg["levels"], "two_person_min_criticality": svc.cfg["two_person_min_criticality"],
                "release": "site_report", "default_ttl_s": svc.cfg.get("default_ttl_s") or None}

    @app.get("/isolation/preview/{device_id}")
    def preview(device_id: str, p: Principal = Depends(require("asset:read"))) -> dict[str, Any]:
        return svc.preview(p, device_id)

    from .isolation_impact import Impact
    imp = Impact(svc)

    @app.get("/isolation/impact/{device_id}")
    def impact(device_id: str, p: Principal = Depends(require("asset:read"))) -> dict[str, Any]:
        """Links, route to the control centre, what is affected, substitutes and cost per level (before isolating)."""
        return imp.impact(p, device_id)

    @app.get("/isolation")
    def items(state: str | None = Q(None, pattern="^(pending_approval|active|released|rejected|failed)$"),
              device_id: str | None = None, limit: int = Q(200, ge=1, le=1000),
              p: Principal = Depends(require("asset:read"))) -> list[dict[str, Any]]:
        return svc.list(p, state, device_id, limit)

    @app.get("/isolation/{iid}")
    def item(iid: str, p: Principal = Depends(require("asset:read"))) -> dict[str, Any]:
        return svc.get(p, iid) | {"site_reports": svc.reports(iid)}

    @app.post("/isolation", status_code=201)
    def request_iso(body: IsolateIn, p: Principal = Depends(require("device:isolate"))) -> dict[str, Any]:
        return svc.request(p, body)

    @app.post("/isolation/{iid}/approve")
    def approve(iid: str, p: Principal = Depends(require("device:isolate"))) -> dict[str, Any]:
        return svc.approve(p, iid)

    @app.post("/isolation/{iid}/reject")
    def reject(iid: str, body: ReleaseIn, p: Principal = Depends(require("device:isolate"))) -> dict[str, Any]:
        return svc.reject(p, iid, body.note)

    @app.post("/isolation/{iid}/admin-release")
    def admin_release(iid: str, body: AdminReleaseIn, p: Principal = Depends(require("isolation:override"))) -> dict[str, Any]:
        """Administrators only (step-up): release without a site report, with a written reason."""
        return svc.admin_release(p, iid, body.reason)

    @app.post("/isolation/{iid}/site-report")
    def site_report(iid: str, body: SiteReportIn, p: Principal = Depends(require("isolation:report"))) -> dict[str, Any]:
        """Filed by the field / remote team from site. Verified clean releases the isolation."""
        return svc.site_report(p, iid, body)

    @app.get("/internal/isolation/active")
    def active(caller: str = Depends(require_service("incidents"))) -> dict[str, Any]:
        if caller not in ("simulator", "sentinel", "assets", "judge"):
            raise HTTPException(403, detail="caller_not_allowed")
        return {"devices": svc.active_levels()}
