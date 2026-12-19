"""Incident lifecycle, CERT-In clocks, playbook runs, evidence custody, RCA/lessons, C-CMP and drills.

Pure logic over SQLite (karna_common.oltp) with an injected clock. Scope: an incident carries (region, sldc_code)
from its assets; callers outside that scope get NotFound (404), exactly like a missing id.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Protocol

from karna_common.audit import AuditLog
from karna_common.auth import Principal
from karna_common.lake import LakeReader, Query
from karna_common.oltp import Oltp
from karna_security import chain
from karna_security.fieldcrypto import FieldCrypto, mask_phone

from . import certin
from .catalog import Catalog
from .intel import Intel, clean_techniques
from .lakeviews import NATIONAL, NotEvaluated, public, scoped
from .repo import DDL

STATUSES = ["new", "triage", "contained", "eradicated", "recovered", "closed"]
MILESTONES = {"certin": "certin_reported_at", "csirt_power": "csirt_power_reported_at",
              "sectoral_cert": "sectoral_cert_reported_at", "nciipc": "nciipc_reported_at",
              "isac_power": "isac_power_uploaded_at"}
JSON_COLS = ("techniques", "warn_sent")


DEMO_PREFIX = "demo:"   # inc_certin_field.updated_by prefix for values filled from certin_form.yaml demo_defaults

class Clock(Protocol):
    def now(self) -> float: ...


class SystemClock:
    def now(self) -> float:
        return time.time()


class NotFound(Exception):
    pass


class Conflict(Exception):
    pass


@dataclass
class IrConfig:
    certin_h: float
    sabotage_h: float
    warn_minutes: list[int]
    retain_days: int
    correlate_s: float = 86400.0

    @classmethod
    def from_toml(cls, t: dict[str, Any]) -> "IrConfig":
        c = t["incidents"]
        return cls(c["certin_report_h"], c["sabotage_report_h"], sorted(c["warn_minutes"], reverse=True),
                   c["evidence_retain_days_after_close"], float(c.get("story_correlation_window_s", 86400)))


def parse_ts(v: Any) -> float | None:
    if v is None or v == "":
        return None
    if isinstance(v, (int, float)):
        return float(v)
    if isinstance(v, datetime):
        return v.timestamp()
    d = datetime.fromisoformat(str(v).replace("Z", "+00:00"))
    return (d if d.tzinfo else d.replace(tzinfo=timezone.utc)).timestamp()


def _row(r: sqlite3.Row | None) -> dict[str, Any] | None:
    if r is None:
        return None
    d = dict(r)
    for k in JSON_COLS:
        if k in d and isinstance(d[k], str):
            d[k] = json.loads(d[k])
    return d


class IncidentService:
    def __init__(self, oltp: Oltp, audit: AuditLog, bus: Any, lake: LakeReader, catalog: Catalog,
                 cfg: IrConfig, evidence_dir: Path, crypto: FieldCrypto, clock: Clock | None = None):
        self.oltp, self.audit, self.bus, self.lake, self.cat, self.cfg = oltp, audit, bus, lake, catalog, cfg
        self.intel = Intel(lake)
        self.evidence_dir, self.crypto = evidence_dir, crypto
        self.clock = clock or SystemClock()
        oltp.migrate(DDL)

    # ------------------------------------------------------------------ helpers
    def _new_id(self, prefix: str) -> str:
        d = datetime.fromtimestamp(self.clock.now(), timezone.utc).strftime("%Y%m%d")
        return f"{prefix}-{d}-{uuid.uuid4().hex[:8]}"

    @staticmethod
    def visible(p: Principal, inc: dict[str, Any]) -> bool:
        if inc.get("sldc_code"):
            return p.sees_area(inc["sldc_code"], inc.get("region"))
        if inc.get("region"):
            return p.sees_region(inc["region"])
        return p.scope.level.value == "national"

    def _get(self, iid: str) -> dict[str, Any]:
        r = _row(self.oltp.con().execute("SELECT * FROM inc_incident WHERE id=?", (iid,)).fetchone())
        if r is None:
            raise NotFound(iid)
        return r

    def get(self, p: Principal, iid: str) -> dict[str, Any]:
        inc = self._get(iid)
        if not self.visible(p, inc):
            raise NotFound(iid)
        return inc

    def _event(self, c: sqlite3.Connection, iid: str, actor: str, phase: str, note: str) -> None:
        c.execute("INSERT INTO inc_event (incident_id, ts, actor, phase, note) VALUES (?,?,?,?,?)",
                  (iid, self.clock.now(), actor, phase, note))

    def _publish(self, subject: str, inc: dict[str, Any], c: sqlite3.Connection | None = None, **extra: Any) -> None:
        data = {"incident_id": inc["id"], "category": inc.get("certin_category"), "state": inc["status"],
                "title": inc["title"], "certin_due_at": _iso(inc.get("certin_due_at")),
                "sabotage_due_at": _iso(inc.get("sabotage_due_at")), "is_drill": bool(inc.get("is_drill")), **extra}
        self.bus.publish(subject, data, region=inc.get("region"), sldc_code=inc.get("sldc_code"), con=c)

    def devices(self, device_ids: list[str]) -> list[dict[str, Any]]:
        if not device_ids:
            return []
        return scoped(self.lake, "fleet__device", NATIONAL, Query(
            columns=["device_id", "class", "name", "site_id", "site_type", "region", "sldc_code", "criticality", "vendor",
                     "model", "firmware_version", "network_zone", "protocols", "lon", "lat", "responsible_crew_id",
                     "internet_exposed"],
            where="device_id IN (SELECT unnest(?))", params=[list(device_ids)], limit=500))

    # ------------------------------------------------------------------ create
    def create(self, actor: str, *, title: str, summary: str = "", severity: str = "high", techniques: list[str] = (),
               device_ids: list[str] = (), certin_category: int | None = None, occurred_at: Any = None,
               detected_at: Any = None, noticed_at: Any = None, is_sabotage: bool = False,
               on_protected_system: bool = False, on_critical_system: bool | None = None, source_kind: str = "manual",
               source_id: str | None = None, region: str | None = None, sldc_code: str | None = None,
               owner: str | None = None, is_drill: bool = False, principal: Principal | None = None,
               extra_event: dict[str, Any] | None = None) -> dict[str, Any]:
        techniques = clean_techniques(list(techniques))
        now = self.clock.now()
        devs: list[dict[str, Any]] = []
        if device_ids:
            try:
                devs = self.devices(list(device_ids))
            except NotEvaluated:
                devs = []
            if principal is not None:
                found = {d["device_id"] for d in devs}
                if set(device_ids) - found or any(not principal.sees_area(d["sldc_code"], d["region"]) for d in devs):
                    raise NotFound("device")  # unknown or out-of-scope device looks the same
        if devs:
            sldcs = {d["sldc_code"] for d in devs}
            regions = {d["region"] for d in devs}
            sldc_code = sldc_code or (sldcs.pop() if len(sldcs) == 1 else None)
            region = region or (regions.pop() if len(regions) == 1 else None)
        if principal is not None and region is None and sldc_code is None and principal.scope.level.value != "national":
            region = principal.scope.region or (principal.scope.code if principal.scope.level.value == "region" else None)
            sldc_code = principal.scope.code if principal.scope.level.value == "area" else None
        if on_critical_system is None:
            on_critical_system = any(int(d.get("criticality") or 0) >= 4 for d in devs)
        tactics: set[str] = set()
        if techniques:
            try:
                tactics = {t for r in self.intel.resolve(techniques) for t in r["tactics"]}
            except NotEvaluated:
                tactics = set()
        sug, why = self.cat.suggest(techniques, [d["class"] for d in devs], tactics)
        if certin_category is None:
            certin_category, reason = sug, f"suggested: {why}"
        else:
            self.cat.category(certin_category)
            reason = f"set by {source_kind}" + (f" (suggestion was {sug}: {why})" if sug != certin_category else "")
        noticed = parse_ts(noticed_at) or now
        occurred = parse_ts(occurred_at)
        detected = parse_ts(detected_at) or noticed
        sab_clock = is_sabotage or on_protected_system
        inc = {
            "id": self._new_id("INC"), "title": title, "summary": summary, "status": "new",
            "certin_category": certin_category, "category_reason": reason, "severity": severity,
            "region": region, "sldc_code": sldc_code, "owner": owner, "is_reportable": 0 if is_drill else 1,
            "is_sabotage": int(is_sabotage), "on_critical_system": int(bool(on_critical_system)),
            "on_protected_system": int(on_protected_system), "is_drill": int(is_drill),
            "occurred_at": occurred, "detected_at": detected, "noticed_at": noticed,
            "certin_due_at": None if is_drill else noticed + self.cfg.certin_h * 3600,
            "sabotage_due_at": (None if is_drill or not sab_clock else (occurred or noticed) + self.cfg.sabotage_h * 3600),
            "source_kind": source_kind, "source_id": source_id, "techniques": json.dumps(techniques),
            "warn_sent": "[]", "created_by": actor, "created_at": now, "updated_at": now,
        }
        try:
            with self.oltp.tx() as c:
                cols = ",".join(inc)
                c.execute(f"INSERT INTO inc_incident ({cols}) VALUES ({','.join('?' * len(inc))})", list(inc.values()))
                for d in device_ids:
                    c.execute("INSERT OR IGNORE INTO inc_asset VALUES (?,?,?)", (inc["id"], d, "affected"))
                self._event(c, inc["id"], actor, "identify", f"opened from {source_kind}"
                            + (f" {source_id}" if source_id else "") + f"; category {certin_category} ({reason})")
                full = _row(c.execute("SELECT * FROM inc_incident WHERE id=?", (inc["id"],)).fetchone())
                self._publish("incident.opened", full, c, **(extra_event or {}))
        except sqlite3.IntegrityError as e:
            if source_id:
                raise Conflict(f"incident already open for {source_kind} {source_id}") from e
            raise
        self.audit.append(actor, "incident.open", target=inc["id"],
                          detail={"source": source_kind, "source_id": source_id, "category": certin_category,
                                  "certin_due_at": inc["certin_due_at"], "sabotage_due_at": inc["sabotage_due_at"]})
        return full

    def by_source(self, kind: str, sid: str) -> dict[str, Any] | None:
        return _row(self.oltp.con().execute("SELECT * FROM inc_incident WHERE source_kind=? AND source_id=?",
                                            (kind, sid)).fetchone())

    # ------------------------------------------------------------------ events from alerts / sentinel
    def on_alert(self, subject: str, data: dict[str, Any], region: str | None, sldc: str | None) -> dict[str, Any] | None:
        if subject != "alert.updated" or data.get("state") != "escalated" or not data.get("alert_id"):
            return None
        if self.by_source("alert", data["alert_id"]):
            return None
        ev = data.get("evidence") or {}
        try:
            return self.create(
                "svc:alerts", title=data.get("title") or f"Escalated alert {data['alert_id']}",
                summary=f"Escalated from alert {data['alert_id']} ({data.get('rule', '')}). " + (ev.get("summary") or ""),
                severity=_sev(data.get("severity")), techniques=data.get("techniques") or [],
                device_ids=[data["device_id"]] if data.get("device_id") else [], source_kind="alert",
                source_id=data["alert_id"], region=region, sldc_code=sldc, occurred_at=ev.get("first_seen"),
                detected_at=ev.get("detected_at"), extra_event={"alert_id": data["alert_id"]})
        except Conflict:
            return None

    def on_story(self, subject: str, data: dict[str, Any], region: str | None, sldc: str | None) -> dict[str, Any] | None:
        if subject != "cyber.story.reportable" or not data.get("story_id"):
            return None
        if self.by_source("story", data["story_id"]):
            return None
        devices = [d if isinstance(d, str) else d.get("device_id") for d in data.get("devices") or []]
        cat = data.get("certin_category_suggestion")
        try:
            cat = int(cat) if cat is not None else None
            if cat is not None:
                self.cat.category(cat)
        except (KeyError, ValueError):
            cat = None
        if self._join_story(data, [d for d in devices if d], cat, sldc) is not None:
            return None   # joined the open incident for this attack: nothing new opened
        try:
            return self.create(
                "svc:sentinel", title=data.get("title") or f"Attack story {data['story_id']}",
                summary=f"Reportable attack story {data['story_id']} ({data.get('canonical_class', '')}, "
                        f"priority {data.get('priority', '?')}).",
                severity={"P1": "critical", "P2": "high", "P3": "medium"}.get(data.get("priority"), "high"),
                techniques=data.get("techniques") or [], device_ids=[d for d in devices if d],
                certin_category=cat, occurred_at=data.get("first_seen"), detected_at=data.get("first_seen"),
                noticed_at=data.get("first_seen"), is_sabotage=bool(data.get("is_sabotage")),
                on_protected_system=bool(data.get("on_protected_system")), source_kind="story",
                source_id=data["story_id"], region=region, sldc_code=sldc, extra_event={"story_id": data["story_id"]})
        except Conflict:
            return None

    def _join_story(self, data: dict[str, Any], devices: list[str], cat: int | None, sldc: str | None) -> dict[str, Any] | None:
        """The same attack on more devices joins the open, unreported incident for that attack in the same control area
        (one CERT-In report per incident, listing the affected systems), instead of opening one incident per device."""
        title = data.get("title")
        if not title:
            return None
        first = parse_ts(data.get("first_seen")) or self.clock.now()
        with self.oltp.tx() as c:
            row = c.execute(
                "SELECT * FROM inc_incident WHERE source_kind='story' AND title=? AND coalesce(certin_category,-1)=? "
                "AND coalesce(sldc_code,'')=? AND status NOT IN ('closed','recovered') AND certin_reported_at IS NULL "
                "AND noticed_at >= ? ORDER BY noticed_at LIMIT 1",
                (title, cat if cat is not None else -1, sldc or "", first - self.cfg.correlate_s)).fetchone()
            if row is None:
                return None
            inc = _row(row)
            for d in devices:
                c.execute("INSERT OR IGNORE INTO inc_asset VALUES (?,?,?)", (inc["id"], d, "affected"))
            self._event(c, inc["id"], "svc:sentinel", "identify",
                        f"story {data['story_id']} joined ({data.get('canonical_class', '')}, {len(devices)} device(s))")
            c.execute("UPDATE inc_incident SET updated_at=? WHERE id=?", (self.clock.now(), inc["id"]))
        self.audit.append("svc:sentinel", "incident.story_joined", target=inc["id"],
                          detail={"story_id": data["story_id"], "devices": devices[:20]})
        return inc

    # ------------------------------------------------------------------ list / update
    def list(self, p: Principal, *, status: str | None, open_only: bool, limit: int) -> list[dict[str, Any]]:
        sql, prm = "SELECT * FROM inc_incident WHERE 1=1", []
        if status:
            sql += " AND status=?"
            prm.append(status)
        if open_only:
            sql += " AND status <> 'closed'"
        rows = [_row(r) for r in self.oltp.con().execute(sql + " ORDER BY noticed_at DESC", prm).fetchall()]
        return [self.with_clocks(r) for r in rows if self.visible(p, r)][:limit]

    def with_clocks(self, inc: dict[str, Any]) -> dict[str, Any]:
        now = self.clock.now()

        def clock(due: float | None, done: float | None, start: float | None) -> dict[str, Any] | None:
            if due is None:
                return None
            state = "met" if done and done <= due else "late" if done else "breached" if now > due else "running"
            return {"due_at": _iso(due), "started_at": _iso(start), "reported_at": _iso(done),
                    "seconds_left": None if done else round(due - now), "state": state}

        return {**inc, "clocks": {"certin_6h": clock(inc["certin_due_at"], inc["certin_reported_at"], inc["noticed_at"]),
                                  "sabotage_24h": clock(inc["sabotage_due_at"], inc["sectoral_cert_reported_at"],
                                                        inc["occurred_at"] or inc["noticed_at"])}}

    def detail(self, p: Principal, iid: str) -> dict[str, Any]:
        inc = self.with_clocks(self.get(p, iid))
        c = self.oltp.con()
        inc["assets"] = [dict(r) for r in c.execute("SELECT device_id, role FROM inc_asset WHERE incident_id=?", (iid,))]
        inc["timeline"] = [dict(r) for r in c.execute("SELECT ts, actor, phase, note FROM inc_event WHERE incident_id=? ORDER BY id", (iid,))]
        inc["category"] = self.cat.category(inc["certin_category"]) if inc["certin_category"] else None
        inc["rca"] = _loads(c.execute("SELECT * FROM inc_rca WHERE incident_id=?", (iid,)).fetchone(), "attack_techniques")
        inc["lessons"] = _loads(c.execute("SELECT * FROM inc_lessons WHERE incident_id=?", (iid,)).fetchone(), "shared_with")
        inc["reports"] = [dict(r) for r in c.execute("SELECT id, version, pdf_sha256, generated_at, generated_by, sent_via "
                                                     "FROM inc_certin_report WHERE incident_id=? ORDER BY version", (iid,))]
        return inc

    def transition(self, p: Principal, iid: str, status: str, note: str) -> dict[str, Any]:
        inc = self.get(p, iid)
        if status not in STATUSES:
            raise ValueError("unknown status")
        if STATUSES.index(status) <= STATUSES.index(inc["status"]):
            raise Conflict(f"cannot move from {inc['status']} to {status}")
        now = self.clock.now()
        if status == "closed" and inc["is_reportable"]:
            rca = self.oltp.con().execute("SELECT 1 FROM inc_rca WHERE incident_id=?", (iid,)).fetchone()
            if not rca:
                raise Conflict("RCA required before closing a reportable incident (CEA Art 10(b))")
        sets = {"status": status, "updated_at": now}
        if status == "recovered":
            sets["recovered_at"] = now
        if status == "closed":
            sets["closed_at"] = now
            if not inc["recovered_at"]:
                sets["recovered_at"] = now
        with self.oltp.tx() as c:
            c.execute(f"UPDATE inc_incident SET {','.join(f'{k}=?' for k in sets)} WHERE id=?", [*sets.values(), iid])
            if status == "closed":
                c.execute("UPDATE inc_evidence SET retain_until = ? WHERE incident_id=? AND (retain_until IS NULL OR retain_until < ?)",
                          (now + self.cfg.retain_days * 86400, iid, now + self.cfg.retain_days * 86400))
            self._event(c, iid, p.username, status, note or f"status -> {status}")
            new = _row(c.execute("SELECT * FROM inc_incident WHERE id=?", (iid,)).fetchone())
            self._publish("incident.closed" if status == "closed" else "incident.updated", new, c)
        self.audit.append(p.username, "incident.status", target=iid, detail={"from": inc["status"], "to": status})
        return self.with_clocks(new)

    def update_flags(self, p: Principal, iid: str, changes: dict[str, Any]) -> dict[str, Any]:
        inc = self.get(p, iid)
        if inc["status"] == "closed":
            raise Conflict("incident closed")
        sets: dict[str, Any] = {}
        if changes.get("certin_category") is not None:
            self.cat.category(changes["certin_category"])
            sets["certin_category"] = changes["certin_category"]
            sets["category_reason"] = f"set by {p.username}"
        for k in ("title", "summary", "severity", "owner"):
            if changes.get(k) is not None:
                sets[k] = changes[k]
        for k in ("is_sabotage", "on_protected_system", "on_critical_system"):
            if changes.get(k) is not None:
                sets[k] = int(changes[k])
        if changes.get("is_cyber_crisis"):
            sets["is_cyber_crisis"], sets["crisis_declared_by"] = 1, p.username
        sab = sets.get("is_sabotage", inc["is_sabotage"]) or sets.get("on_protected_system", inc["on_protected_system"])
        if sab and not inc["sabotage_due_at"] and not inc["is_drill"]:
            sets["sabotage_due_at"] = (inc["occurred_at"] or inc["noticed_at"]) + self.cfg.sabotage_h * 3600
        if not sets:
            return self.with_clocks(inc)
        sets["updated_at"] = self.clock.now()
        with self.oltp.tx() as c:
            c.execute(f"UPDATE inc_incident SET {','.join(f'{k}=?' for k in sets)} WHERE id=?", [*sets.values(), iid])
            self._event(c, iid, p.username, inc["status"], "updated " + ", ".join(k for k in sets if k != "updated_at"))
            new = _row(c.execute("SELECT * FROM inc_incident WHERE id=?", (iid,)).fetchone())
            self._publish("incident.updated", new, c)
        self.audit.append(p.username, "incident.update", target=iid, detail={k: v for k, v in sets.items() if k != "updated_at"})
        return self.with_clocks(new)

    def milestone(self, p: Principal, iid: str, kind: str, ref: str | None, at: Any) -> dict[str, Any]:
        inc = self.get(p, iid)
        col = MILESTONES[kind]
        ts = parse_ts(at) or self.clock.now()
        with self.oltp.tx() as c:
            c.execute(f"UPDATE inc_incident SET {col}=?, updated_at=?" + (", certin_ref=?" if kind == "certin" else "")
                      + " WHERE id=?", [ts, self.clock.now(), *([ref] if kind == "certin" else []), iid])
            self._event(c, iid, p.username, "report", f"{kind} reported at {_iso(ts)}" + (f" ref {ref}" if ref else ""))
            new = _row(c.execute("SELECT * FROM inc_incident WHERE id=?", (iid,)).fetchone())
            self._publish("incident.updated", new, c, milestone=kind)
        self.audit.append(p.username, f"incident.report.{kind}", target=iid, detail={"at": ts, "ref": ref})
        return self.with_clocks(new)

    # ------------------------------------------------------------------ clocks
    def tick(self) -> list[dict[str, Any]]:
        """Emit incident.clock.warn at T-60/T-15 and incident.clock.breach once, per clock. Idempotent."""
        now = self.clock.now()
        out = []
        rows = self.oltp.con().execute("SELECT * FROM inc_incident WHERE status <> 'closed' AND is_drill = 0").fetchall()
        for r in rows:
            inc = _row(r)
            sent = set(inc["warn_sent"])
            new: list[tuple[str, str, float, int | None]] = []
            for clk, due, done in (("certin_6h", inc["certin_due_at"], inc["certin_reported_at"]),
                                   ("sabotage_24h", inc["sabotage_due_at"], inc["sectoral_cert_reported_at"])):
                if due is None or done is not None:
                    continue
                if now >= due and f"{clk}:breach" not in sent:
                    new.append((clk, "breach", due, None))
                    continue
                for m in self.cfg.warn_minutes:
                    if due - m * 60 <= now < due and f"{clk}:{m}" not in sent:
                        # only the tightest warning that applies is emitted on a late tick, the wider ones are marked
                        new.append((clk, str(m), due, m))
            if not new:
                continue
            with self.oltp.tx() as c:
                cur = set(json.loads(c.execute("SELECT warn_sent FROM inc_incident WHERE id=?", (inc["id"],)).fetchone()[0]))
                emit = []
                for clk, tag, due, m in new:
                    if f"{clk}:{tag}" in cur:
                        continue
                    cur.add(f"{clk}:{tag}")
                    emit.append((clk, tag, due, m))
                c.execute("UPDATE inc_incident SET warn_sent=? WHERE id=?", (json.dumps(sorted(cur)), inc["id"]))
                # collapse several warnings of one clock on the same tick into the tightest one
                tightest: dict[str, tuple[str, str, float, int | None]] = {}
                for e in emit:
                    prev = tightest.get(e[0])
                    if prev is None or e[1] == "breach" or (prev[1] != "breach" and (e[3] or 0) < (prev[3] or 10**9)):
                        tightest[e[0]] = e
                for clk, tag, due, m in tightest.values():
                    subj = "incident.clock.breach" if tag == "breach" else "incident.clock.warn"
                    self._event(c, inc["id"], "system", inc["status"],
                                f"{clk} {'deadline passed' if tag == 'breach' else f'T-{m} min warning'}")
                    self._publish(subj, inc, c, clock=clk, minutes_left=round((due - now) / 60, 1), due_at=_iso(due))
                    out.append({"incident_id": inc["id"], "clock": clk, "kind": tag})
            for o in out:
                if o["incident_id"] == inc["id"]:
                    self.audit.append("system", f"incident.clock.{'breach' if o['kind'] == 'breach' else 'warn'}",
                                      target=inc["id"], detail=o)
        return out

    # ------------------------------------------------------------------ playbooks
    def playbooks(self, p: Principal, iid: str) -> dict[str, Any]:
        inc = self.get(p, iid)
        pbs = self.cat.playbooks_for(inc["certin_category"], inc["techniques"])
        runs = {(r["playbook_id"], r["step_no"]): dict(r) for r in self.oltp.con().execute(
            "SELECT * FROM inc_playbook_run WHERE incident_id=?", (iid,))}
        out = []
        for pb in pbs:
            steps = [{**s, "run": runs.get((pb["id"], s["step_no"]))} for s in pb["steps"]]
            out.append({**{k: v for k, v in pb.items() if k != "steps"}, "steps": steps,
                        "progress": round(sum(1 for s in steps if s["run"] and s["run"]["status"] != "in_progress") / len(steps), 3)})
        return {"incident_id": iid, "playbooks": out}

    def run_step(self, p: Principal, iid: str, pb_id: str, step_no: int, status: str, note: str | None) -> dict[str, Any]:
        inc = self.get(p, iid)
        if inc["status"] == "closed":
            raise Conflict("incident closed")
        pb = self.cat.playbooks.get(pb_id)
        if pb is None or pb not in self.cat.playbooks_for(inc["certin_category"], inc["techniques"]):
            raise NotFound(pb_id)
        step = next((s for s in pb["steps"] if s["step_no"] == step_no), None)
        if step is None:
            raise NotFound(f"{pb_id}#{step_no}")
        now = self.clock.now()
        req_id = None
        with self.oltp.tx() as c:
            if step["who"] == "field" and status in ("in_progress", "done"):
                prev = c.execute("SELECT task_request_id FROM inc_playbook_run WHERE incident_id=? AND playbook_id=? AND step_no=?",
                                 (iid, pb_id, step_no)).fetchone()
                req_id = prev["task_request_id"] if prev and prev["task_request_id"] else None
                if req_id is None:
                    req_id = f"TR-{uuid.uuid4().hex[:12]}"
                    asset = c.execute("SELECT device_id FROM inc_asset WHERE incident_id=? ORDER BY device_id LIMIT 1", (iid,)).fetchone()
                    self.bus.publish("task.requested", {
                        "request_id": req_id, "incident_id": iid, "alert_id": None,
                        "asset_id": asset["device_id"] if asset else None, "device_id": asset["device_id"] if asset else None,
                        "site_id": None, "kind": "incident", "priority": inc["severity"],
                        "sla_due": None, "title": f"{inc['id']}: {step['what']}"[:200],
                        "region": inc["region"], "sldc_code": inc["sldc_code"], "playbook_id": pb_id, "step_no": step_no},
                        region=inc["region"], sldc_code=inc["sldc_code"], con=c)
            c.execute("INSERT INTO inc_playbook_run VALUES (?,?,?,?,?,?,?,?) ON CONFLICT (incident_id, playbook_id, step_no) "
                      "DO UPDATE SET status=excluded.status, done_by=excluded.done_by, done_at=excluded.done_at, "
                      "note=excluded.note, task_request_id=coalesce(inc_playbook_run.task_request_id, excluded.task_request_id)",
                      (iid, pb_id, step_no, status, p.username, now, note, req_id))
            self._event(c, iid, p.username, step["phase"], f"{pb_id} step {step_no} {status}: {step['what']}"
                        + (f" (field task {req_id})" if req_id else ""))
        self.audit.append(p.username, "incident.playbook.step", target=iid,
                          detail={"playbook": pb_id, "step": step_no, "status": status, "task_request": req_id})
        return {"incident_id": iid, "playbook_id": pb_id, "step_no": step_no, "status": status, "task_request_id": req_id}

    # ------------------------------------------------------------------ evidence + custody
    def add_evidence(self, p: Principal, iid: str, *, data: bytes, filename: str, kind: str, device_id: str | None,
                     note: str | None) -> dict[str, Any]:
        inc = self.get(p, iid)
        digest = hashlib.sha256(data).hexdigest()
        self.evidence_dir.mkdir(parents=True, exist_ok=True)
        path = self.evidence_dir / digest
        if not path.exists():
            tmp = path.with_suffix(".tmp")
            tmp.write_bytes(data)
            tmp.replace(path)
        now = self.clock.now()
        eid = self._new_id("EV")
        retain = (inc["closed_at"] + self.cfg.retain_days * 86400) if inc["closed_at"] else None
        with self.oltp.tx() as c:
            c.execute("INSERT INTO inc_evidence (id, incident_id, device_id, kind, filename, sha256, size, collected_at, "
                      "collected_by, retain_until, note) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                      (eid, iid, device_id, kind, filename, digest, len(data), now, p.username, retain, note))
            self._custody(c, eid, None, p.username, "collected and lodged in evidence locker", now)
            root = self._root(c, iid)
            c.execute("UPDATE inc_incident SET evidence_root=?, updated_at=? WHERE id=?", (root, now, iid))
            self._event(c, iid, p.username, "contain", f"evidence {eid} {filename} sha256 {digest[:16]}…")
            if inc["ledger_requested_at"]:
                self.bus.publish("ledger.append", {"kind": "incident_evidence", "report_id": iid, "evidence_root": root,
                                                   "contract": "IncidentNotary", "method": "addEvidence",
                                                   "entity_type": "incident", "entity_id": iid},
                                 region=inc["region"], sldc_code=inc["sldc_code"], con=c)
        self.audit.append(p.username, "incident.evidence.add", target=iid,
                          detail={"evidence_id": eid, "sha256": digest, "size": len(data), "merkle_root": root})
        return {"id": eid, "sha256": digest, "size": len(data), "evidence_root": root}

    def _custody(self, c: sqlite3.Connection, eid: str, frm: str | None, to: str, reason: str, ts: float) -> None:
        last = c.execute("SELECT hash FROM inc_custody WHERE evidence_id=? ORDER BY id DESC LIMIT 1", (eid,)).fetchone()
        prev = last["hash"] if last else chain.GENESIS
        entry = {"evidence_id": eid, "from": frm, "to": to, "ts": round(ts, 3), "reason": reason}
        c.execute("INSERT INTO inc_custody (evidence_id, from_actor, to_actor, ts, reason, prev_hash, hash) VALUES (?,?,?,?,?,?,?)",
                  (eid, frm, to, round(ts, 3), reason, prev, chain.link(prev, entry)))

    @staticmethod
    def _root(c: sqlite3.Connection, iid: str) -> str:
        leaves = [r["sha256"] for r in c.execute("SELECT sha256 FROM inc_evidence WHERE incident_id=? ORDER BY rowid", (iid,))]
        return chain.merkle_root(leaves)

    def transfer(self, p: Principal, iid: str, eid: str, to_actor: str, reason: str) -> dict[str, Any]:
        self.get(p, iid)
        with self.oltp.tx() as c:
            ev = c.execute("SELECT * FROM inc_evidence WHERE id=? AND incident_id=?", (eid, iid)).fetchone()
            if ev is None:
                raise NotFound(eid)
            last = c.execute("SELECT to_actor FROM inc_custody WHERE evidence_id=? ORDER BY id DESC LIMIT 1", (eid,)).fetchone()
            self._custody(c, eid, last["to_actor"], to_actor, reason, self.clock.now())
        self.audit.append(p.username, "incident.evidence.custody", target=eid, detail={"to": to_actor, "reason": reason})
        return self.evidence_item(p, iid, eid)

    def evidence_item(self, p: Principal, iid: str, eid: str) -> dict[str, Any]:
        self.get(p, iid)
        c = self.oltp.con()
        ev = c.execute("SELECT * FROM inc_evidence WHERE id=? AND incident_id=?", (eid, iid)).fetchone()
        if ev is None:
            raise NotFound(eid)
        cust = [dict(r) for r in c.execute("SELECT from_actor, to_actor, ts, reason, prev_hash, hash FROM inc_custody "
                                           "WHERE evidence_id=? ORDER BY id", (eid,))]
        ok, _ = chain.verify_chain(({"evidence_id": eid, "from": r["from_actor"], "to": r["to_actor"], "ts": r["ts"],
                                     "reason": r["reason"]}, r["prev_hash"], r["hash"]) for r in cust)
        stored = self.evidence_dir / ev["sha256"]
        intact = stored.exists() and hashlib.sha256(stored.read_bytes()).hexdigest() == ev["sha256"]
        return {**dict(ev), "custody": cust, "custody_chain_ok": ok, "file_intact": intact}

    def evidence(self, p: Principal, iid: str) -> dict[str, Any]:
        self.get(p, iid)
        c = self.oltp.con()
        items = [dict(r) for r in c.execute("SELECT * FROM inc_evidence WHERE incident_id=? ORDER BY rowid", (iid,))]
        return {"incident_id": iid, "items": items, "merkle_root": self._root(c, iid)}

    # ------------------------------------------------------------------ RCA / lessons
    def set_rca(self, p: Principal, iid: str, root_cause: str, techniques: list[str], corrective: str) -> dict[str, Any]:
        self.get(p, iid)
        techniques = clean_techniques(techniques)
        now = self.clock.now()
        with self.oltp.tx() as c:
            c.execute("INSERT INTO inc_rca (incident_id, root_cause, attack_techniques, corrective_actions, updated_by, updated_at) "
                      "VALUES (?,?,?,?,?,?) ON CONFLICT (incident_id) DO UPDATE SET root_cause=excluded.root_cause, "
                      "attack_techniques=excluded.attack_techniques, corrective_actions=excluded.corrective_actions, "
                      "updated_by=excluded.updated_by, updated_at=excluded.updated_at, approved_by=NULL, approved_at=NULL",
                      (iid, root_cause, json.dumps(techniques), corrective, p.username, now))
            self._event(c, iid, p.username, "lessons", "RCA recorded")
        self.audit.append(p.username, "incident.rca", target=iid, detail={"techniques": techniques})
        return _loads(self.oltp.con().execute("SELECT * FROM inc_rca WHERE incident_id=?", (iid,)).fetchone(), "attack_techniques")

    def approve_rca(self, p: Principal, iid: str) -> dict[str, Any]:
        self.get(p, iid)
        with self.oltp.tx() as c:
            r = c.execute("SELECT updated_by FROM inc_rca WHERE incident_id=?", (iid,)).fetchone()
            if r is None:
                raise NotFound("rca")
            if r["updated_by"] == p.username:
                raise Conflict("four-eyes: the author cannot approve their own RCA")
            c.execute("UPDATE inc_rca SET approved_by=?, approved_at=? WHERE incident_id=?", (p.username, self.clock.now(), iid))
            self._event(c, iid, p.username, "lessons", "RCA approved")
        self.audit.append(p.username, "incident.rca.approve", target=iid)
        return _loads(self.oltp.con().execute("SELECT * FROM inc_rca WHERE incident_id=?", (iid,)).fetchone(), "attack_techniques")

    def set_lessons(self, p: Principal, iid: str, summary: str, control_changes: str, shared_with: list[str],
                    shared: bool) -> dict[str, Any]:
        self.get(p, iid)
        now = self.clock.now()
        with self.oltp.tx() as c:
            c.execute("INSERT INTO inc_lessons (incident_id, summary, control_changes, shared_with, shared_at, updated_by, updated_at) "
                      "VALUES (?,?,?,?,?,?,?) ON CONFLICT (incident_id) DO UPDATE SET summary=excluded.summary, "
                      "control_changes=excluded.control_changes, shared_with=excluded.shared_with, "
                      "shared_at=coalesce(inc_lessons.shared_at, excluded.shared_at), updated_by=excluded.updated_by, "
                      "updated_at=excluded.updated_at", (iid, summary, control_changes, json.dumps(shared_with),
                                                         now if shared else None, p.username, now))
            if shared and "ISAC-Power" in shared_with:
                c.execute("UPDATE inc_incident SET isac_power_uploaded_at=coalesce(isac_power_uploaded_at, ?) WHERE id=?", (now, iid))
            self._event(c, iid, p.username, "lessons", "lessons learned recorded" + (" and shared" if shared else ""))
        self.audit.append(p.username, "incident.lessons", target=iid, detail={"shared_with": shared_with, "shared": shared})
        return _loads(self.oltp.con().execute("SELECT * FROM inc_lessons WHERE incident_id=?", (iid,)).fetchone(), "shared_with")

    # ------------------------------------------------------------------ C-CMP
    def add_ccmp(self, p: Principal, d: dict[str, Any]) -> dict[str, Any]:
        vid = self._new_id("CCMP")
        row = {"id": vid, "version": d["version"], "sectoral_cert_reviewed_at": parse_ts(d.get("sectoral_cert_reviewed_at")),
               "certin_vetted_at": parse_ts(d.get("certin_vetted_at")), "board_approved_at": parse_ts(d.get("board_approved_at")),
               "next_review_due": parse_ts(d.get("next_review_due")), "doc_sha256": d.get("doc_sha256"),
               "notes": d.get("notes"), "drill_id": d.get("drill_id"), "created_by": p.username, "created_at": self.clock.now()}
        try:
            with self.oltp.tx() as c:
                c.execute(f"INSERT INTO inc_ccmp_version ({','.join(row)}) VALUES ({','.join('?' * len(row))})", list(row.values()))
        except sqlite3.IntegrityError as e:
            raise Conflict("version exists") from e
        self.audit.append(p.username, "ccmp.version", target=vid, detail={"version": d["version"], "drill_id": d.get("drill_id")})
        return row

    def ccmp(self) -> dict[str, Any]:
        c = self.oltp.con()
        versions = [dict(r) for r in c.execute("SELECT * FROM inc_ccmp_version ORDER BY created_at DESC")]
        contacts = [{k: r[k] for k in r.keys() if k != "phone_enc"} for r in c.execute("SELECT * FROM inc_ccmp_contact ORDER BY role")]
        return {"versions": versions, "contacts": contacts}

    def set_contact(self, p: Principal, role: str, d: dict[str, Any]) -> dict[str, Any]:
        now = self.clock.now()
        with self.oltp.tx() as c:
            c.execute("INSERT INTO inc_ccmp_contact VALUES (?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT (role) DO UPDATE SET "
                      "name=excluded.name, designation=excluded.designation, organisation=excluded.organisation, "
                      "address=excluded.address, email=excluded.email, phone_enc=excluded.phone_enc, "
                      "phone_masked=excluded.phone_masked, synthetic=excluded.synthetic, updated_by=excluded.updated_by, "
                      "updated_at=excluded.updated_at",
                      (role, d["name"], d["designation"], d["organisation"], d["address"], d["email"],
                       self.crypto.encrypt(d["phone"], "ccmp.phone"), mask_phone(d["phone"]), int(d.get("synthetic", True)),
                       p.username, now))
        self.audit.append(p.username, "ccmp.contact", target=role, detail={"name": d["name"]})
        return {"role": role, "name": d["name"], "phone_masked": mask_phone(d["phone"]), "updated_at": now}

    def _poc(self, actor: str, iid: str) -> dict[str, Any] | None:
        r = self.oltp.con().execute("SELECT * FROM inc_ccmp_contact WHERE role='certin_poc'").fetchone()
        if r is None:
            return None
        self.audit.append(actor, "pii.decrypt", target="ccmp:certin_poc", detail={"purpose": f"CERT-In report {iid}"})
        return {**dict(r), "phone": self.crypto.decrypt(r["phone_enc"], "ccmp.phone")}

    # ------------------------------------------------------------------ drills
    def create_drill(self, p: Principal, d: dict[str, Any]) -> dict[str, Any]:
        did = self._new_id("DRL")
        ev = None
        inc_id = None
        if d.get("grid_event_id"):
            ev = self.intel.grid_event(d["grid_event_id"])
            if ev is None:
                raise NotFound(d["grid_event_id"])
            mine = p.scope.region or (p.scope.code if p.scope.level.value == "region" else None)
            if p.scope.level.value != "national" and ev.get("region") != mine:
                raise NotFound(d["grid_event_id"])  # real events of other regions are not replayed by scoped users
            inc = self.create(p.username, title=f"[DRILL] {d['scenario']}"[:200],
                              summary=f"Tabletop replay of real grid event {ev['event_id']} ({ev.get('category')}, "
                                      f"{ev.get('start_ts')}): {str(ev.get('details') or '')[:600]}",
                              severity="high", techniques=d.get("techniques") or [], certin_category=d.get("certin_category") or 9,
                              occurred_at=ev.get("start_ts"), source_kind="drill", source_id=did, is_drill=True,
                              region=ev.get("region") if p.scope.level.value != "area" else p.scope.region,
                              sldc_code=p.scope.code if p.scope.level.value == "area" else None, principal=p)
            inc_id = inc["id"]
        row = {"id": did, "type": d["type"], "scenario": d["scenario"], "grid_event_id": d.get("grid_event_id"),
               "incident_id": inc_id, "held_on": parse_ts(d["held_on"]), "participants": json.dumps(d.get("participants") or []),
               "with_certin": int(d.get("with_certin", False)), "with_sectoral_cert": int(d.get("with_sectoral_cert", False)),
               "ccmp_version_id": d.get("ccmp_version_id"), "status": "planned",
               "region": p.scope.region if p.scope.level.value != "national" else None,
               "sldc_code": p.scope.code if p.scope.level.value == "area" else None,
               "created_by": p.username, "created_at": self.clock.now()}
        with self.oltp.tx() as c:
            c.execute(f"INSERT INTO inc_drill ({','.join(row)}) VALUES ({','.join('?' * len(row))})", list(row.values()))
        self.audit.append(p.username, "drill.create", target=did, detail={"grid_event_id": d.get("grid_event_id"), "incident": inc_id})
        return self.drill(p, did)

    def drill(self, p: Principal, did: str) -> dict[str, Any]:
        c = self.oltp.con()
        r = c.execute("SELECT * FROM inc_drill WHERE id=?", (did,)).fetchone()
        if r is None or not self.visible(p, dict(r)):
            raise NotFound(did)
        out = _loads(r, "participants")
        out["findings"] = [dict(x) for x in c.execute("SELECT * FROM inc_drill_finding WHERE drill_id=? ORDER BY due", (did,))]
        return out

    def drills(self, p: Principal) -> list[dict[str, Any]]:
        rows = self.oltp.con().execute("SELECT id FROM inc_drill ORDER BY held_on DESC").fetchall()
        out = []
        for r in rows:
            try:
                out.append(self.drill(p, r["id"]))
            except NotFound:
                pass
        return out

    def update_drill(self, p: Principal, did: str, status: str, report_sha256: str | None) -> dict[str, Any]:
        self.drill(p, did)
        with self.oltp.tx() as c:
            c.execute("UPDATE inc_drill SET status=?, report_sha256=coalesce(?, report_sha256) WHERE id=?", (status, report_sha256, did))
        self.audit.append(p.username, "drill.status", target=did, detail={"status": status})
        return self.drill(p, did)

    def add_finding(self, p: Principal, did: str, gap: str, owner: str, due: Any) -> dict[str, Any]:
        self.drill(p, did)
        fid = self._new_id("DF")
        with self.oltp.tx() as c:
            c.execute("INSERT INTO inc_drill_finding VALUES (?,?,?,?,?,NULL)", (fid, did, gap, owner, parse_ts(due)))
        self.audit.append(p.username, "drill.finding", target=did, detail={"finding": fid})
        return self.drill(p, did)

    def close_finding(self, p: Principal, did: str, fid: str) -> dict[str, Any]:
        self.drill(p, did)
        with self.oltp.tx() as c:
            n = c.execute("UPDATE inc_drill_finding SET closed_at=? WHERE id=? AND drill_id=? AND closed_at IS NULL",
                          (self.clock.now(), fid, did)).rowcount
        if not n:
            raise NotFound(fid)
        self.audit.append(p.username, "drill.finding.close", target=fid)
        return self.drill(p, did)

    # ------------------------------------------------------------------ CERT-In report
    def _report_inputs(self, actor: str, inc: dict[str, Any], version: int) -> dict[str, Any]:
        c = self.oltp.con()
        dev_ids = [r["device_id"] for r in c.execute("SELECT device_id FROM inc_asset WHERE incident_id=?", (inc["id"],))]
        notes = []
        try:
            devs = self.devices(dev_ids)
        except NotEvaluated as e:
            devs = []
            notes.append(str(e))
        locations = self._locations(devs)
        try:
            techs = self.intel.resolve(inc["techniques"])
        except NotEvaluated as e:
            techs = [{"id": t, "current_id": t, "name": None} for t in inc["techniques"]]
            notes.append(str(e))
        steps = []
        for r in c.execute("SELECT playbook_id, step_no, status FROM inc_playbook_run WHERE incident_id=? AND status='done' "
                           "ORDER BY done_at", (inc["id"],)):
            pb = self.cat.playbooks.get(r["playbook_id"])
            st = next((s for s in pb["steps"] if s["step_no"] == r["step_no"]), None) if pb else None
            if st:
                steps.append(st["what"])
        n_ev = c.execute("SELECT count(*) FROM inc_evidence WHERE incident_id=?", (inc["id"],)).fetchone()[0]
        payload = certin.build_payload(inc, category=self.cat.category(inc["certin_category"]), devices=devs,
                                       locations=locations, poc=self._poc(actor, inc["id"]), steps_done=steps,
                                       evidence=(n_ev, self._root(c, inc["id"]) if n_ev else None), techniques=techs,
                                       version=version)
        # values the reporting officer typed in (fields Karna cannot know, or corrections) replace the derived ones
        entered = {r["key"]: dict(r) for r in c.execute("SELECT key, value, updated_by, updated_at FROM inc_certin_field "
                                                          "WHERE incident_id=?", (inc["id"],))}
        for f in payload["fields"]:
            e = entered.get(f["key"])
            if e:
                f["derived"], f["value"] = f["value"], e["value"]
                demo = e["updated_by"].startswith(DEMO_PREFIX)
                f["status"] = certin.STATUS_DEMO if demo else certin.STATUS_ENTERED
                f["source"] = (f"demo value, filled by {e['updated_by'][len(DEMO_PREFIX):]}" if demo
                               else f"entered by {e['updated_by']}")
            elif f["status"] == certin.STATUS_NEEDS:
                f["source"] = "Karna does not hold this: please fill it in"
            else:
                f["source"] = "from Karna data"
        payload["counts"] = {st: sum(1 for f in payload["fields"] if f["status"] == st)
                             for st in (certin.STATUS_KARNA, certin.STATUS_NEEDS, certin.STATUS_ENTERED, certin.STATUS_DEMO)}
        payload["demo_fill_available"] = self._demo_defaults() is not None
        payload["notes"] = notes
        return payload

    def _demo_defaults(self) -> dict[str, str] | None:
        from karna_common.settings import get_settings
        d = certin.form_settings().get("demo_defaults") or {}
        if not d.get("enabled") or get_settings().env == "prod":
            return None
        return {str(k): str(v) for k, v in (d.get("values") or {}).items()}

    def report_demo_fill(self, p: Principal, iid: str) -> dict[str, Any]:
        """Fill only the fields Karna cannot fill (needs_input) with the configured demo defaults, so a demo can
        produce a complete PDF. Saved as entered values marked as demo, shown blue, and audited."""
        defaults = self._demo_defaults()
        if defaults is None:
            raise Conflict("demo values are switched off here")
        inc = self.get(p, iid)
        pre = self._report_inputs(p.username, inc, 0)
        todo = {f["key"]: defaults[f["key"]] for f in pre["fields"]
                if f["status"] == certin.STATUS_NEEDS and f["key"] in defaults}
        now = self.clock.now()
        if todo:
            with self.oltp.tx() as c:
                for k, v in todo.items():
                    c.execute("INSERT OR REPLACE INTO inc_certin_field VALUES (?,?,?,?,?)",
                              (iid, k, v, DEMO_PREFIX + p.username, now))
                self._event(c, iid, p.username, "report", f"CERT-In form: demo values filled for {', '.join(sorted(todo))}")
            self.audit.append(p.username, "incident.certin_report.demo_fill", target=iid, detail={"fields": sorted(todo)})
        return self.report_preview(p, inc["id"])

    def report_fields(self, p: Principal, iid: str, fields: dict[str, str]) -> dict[str, Any]:
        """Save what the reporting officer typed into the CERT-In form. Empty value = back to the derived value."""
        inc = self.get(p, iid)
        known = {k for k, _ in certin.FORM_FIELDS} - {"report_id"}
        bad = sorted(set(fields) - known)
        if bad:
            raise ValueError(f"unknown form fields: {bad}")
        now = self.clock.now()
        with self.oltp.tx() as c:
            for k, v in fields.items():
                if v.strip():
                    c.execute("INSERT OR REPLACE INTO inc_certin_field VALUES (?,?,?,?,?)", (iid, k, v.strip()[:2000], p.username, now))
                else:
                    c.execute("DELETE FROM inc_certin_field WHERE incident_id=? AND key=?", (iid, k))
            self._event(c, iid, p.username, "report", f"CERT-In form fields edited: {', '.join(sorted(fields))}")
        self.audit.append(p.username, "incident.certin_report.fields", target=iid, detail={"fields": sorted(fields)})
        return self.report_preview(p, inc["id"])

    def report_versions(self, p: Principal, iid: str) -> list[dict[str, Any]]:
        self.get(p, iid)
        return [{"version": r["version"], "id": r["id"], "generated_at": r["generated_at"], "generated_by": r["generated_by"],
                 "pdf_sha256": r["pdf_sha256"], "email_draft": json.loads(r["email_draft"]), "sent_via": r["sent_via"]}
                for r in self.oltp.con().execute("SELECT * FROM inc_certin_report WHERE incident_id=? ORDER BY version DESC", (iid,))]

    def _locations(self, devs: list[dict[str, Any]]) -> list[str]:
        out = []
        try:
            states = {r["code"]: r["state_ut"] for r in public(self.lake, "ref__sldc", Query(columns=["code", "state_ut"]))}
        except NotEvaluated:
            states = {}
        for d in devs[:5]:
            if d.get("lon") is None:
                continue
            try:
                town = scoped(self.lake, "grid__places", NATIONAL, Query(
                    columns=["name"], where="sldc_code = ? AND place IN ('city','town')", params=[d["sldc_code"]],
                    order_by=f"(lon - {float(d['lon'])})^2 + (lat - {float(d['lat'])})^2", limit=1))
            except NotEvaluated:
                town = []
            parts = [town[0]["name"] if town else None, states.get(d["sldc_code"])]
            loc = ", ".join(x for x in parts if x)
            if loc and loc not in out:
                out.append(loc)
        return out

    def report_preview(self, p: Principal, iid: str) -> dict[str, Any]:
        inc = self.get(p, iid)
        nxt = self.oltp.con().execute("SELECT coalesce(max(version), 0) + 1 FROM inc_certin_report WHERE incident_id=?",
                                      (iid,)).fetchone()[0]
        out = self._report_inputs(p.username, inc, nxt)
        out["preview"] = True
        return out

    def report_generate(self, p: Principal, iid: str) -> dict[str, Any]:
        inc = self.get(p, iid)
        if inc["is_drill"]:
            raise Conflict("drill incidents are not reported to CERT-In")
        with self.oltp.tx() as c:
            version = c.execute("SELECT coalesce(max(version), 0) + 1 FROM inc_certin_report WHERE incident_id=?", (iid,)).fetchone()[0]
        payload = self._report_inputs(p.username, inc, version)
        pdf = certin.render_pdf(payload)
        digest = certin.sha256(pdf)
        rep_dir = self.evidence_dir / "reports"
        rep_dir.mkdir(parents=True, exist_ok=True)
        fname = f"certin_{iid}_v{version}.pdf"
        (rep_dir / fname).write_bytes(pdf)
        draft = certin.email_draft(payload, digest, fname)
        now = self.clock.now()
        rid = f"{iid}-v{version}"
        with self.oltp.tx() as c:
            c.execute("INSERT INTO inc_certin_report VALUES (?,?,?,?,?,?,?,?,?,?)",
                      (rid, iid, version, json.dumps(payload), digest, str(rep_dir / fname), now, p.username,
                       json.dumps(draft), "draft_only"))
            root = self._root(c, iid)
            c.execute("UPDATE inc_incident SET ledger_requested_at=?, updated_at=? WHERE id=?", (now, now, iid))
            self.bus.publish("ledger.append", {
                "kind": "incident", "report_id": rid, "report_hash": digest,
                "evidence_root": root if root != chain.GENESIS else None,
                "detected_at": int(inc["detected_at"] or inc["noticed_at"]), "org": "CERT-IN",
                "contract": "IncidentNotary", "method": "notarise", "entity_type": "incident", "entity_id": iid},
                region=inc["region"], sldc_code=inc["sldc_code"], con=c)
            self._event(c, iid, p.username, "report", f"CERT-In report v{version} generated (sha256 {digest[:16]}…); email drafted, not sent")
        self.audit.append(p.username, "incident.certin_report.generate", target=iid,
                          detail={"report_id": rid, "pdf_sha256": digest, "sent": False})
        return {"report_id": rid, "version": version, "pdf_sha256": digest, "email_draft": draft, "payload": payload}

    def report_pdf(self, p: Principal, iid: str, version: int) -> tuple[bytes, str]:
        self.get(p, iid)
        r = self.oltp.con().execute("SELECT pdf_path, pdf_sha256 FROM inc_certin_report WHERE incident_id=? AND version=?",
                                    (iid, version)).fetchone()
        if r is None:
            raise NotFound("report")
        data = Path(r["pdf_path"]).read_bytes()
        if certin.sha256(data) != r["pdf_sha256"]:
            raise Conflict("stored report does not match its recorded hash")
        return data, Path(r["pdf_path"]).name

    # ------------------------------------------------------------------ compliance evidence (service-to-service)
    def ir_evidence(self) -> dict[str, Any]:
        """Per-SLDC aggregates the compliance service evaluates IR-01..IR-08 against (no PII)."""
        c = self.oltp.con()
        now = self.clock.now()
        inc = [_row(r) for r in c.execute("SELECT * FROM inc_incident WHERE is_drill = 0")]
        rca = {r["incident_id"] for r in c.execute("SELECT incident_id FROM inc_rca")}
        lessons = {r["incident_id"] for r in c.execute("SELECT incident_id FROM inc_lessons")}
        ev = {}
        for r in c.execute("SELECT incident_id, count(*) n, min(coalesce(retain_until, 0)) min_ret FROM inc_evidence GROUP BY 1"):
            ev[r["incident_id"]] = dict(r)
        rows = []
        for i in inc:
            late6 = (i["certin_reported_at"] or now) > i["certin_due_at"] if i["certin_due_at"] else False
            late24 = (i["sabotage_due_at"] is not None and ((i["sectoral_cert_reported_at"] or now) > i["sabotage_due_at"]))
            e = ev.get(i["id"], {"n": 0, "min_ret": 0})
            rows.append({"incident_id": i["id"], "region": i["region"], "sldc_code": i["sldc_code"], "status": i["status"],
                         "category": i["certin_category"], "certin_late": late6, "certin_reported": i["certin_reported_at"] is not None,
                         "sabotage_clock": i["sabotage_due_at"] is not None, "sabotage_late": late24,
                         "closed": i["status"] == "closed", "has_rca": i["id"] in rca, "has_lessons": i["id"] in lessons,
                         "isac_uploaded": i["isac_power_uploaded_at"] is not None, "evidence_items": e["n"],
                         "evidence_retained": (not i["closed_at"]) or e["n"] == 0 or
                         e["min_ret"] >= i["closed_at"] + self.cfg.retain_days * 86400 - 1})
        drills = [dict(r) for r in c.execute("SELECT id, status, held_on, region, sldc_code FROM inc_drill")]
        overdue = c.execute("SELECT count(*) FROM inc_drill_finding WHERE closed_at IS NULL AND due < ?", (now,)).fetchone()[0]
        ccmp = c.execute("SELECT * FROM inc_ccmp_version ORDER BY created_at DESC LIMIT 1").fetchone()
        contacts = {r["role"]: r["updated_at"] for r in c.execute("SELECT role, updated_at FROM inc_ccmp_contact")}
        ot = [n for n, cat in self.cat.categories.items() if cat["ot_applicable"]]
        with_pb = sorted({n for pb in self.cat.playbooks.values() for n in pb["certin_categories"]})
        return {"generated_at": now, "incidents": rows, "drills": drills, "overdue_drill_findings": overdue,
                "ccmp_latest": dict(ccmp) if ccmp else None, "contacts": contacts,
                "playbooks": {"ot_categories": ot, "categories_with_playbook": with_pb, "count": len(self.cat.playbooks)}}


def _iso(ts: float | None) -> str | None:
    return datetime.fromtimestamp(ts, timezone.utc).isoformat() if ts is not None else None


def _sev(s: Any) -> str:
    return s if s in ("info", "low", "medium", "high", "critical") else "high"


def _loads(r: sqlite3.Row | None, *cols: str) -> dict[str, Any] | None:
    if r is None:
        return None
    d = dict(r)
    for k in cols:
        if isinstance(d.get(k), str):
            d[k] = json.loads(d[k])
    return d


Handler = Callable[[str, dict[str, Any], str | None, str | None], Any]
