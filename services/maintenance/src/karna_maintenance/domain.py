"""Work orders (scheduled / predictive / incident), crews and rosters, dispatch, field task flow, maintenance
windows, Gantt/calendar/summary (REC-1). Clock injected; lake reads only via LakeReader."""
from __future__ import annotations

import json
import sqlite3
import time
import tomllib
import uuid
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path
from typing import Any, Protocol

import yaml

from karna_common.audit import AuditLog
from karna_common.auth import Principal
from karna_common.lake import LakeReader, Query, ScopeError
from karna_common.oltp import Oltp
from karna_common.settings import ROOT
from karna_contracts import Scope
from karna_security.fieldcrypto import FieldCrypto

from .repo import DDL
from .routing import Router, haversine_km

NATIONAL = Scope(level="national", code="IN")
PLANS = yaml.safe_load((Path(__file__).parent / "plans.yaml").read_text(encoding="utf-8"))
OPEN_STATES = ("proposed", "open", "assigned", "in_progress")
JSON_COLS = ("depends_on", "reason", "checklist", "readings", "route")
DEVICE_COLS = ["device_id", "class", "name", "site_id", "site_type", "region", "sldc_code", "lon", "lat", "criticality",
               "responsible_crew_id"]


class Clock(Protocol):
    def now(self) -> float: ...


class SystemClock:
    def now(self) -> float:
        return time.time()


class NotFound(Exception):
    pass


class Conflict(Exception):
    pass


class NotEvaluated(Exception):
    pass


def _row(r: sqlite3.Row | None) -> dict[str, Any] | None:
    if r is None:
        return None
    d = dict(r)
    for k in JSON_COLS:
        if isinstance(d.get(k), str):
            d[k] = json.loads(d[k])
    return d


def _iso(ts: float | None) -> str | None:
    return datetime.fromtimestamp(ts, timezone.utc).isoformat() if ts is not None else None


def parse_ts(v: Any) -> float | None:
    if v is None or v == "":
        return None
    if isinstance(v, (int, float)):
        return float(v)
    if isinstance(v, datetime):
        return (v if v.tzinfo else v.replace(tzinfo=timezone.utc)).timestamp()
    d = datetime.fromisoformat(str(v).replace("Z", "+00:00"))
    return (d if d.tzinfo else d.replace(tzinfo=timezone.utc)).timestamp()


class MaintenanceService:
    def __init__(self, oltp: Oltp, audit: AuditLog, bus: Any, lake: LakeReader, crypto: FieldCrypto, router: Router,
                 thresholds: dict[str, Any], clock: Clock | None = None):
        self.oltp, self.audit, self.bus, self.lake, self.crypto, self.router = oltp, audit, bus, lake, crypto, router
        self.cfg, self.mem = thresholds["maintenance"], thresholds["event_memory"]
        self.clock = clock or SystemClock()
        self.plans = {p["id"]: p for p in PLANS["plans"]}
        self.class_skills = PLANS["class_skills"]
        oltp.migrate(DDL)

    # ------------------------------------------------------------------ lake helpers
    def _scoped(self, view: str, scope: Scope, q: Query) -> list[dict[str, Any]]:
        try:
            return self.lake.scoped(view, scope, q)
        except ScopeError as e:
            raise NotEvaluated(str(e)) from e
        except Exception as e:
            raise NotEvaluated(f"{view} unavailable: {type(e).__name__}") from e

    def device(self, device_id: str, scope: Scope = NATIONAL) -> dict[str, Any] | None:
        rows = self._scoped("fleet__device", scope, Query(columns=DEVICE_COLS, where="device_id = ?", params=[device_id], limit=1))
        return rows[0] if rows else None

    def crew(self, crew_id: str, scope: Scope = NATIONAL) -> dict[str, Any] | None:
        rows = self._scoped("fleet__crew", scope, Query(where="crew_id = ?", params=[crew_id], limit=1))
        return rows[0] if rows else None

    @staticmethod
    def visible(p: Principal, row: dict[str, Any]) -> bool:
        if row.get("sldc_code"):
            return p.sees_area(row["sldc_code"], row.get("region"))
        if row.get("region"):
            return p.sees_region(row["region"])
        return p.scope.level.value == "national"

    # ------------------------------------------------------------------ crews
    def crews(self, p: Principal, *, near: tuple[float, float] | None, skill: str | None, limit: int) -> list[dict[str, Any]]:
        where, params = "TRUE", []
        if skill:
            where, params = "list_contains(string_split(skills, ','), ?)", [skill]
        rows = self._scoped("fleet__crew", p.scope, Query(where=where, params=params, limit=None if near else limit,
                                                          order_by="crew_id"))
        units = self._units({r["org_unit_id"] for r in rows}, p.scope)
        out = []
        for r in rows:
            u = units.get(r["org_unit_id"], {})
            d = {**r, "skills": r["skills"].split(","), "org_unit": u, "base": [r["base_lon"], r["base_lat"]],
                 "provenance": "synthetic"}
            if near:
                d["distance_km"] = round(haversine_km(near, (r["base_lon"], r["base_lat"])), 2)
            out.append(d)
        if near:
            out.sort(key=lambda x: x["distance_km"])
        return out[:limit]

    def _units(self, ids: set[str], scope: Scope) -> dict[str, dict[str, Any]]:
        if not ids:
            return {}
        rows = self._scoped("fleet__org_unit", scope, Query(where="org_unit_id IN (SELECT unnest(?))", params=[list(ids)],
                                                            limit=None))
        return {r["org_unit_id"]: r for r in rows}

    def org_chain(self, unit_id: str) -> list[dict[str, Any]]:
        """DISCOM -> circle -> division -> sub-division (or STU/PGCIL unit) for 'team to contact'."""
        out, cur = [], unit_id
        while cur:
            rows = self._scoped("fleet__org_unit", NATIONAL, Query(where="org_unit_id = ?", params=[cur], limit=1))
            if not rows:
                break
            out.append(rows[0])
            cur = rows[0]["parent_id"]
        return out[::-1]

    @lru_cache(maxsize=1)
    def _pgcil_regions(self) -> list[dict[str, Any]]:
        regs = self.lake.public("ref__powergrid_region", Query(limit=None))
        out = []
        for r in regs:
            town = self._scoped("grid__places", NATIONAL, Query(
                columns=["lon", "lat"], where="(name = ? OR name_en = ?) AND region = ? AND place IN ('city','town')",
                params=[r["hq_city"], r["hq_city"], r["grid_region"]], order_by="population DESC NULLS LAST", limit=1))
            out.append({**r, "hq": [town[0]["lon"], town[0]["lat"]] if town else None})
        return out

    def pgcil_region_for(self, crew: dict[str, Any]) -> dict[str, Any] | None:
        cands = [r for r in self._pgcil_regions() if r["grid_region"] == crew["region"] and r["hq"]]
        if not cands:
            return None
        best = min(cands, key=lambda r: haversine_km(tuple(r["hq"]), (crew["base_lon"], crew["base_lat"])))
        return {"region": best["region"], "hq_city": best["hq_city"], "grid_region": best["grid_region"]}

    def crew_detail(self, p: Principal, crew_id: str) -> dict[str, Any]:
        c = self.crew(crew_id, p.scope)
        if c is None:
            raise NotFound(crew_id)
        chain = self.org_chain(c["org_unit_id"])
        owner_kind = chain[-1]["owner_kind"] if chain else None
        roster = self.roster(p, crew_id, reveal=False)
        place = self._scoped("grid__places", NATIONAL, Query(
            columns=["name", "place"], where="sldc_code = ? AND place IN ('city','town','village')", params=[c["sldc_code"]],
            order_by=f"(lon - {float(c['base_lon'])})^2 + (lat - {float(c['base_lat'])})^2", limit=1))
        return {**c, "skills": c["skills"].split(","), "base": [c["base_lon"], c["base_lat"]],
                "base_place": place[0] if place else None, "org_chain": chain, "owner_kind": owner_kind,
                "pgcil_region": self.pgcil_region_for(c) if owner_kind == "pgcil" else None,
                "roster": roster["members"], "open_tasks": self._crew_open(crew_id), "provenance": "synthetic"}

    def _crew_open(self, crew_id: str) -> int:
        return self.oltp.con().execute(f"SELECT count(*) FROM mt_work_order WHERE crew_id=? AND status IN {OPEN_STATES}",
                                       (crew_id,)).fetchone()[0]

    def roster(self, p: Principal, crew_id: str, reveal: bool) -> dict[str, Any]:
        if self.crew(crew_id, p.scope) is None:
            raise NotFound(crew_id)
        rows = self._scoped("fleet__roster", p.scope, Query(
            columns=["person_id", "crew_id", "person_name", "designation", "phone_enc", "phone_masked", "shift", "synthetic"],
            where="crew_id = ?", params=[crew_id], order_by="person_id", limit=50))
        members = []
        for r in rows:
            m = {k: r[k] for k in ("person_id", "person_name", "designation", "shift", "synthetic")}
            m["phone"] = self.crypto.decrypt(r["phone_enc"], "roster.phone") if reveal else r["phone_masked"]
            m["phone_revealed"] = reveal
            members.append(m)
        if reveal:
            self.audit.append(p.username, "pii.decrypt", target=f"crew:{crew_id}",
                              detail={"field": "roster.phone", "persons": [m["person_id"] for m in members]})
        return {"crew_id": crew_id, "members": members, "provenance": "synthetic"}

    # ------------------------------------------------------------------ field user <-> crew
    def bind(self, actor: str, username: str, crew_id: str) -> dict[str, Any]:
        now = self.clock.now()
        with self.oltp.tx() as c:
            c.execute("INSERT INTO mt_crew_member VALUES (?,?,?,?) ON CONFLICT (username) DO UPDATE SET crew_id=excluded.crew_id, "
                      "bound_by=excluded.bound_by, bound_at=excluded.bound_at", (username, crew_id, actor, now))
        self.audit.append(actor, "crew.bind", target=username, detail={"crew_id": crew_id})
        return {"username": username, "crew_id": crew_id, "bound_at": now}

    def crew_of(self, username: str) -> str | None:
        r = self.oltp.con().execute("SELECT crew_id FROM mt_crew_member WHERE username=?", (username,)).fetchone()
        return r["crew_id"] if r else None

    def ensure_field_bindings(self, accounts_file: Path = ROOT / "config" / "demo_accounts.toml") -> int:
        """Bind each demo field account (grp=field, area scope) to the crew of its SLDC closest to the SLDC
        control centre. Data-driven from the seeded accounts and the lake; existing bindings are kept."""
        if not accounts_file.exists():
            return 0
        accts = tomllib.loads(accounts_file.read_text(encoding="utf-8")).get("account", [])
        sldc = {r["code"]: r for r in self.lake.public("ref__sldc", Query(columns=["code", "lat", "lon"], limit=None))}
        n = 0
        for a in accts:
            if a.get("grp") != "field" or a.get("scope_level") != "area" or self.crew_of(a["username"]):
                continue
            s = sldc.get(a["scope_code"])
            if not s or s["lon"] is None:
                continue
            crews = self._scoped("fleet__crew", NATIONAL, Query(
                where="sldc_code = ?", params=[a["scope_code"]],
                order_by=f"(base_lon - {float(s['lon'])})^2 + (base_lat - {float(s['lat'])})^2, crew_id", limit=1))
            if crews:
                self.bind("system:seed", a["username"], crews[0]["crew_id"])
                n += 1
        return n

    # ------------------------------------------------------------------ work orders
    def _new_id(self) -> str:
        d = datetime.fromtimestamp(self.clock.now(), timezone.utc).strftime("%Y%m%d")
        return f"WO-{d}-{uuid.uuid4().hex[:8]}"

    def get(self, p: Principal, wid: str) -> dict[str, Any]:
        r = _row(self.oltp.con().execute("SELECT * FROM mt_work_order WHERE id=?", (wid,)).fetchone())
        if r is None or not self.visible(p, r):
            raise NotFound(wid)
        return self._decorate(r)

    def _decorate(self, r: dict[str, Any]) -> dict[str, Any]:
        now = self.clock.now()
        due = r.get("due")
        r["overdue"] = bool(due and now > due and r["status"] in OPEN_STATES)
        r["sla_seconds_left"] = round(due - now) if due and r["status"] in OPEN_STATES else None
        return r

    def create(self, actor: str, *, kind: str, title: str, description: str = "", device_id: str | None = None,
               asset_id: str | None = None, site_id: str | None = None, priority: str = "medium", start: Any = None,
               end: Any = None, due: Any = None, plan_id: str | None = None, depends_on: list[str] = (),
               source: str | None = None, source_ref: str | None = None, request_id: str | None = None,
               alert_id: str | None = None, incident_id: str | None = None, reason: dict[str, Any] | None = None,
               region: str | None = None, sldc_code: str | None = None, status: str = "open",
               principal: Principal | None = None) -> dict[str, Any]:
        now = self.clock.now()
        dev = None
        if device_id:
            dev = self.device(device_id, principal.scope if principal else NATIONAL)
            if dev is None:
                raise NotFound(device_id)
        if dev:
            region, sldc_code, site_id = dev["region"], dev["sldc_code"], site_id or dev["site_id"]
        elif principal is not None and principal.scope.level.value != "national":
            if principal.scope.level.value == "area":
                if sldc_code not in (None, principal.scope.code):
                    raise NotFound("scope")
                region, sldc_code = principal.scope.region, principal.scope.code
            else:
                if region not in (None, principal.scope.code):
                    raise NotFound("scope")
                region = principal.scope.code
        plan = self.plans.get(plan_id) if plan_id else None
        if plan_id and plan is None:
            raise NotFound(plan_id)
        s, e = parse_ts(start), parse_ts(end)
        if s and not e and plan:
            e = s + plan["duration_h"] * 3600
        if s and e and e <= s:
            raise ValueError("end must be after start")
        sla = self.cfg["sla_hours"][priority]
        d = parse_ts(due) or (e if kind == "scheduled" and e else now + sla * 3600)
        checklist = [{"item": i, "done": False, "value": None} for i in (plan["checklist"] if plan else [])]
        wo = {"id": self._new_id(), "kind": kind, "title": title, "description": description, "plan_id": plan_id,
              "asset_id": asset_id or device_id or site_id, "device_id": device_id, "device_class": dev["class"] if dev else None,
              "site_id": site_id, "region": region, "sldc_code": sldc_code, "lon": dev["lon"] if dev else None,
              "lat": dev["lat"] if dev else None, "priority": priority, "start": s, "end": e, "due": d,
              "depends_on": json.dumps(list(depends_on)), "status": status, "source": source, "source_ref": source_ref,
              "request_id": request_id, "alert_id": alert_id, "incident_id": incident_id,
              "reason": json.dumps(reason or {}), "checklist": json.dumps(checklist), "created_by": actor,
              "created_at": now, "updated_at": now}
        try:
            with self.oltp.tx() as c:
                c.execute(f"INSERT INTO mt_work_order ({','.join(wo)}) VALUES ({','.join('?' * len(wo))})", list(wo.values()))
                self._ev(c, wo["id"], actor, "created", {"kind": kind, "source": source})
                full = _row(c.execute("SELECT * FROM mt_work_order WHERE id=?", (wo["id"],)).fetchone())
                self._publish("task.created", full, c)
        except sqlite3.IntegrityError as ex:
            raise Conflict(f"work order exists for request {request_id}") from ex
        self.audit.append(actor, "task.create", target=wo["id"], detail={"kind": kind, "device": device_id, "source": source,
                                                                          "request_id": request_id})
        return self._decorate(full)

    def _ev(self, c: sqlite3.Connection, wid: str, actor: str, action: str, detail: dict[str, Any]) -> None:
        c.execute("INSERT INTO mt_task_event (wo_id, ts, actor, action, detail) VALUES (?,?,?,?,?)",
                  (wid, self.clock.now(), actor, action, json.dumps(detail, default=str)))

    def _publish(self, subject: str, wo: dict[str, Any], c: sqlite3.Connection | None, **extra: Any) -> None:
        self.bus.publish(subject, {"task_id": wo["id"], "kind": wo["kind"], "state": wo["status"], "asset_id": wo["asset_id"],
                                   "device_id": wo["device_id"], "site_id": wo["site_id"], "crew_id": wo["crew_id"],
                                   "request_id": wo["request_id"], "alert_id": wo["alert_id"],
                                   "incident_id": wo["incident_id"], "priority": wo["priority"], "title": wo["title"],
                                   "due": _iso(wo["due"]), **extra},
                         region=wo["region"], sldc_code=wo["sldc_code"], con=c)

    def _update(self, actor: str, wid: str, sets: dict[str, Any], action: str, detail: dict[str, Any],
                subject: str = "task.updated") -> dict[str, Any]:
        sets = {**sets, "updated_at": self.clock.now()}
        with self.oltp.tx() as c:
            c.execute(f"UPDATE mt_work_order SET {','.join(f'{k}=?' for k in sets)} WHERE id=?",
                      [json.dumps(v) if isinstance(v, (list, dict)) else v for v in sets.values()] + [wid])
            self._ev(c, wid, actor, action, detail)
            new = _row(c.execute("SELECT * FROM mt_work_order WHERE id=?", (wid,)).fetchone())
            self._publish(subject, new, c)
        self.audit.append(actor, f"task.{action}", target=wid, detail=detail)
        return self._decorate(new)

    def items(self, p: Principal, *, device_id: str | None, source: str | None, state: str, kind: str | None,
              crew_id: str | None, limit: int) -> list[dict[str, Any]]:
        sql, prm = "SELECT * FROM mt_work_order WHERE 1=1", []
        for col, v in (("device_id", device_id), ("source", source), ("kind", kind), ("crew_id", crew_id)):
            if v:
                sql += f" AND {col}=?"
                prm.append(v)
        now = self.clock.now()
        if state == "open":
            sql += f" AND status IN {OPEN_STATES}"
        elif state == "overdue":
            sql += f" AND status IN {OPEN_STATES} AND due < ?"
            prm.append(now)
        elif state == "done":
            sql += " AND status = 'done'"
        rows = [_row(r) for r in self.oltp.con().execute(sql + " ORDER BY coalesce(start, due), id", prm)]
        return [self._decorate(r) for r in rows if self.visible(p, r)][:limit]

    def assign(self, p: Principal, wid: str, crew_id: str) -> dict[str, Any]:
        wo = self.get(p, wid)
        if wo["status"] not in ("proposed", "open", "assigned"):
            raise Conflict(f"cannot assign a {wo['status']} work order")
        crew = self.crew(crew_id, p.scope)
        if crew is None:
            raise NotFound(crew_id)
        route = self._route_for(wo, crew)
        return self._update(p.username, wid, {"crew_id": crew_id, "status": "assigned", "route": route}, "assign",
                            {"crew_id": crew_id, "route_source": route["source"] if route else None})

    def _route_for(self, wo: dict[str, Any], crew: dict[str, Any]) -> dict[str, Any] | None:
        if wo.get("lon") is None:
            return None
        return self.router.route((crew["base_lon"], crew["base_lat"]), (wo["lon"], wo["lat"]))

    def candidates(self, wo: dict[str, Any], limit: int = 5) -> list[dict[str, Any]]:
        if wo.get("lon") is None or not wo.get("sldc_code"):
            return []
        skill = self.class_skills.get(wo.get("device_class") or "")
        where, prm = "sldc_code = ?", [wo["sldc_code"]]
        if skill:
            where += " AND list_contains(string_split(skills, ','), ?)"
            prm.append(skill)
        crews = self._scoped("fleet__crew", NATIONAL, Query(where=where, params=prm, limit=None))
        out = []
        for c in crews:
            out.append({**c, "distance_km": round(haversine_km((c["base_lon"], c["base_lat"]), (wo["lon"], wo["lat"])), 2),
                        "open_tasks": self._crew_open(c["crew_id"])})
        out.sort(key=lambda c: (c["distance_km"], c["open_tasks"], c["crew_id"]))
        return out[:limit]

    def dispatch(self, actor: str, wid: str, p: Principal | None = None) -> dict[str, Any]:
        """Assign the nearest crew with the required skill in the asset's control area (straight-line ranking,
        then a road route for the chosen crew). The device's responsible crew is reported alongside."""
        wo = self.get(p, wid) if p else _row(self.oltp.con().execute("SELECT * FROM mt_work_order WHERE id=?", (wid,)).fetchone())
        if wo is None:
            raise NotFound(wid)
        cands = self.candidates(wo)
        if not cands:
            raise Conflict("no crew with the required skill in this control area")
        best = cands[0]
        route = self._route_for(wo, best)
        dev = self.device(wo["device_id"]) if wo.get("device_id") else None
        detail = {"crew_id": best["crew_id"], "distance_km": best["distance_km"],
                  "responsible_crew_id": dev.get("responsible_crew_id") if dev else None,
                  "route_source": route["source"] if route else None}
        out = self._update(actor, wid, {"crew_id": best["crew_id"], "status": "assigned", "route": route}, "dispatch", detail)
        out["candidates"] = [{k: c[k] for k in ("crew_id", "org_unit_id", "skills", "distance_km", "open_tasks")} for c in cands]
        out["responsible_crew_id"] = detail["responsible_crew_id"]
        return out

    def cancel(self, p: Principal, wid: str, reason: str) -> dict[str, Any]:
        wo = self.get(p, wid)
        if wo["status"] in ("done", "cancelled"):
            raise Conflict("already finished")
        return self._update(p.username, wid, {"status": "cancelled"}, "cancel", {"reason": reason}, "task.closed")

    def accept(self, p: Principal, wid: str) -> dict[str, Any]:
        wo = self.get(p, wid)
        if wo["status"] != "proposed":
            raise Conflict("only proposed (predictive) work orders are accepted")
        return self._update(p.username, wid, {"status": "open"}, "accept", {})

    # ------------------------------------------------------------------ field flow (task:act:own)
    def _owned(self, p: Principal, wid: str) -> dict[str, Any]:
        wo = self.get(p, wid)
        if p.can("task:act"):
            return wo
        if wo["crew_id"] is None or wo["crew_id"] != self.crew_of(p.username):
            raise NotFound(wid)  # someone else's task looks missing
        return wo

    def my_tasks(self, p: Principal) -> dict[str, Any]:
        crew = self.crew_of(p.username)
        if crew is None:
            return {"crew_id": None, "tasks": [], "reason": "account not bound to a crew"}
        rows = [_row(r) for r in self.oltp.con().execute(
            f"SELECT * FROM mt_work_order WHERE crew_id=? AND status IN {OPEN_STATES} ORDER BY coalesce(start, due)", (crew,))]
        return {"crew_id": crew, "tasks": [self._decorate(r) for r in rows if self.visible(p, r)]}

    def start(self, p: Principal, wid: str, lonlat: tuple[float, float] | None) -> dict[str, Any]:
        wo = self._owned(p, wid)
        if wo["status"] not in ("assigned", "open"):
            raise Conflict(f"cannot start a {wo['status']} work order")
        now = self.clock.now()
        win = None
        if wo["device_id"] or wo["site_id"]:
            win = self.open_window(p.username, device_id=wo["device_id"], site_id=None if wo["device_id"] else wo["site_id"],
                                   start=now, end=wo["end"] if wo["end"] and wo["end"] > now else now + 8 * 3600,
                                   reason=f"work order {wid}", wo_id=wid, region=wo["region"], sldc_code=wo["sldc_code"])
        detail = {"window_id": win["id"] if win else None}
        if lonlat and wo.get("lon") is not None:
            detail["distance_from_asset_km"] = round(haversine_km(lonlat, (wo["lon"], wo["lat"])), 3)
        return self._update(p.username, wid, {"status": "in_progress", "started_at": now,
                                              "window_id": win["id"] if win else None}, "start", detail)

    def checklist(self, p: Principal, wid: str, items: list[dict[str, Any]], readings: dict[str, float]) -> dict[str, Any]:
        wo = self._owned(p, wid)
        if wo["status"] != "in_progress":
            raise Conflict("start the work order first")
        cl = {i["item"]: i for i in wo["checklist"]}
        for it in items:
            if it["item"] not in cl and wo["plan_id"]:
                raise ValueError(f"unknown checklist item {it['item']!r}")
            cl[it["item"]] = {"item": it["item"], "done": it["done"], "value": it.get("value")}
        merged = {**wo["readings"], **readings}
        return self._update(p.username, wid, {"checklist": list(cl.values()), "readings": merged}, "checklist",
                            {"items": len(items), "readings": sorted(readings)})

    def close(self, p: Principal, wid: str, *, photo: bytes | None, signature_sha256: str, note: str,
              photo_dir: Path) -> dict[str, Any]:
        import hashlib
        wo = self._owned(p, wid)
        if wo["status"] != "in_progress":
            raise Conflict("start the work order first")
        undone = [c["item"] for c in wo["checklist"] if not c["done"]]
        if undone:
            raise Conflict(f"checklist incomplete: {undone[:3]}")
        photo_sha = None
        if photo:
            photo_sha = hashlib.sha256(photo).hexdigest()
            photo_dir.mkdir(parents=True, exist_ok=True)
            (photo_dir / photo_sha).write_bytes(photo)
        now = self.clock.now()
        if wo["window_id"]:
            self.close_window(p.username, wo["window_id"], internal=True)
        return self._update(p.username, wid, {"status": "done", "photo_sha256": photo_sha, "closed_signature": signature_sha256,
                                              "closed_by": p.username, "closed_at": now}, "close",
                            {"photo_sha256": photo_sha, "signature_sha256": signature_sha256, "note": note}, "task.closed")

    # ------------------------------------------------------------------ maintenance windows
    def open_window(self, actor: str, *, device_id: str | None, site_id: str | None, start: Any, end: Any, reason: str,
                    wo_id: str | None = None, region: str | None = None, sldc_code: str | None = None,
                    principal: Principal | None = None) -> dict[str, Any]:
        s, e = parse_ts(start), parse_ts(end)
        if not s or not e or e <= s:
            raise ValueError("window needs start < end")
        if device_id and (region is None or principal is not None):
            dev = self.device(device_id, principal.scope if principal else NATIONAL)
            if dev is None:
                raise NotFound(device_id)
            region, sldc_code, site_id = dev["region"], dev["sldc_code"], site_id or None
        elif principal is not None and principal.scope.level.value == "area":
            region, sldc_code = principal.scope.region, principal.scope.code
        elif principal is not None and principal.scope.level.value == "region":
            region = principal.scope.code
        win = {"id": f"MW-{uuid.uuid4().hex[:10]}", "region": region, "sldc_code": sldc_code, "site_id": site_id,
               "device_id": device_id, "start": s, "end": e, "reason": reason, "wo_id": wo_id, "status": "open",
               "created_by": actor, "created_at": self.clock.now()}
        with self.oltp.tx() as c:
            c.execute(f"INSERT INTO mt_window ({','.join(win)}) VALUES ({','.join('?' * len(win))})", list(win.values()))
            self.bus.publish("task.window.opened", {"window_id": win["id"], "device_id": device_id, "site_id": site_id,
                                                    "start": _iso(s), "end": _iso(e), "reason": reason, "wo_id": wo_id},
                             region=region, sldc_code=sldc_code, con=c)
        self.audit.append(actor, "task.window.open", target=win["id"], detail={"device": device_id, "site": site_id,
                                                                               "start": s, "end": e})
        return win

    def close_window(self, actor: str, win_id: str, internal: bool = False, p: Principal | None = None) -> dict[str, Any]:
        with self.oltp.tx() as c:
            w = c.execute("SELECT * FROM mt_window WHERE id=?", (win_id,)).fetchone()
            if w is None or (p is not None and not self.visible(p, dict(w))):
                raise NotFound(win_id)
            if w["status"] == "closed":
                return dict(w)
            now = self.clock.now()
            c.execute("UPDATE mt_window SET status='closed', closed_at=?, end=min(end, ?) WHERE id=?", (now, now, win_id))
            self.bus.publish("task.window.closed", {"window_id": win_id, "device_id": w["device_id"], "site_id": w["site_id"],
                                                    "start": _iso(w["start"]), "end": _iso(min(w["end"], now)),
                                                    "reason": w["reason"]}, region=w["region"], sldc_code=w["sldc_code"], con=c)
        self.audit.append(actor, "task.window.close", target=win_id)
        return dict(self.oltp.con().execute("SELECT * FROM mt_window WHERE id=?", (win_id,)).fetchone())

    def windows(self, p: Principal | None, active_only: bool) -> list[dict[str, Any]]:
        now = self.clock.now()
        sql = "SELECT * FROM mt_window"
        prm: list[Any] = []
        if active_only:
            sql += " WHERE status='open' AND start <= ? AND end > ?"
            prm = [now, now]
        rows = [dict(r) for r in self.oltp.con().execute(sql + " ORDER BY start", prm)]
        return [r for r in rows if p is None or self.visible(p, r)]

    # ------------------------------------------------------------------ predictive (risk.updated) and requests
    def on_risk(self, data: dict[str, Any], region: str | None, sldc: str | None, event_id: str) -> dict[str, Any] | None:
        """M33 failure_30d, M34 recurrence (REC-1), M12 RUL/health index, M13 DT failure -> proposed work order."""
        kind = data.get("kind")
        checks: list[tuple[str, float | None, float, bool]] = []  # (signal, value, threshold, fires)
        if kind == "failure_30d" or "p_fail_30d" in data:
            v = data.get("p", data.get("p_fail_30d"))
            checks.append(("m33_p_fail_30d", v, self.cfg["m33_p_fail_30d"], v is not None and v >= self.cfg["m33_p_fail_30d"]))
        if kind == "recurrence" or "p7d" in data or "p_recurrence_7d" in data:
            v = data.get("p7d", data.get("p_recurrence_7d"))
            checks.append(("rec1_p7d", v, self.mem["recurrence_p7d"], v is not None and v > self.mem["recurrence_p7d"]))
        if "rul_days" in data:
            v = data["rul_days"]
            checks.append(("m12_rul_days", v, self.cfg["rul_days_max"], v is not None and v < self.cfg["rul_days_max"]))
        if "health_index" in data:
            v = data["health_index"]
            checks.append(("m12_health_index", v, self.cfg["health_index_min"], v is not None and v < self.cfg["health_index_min"]))
        if kind == "dt_failure" or "dt_fail_p" in data:
            v = data.get("p", data.get("dt_fail_p"))
            checks.append(("m13_dt_failure_p", v, self.cfg["dt_failure_p"], v is not None and v >= self.cfg["dt_failure_p"]))
        if not checks:
            return None
        device_id = data.get("device_id") or (data.get("entity_id") if data.get("entity_type") == "device" else None)
        entity = device_id or data.get("element") or data.get("entity_id") or "?"
        fired = [c for c in checks if c[3]]
        now = self.clock.now()
        wo = None
        if fired:
            existing = self.oltp.con().execute(
                f"SELECT id FROM mt_work_order WHERE kind='predictive' AND asset_id=? AND status IN {OPEN_STATES}", (entity,)).fetchone()
            if existing is None:
                dev = None
                if device_id:
                    try:
                        dev = self.device(device_id)
                    except NotEvaluated:
                        dev = None
                if dev or (region or sldc):
                    sig = ", ".join(f"{s} {v:.3g} (threshold {t:g})" for s, v, t, _ in fired)
                    plan = next((pl for pl in self.plans.values() if dev and dev["class"] in pl["device_classes"]), None)
                    wo = self.create("svc:risk_ml", kind="predictive", title=f"Predictive maintenance: {entity}",
                                     description=f"Proposed by risk-ml signal: {sig}.", device_id=device_id if dev else None,
                                     asset_id=entity, priority="high", plan_id=plan["id"] if plan else None,
                                     due=now + self.cfg["predictive_due_days"] * 86400, source="risk.updated",
                                     source_ref=event_id, reason={"signals": [{"signal": s, "value": v, "threshold": t}
                                                                              for s, v, t, _ in fired],
                                                                  "payload": {k: data[k] for k in data if k != "components"}},
                                     region=region, sldc_code=sldc, status="proposed")
        with self.oltp.tx() as c:
            for s, v, t, f in checks:
                if v is None:
                    continue
                c.execute("INSERT OR IGNORE INTO mt_predictive_signal (ts, entity, device_id, region, sldc_code, kind, value, "
                          "threshold, fired, wo_id, event_id) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                          (now, entity, device_id, region, sldc, s, float(v), float(t), int(f), wo["id"] if wo else None,
                           f"{event_id}:{s}"))
        return wo

    def on_request(self, data: dict[str, Any], region: str | None, sldc: str | None) -> dict[str, Any] | None:
        """alerts/incidents `task.requested` -> work order + nearest crew -> task.created."""
        rid = data.get("request_id")
        if not rid:
            return None
        if self.oltp.con().execute("SELECT 1 FROM mt_work_order WHERE request_id=?", (rid,)).fetchone():
            return None
        prio = data.get("priority") if data.get("priority") in ("critical", "high", "medium", "low") else "high"
        dev_id = data.get("device_id")
        try:
            if dev_id and self.device(dev_id) is None:
                dev_id = None
        except NotEvaluated:
            dev_id = None
        try:
            wo = self.create(f"svc:{'incidents' if data.get('incident_id') else 'alerts'}",
                             kind="predictive" if data.get("kind") == "predictive" else "incident",
                             title=(data.get("title") or f"Field response {rid}")[:200], device_id=dev_id,
                             asset_id=data.get("asset_id"), site_id=data.get("site_id"), priority=prio, due=data.get("sla_due"),
                             source="task.requested", request_id=rid, alert_id=data.get("alert_id"),
                             incident_id=data.get("incident_id"), region=data.get("region") or region,
                             sldc_code=data.get("sldc_code") or sldc)
        except Conflict:
            return None
        try:
            return self.dispatch("system:dispatch", wo["id"])
        except (Conflict, NotEvaluated):
            return wo

    # ------------------------------------------------------------------ views
    def gantt(self, p: Principal, frm: float, to: float, crew_id: str | None) -> dict[str, Any]:
        rows = [r for r in self.items(p, device_id=None, source=None, state="all", kind=None, crew_id=crew_id, limit=100000)
                if (r["start"] or r["due"] or 0) < to and (r["end"] or r["due"] or 0) >= frm]
        lanes: dict[str, list[dict[str, Any]]] = {}
        for r in rows:
            bar_s = r["start"] or (r["due"] - 3600 if r["due"] else None)
            bar_e = r["end"] or r["due"]
            lanes.setdefault(r["crew_id"] or "unassigned", []).append(
                {"id": r["id"], "title": r["title"], "kind": r["kind"], "status": r["status"], "priority": r["priority"],
                 "start": _iso(bar_s), "end": _iso(bar_e), "planned": r["start"] is not None,
                 "depends_on": r["depends_on"], "overdue": r["overdue"], "device_id": r["device_id"],
                 "site_id": r.get("site_id"), "sldc_code": r.get("sldc_code"), "region": r.get("region")})

        def lane(k: str, v: list[dict[str, Any]]) -> dict[str, Any]:
            """The crew's org unit and owner, so a lane reads 'Ludhiana sub-division 1 (PSPCL)' instead of an id."""
            out: dict[str, Any] = {"crew_id": k, "items": v}
            c = self.crew(k, p.scope) if k != "unassigned" else None
            if c:
                chain = self.org_chain(c["org_unit_id"])
                unit = chain[-1] if chain else None
                out |= {"org_unit": unit["name"] if unit else None, "owner": unit["owner"] if unit else None,
                        "owner_kind": unit["owner_kind"] if unit else None, "sldc_code": c["sldc_code"]}
            return out

        return {"from": _iso(frm), "to": _iso(to), "lanes": [lane(k, v) for k, v in sorted(lanes.items())]}

    def calendar(self, p: Principal, month: str) -> dict[str, Any]:
        y, m = map(int, month.split("-"))
        start = datetime(y, m, 1, tzinfo=timezone.utc)
        end = datetime(y + (m == 12), m % 12 + 1, 1, tzinfo=timezone.utc)
        days: dict[str, dict[str, int]] = {}
        for r in self.items(p, device_id=None, source=None, state="all", kind=None, crew_id=None, limit=100000):
            t = r["start"] or r["due"]
            if t is None or not start.timestamp() <= t < end.timestamp():
                continue
            k = datetime.fromtimestamp(t, timezone.utc).date().isoformat()
            d = days.setdefault(k, {"total": 0, "scheduled": 0, "predictive": 0, "incident": 0, "overdue": 0, "done": 0})
            d["total"] += 1
            d[r["kind"]] += 1
            d["overdue"] += r["overdue"]
            d["done"] += r["status"] == "done"
        return {"month": month, "days": dict(sorted(days.items()))}

    def summary(self, p: Principal) -> dict[str, Any]:
        now = self.clock.now()
        rows = self.items(p, device_id=None, source=None, state="all", kind=None, crew_id=None, limit=100000)
        open_ = [r for r in rows if r["status"] in OPEN_STATES]
        sig = self.oltp.con().execute("SELECT kind, count(*) n, sum(fired) fired FROM mt_predictive_signal GROUP BY kind").fetchall()
        return {"open": len(open_), "overdue": sum(r["overdue"] for r in open_),
                "due_7d": sum(1 for r in open_ if r["due"] and now <= r["due"] < now + 7 * 86400),
                "predictive_proposed": sum(1 for r in open_ if r["kind"] == "predictive" and r["status"] == "proposed"),
                "by_kind": {k: sum(1 for r in open_ if r["kind"] == k) for k in ("scheduled", "predictive", "incident")},
                "done_30d": sum(1 for r in rows if r["status"] == "done" and (r["closed_at"] or 0) > now - 30 * 86400),
                "predictive_signals": [dict(s) for s in sig],
                "thresholds": {"m33_p_fail_30d": self.cfg["m33_p_fail_30d"], "rec1_p7d": self.mem["recurrence_p7d"],
                               "rul_days_max": self.cfg["rul_days_max"], "health_index_min": self.cfg["health_index_min"]}}

    def predictive(self, p: Principal, limit: int) -> list[dict[str, Any]]:
        rows = self.oltp.con().execute(
            "SELECT entity, device_id, region, sldc_code, kind, max(value) value, max(threshold) threshold, max(fired) fired, "
            "max(ts) ts, max(wo_id) wo_id FROM mt_predictive_signal GROUP BY entity, kind ORDER BY fired DESC, value DESC").fetchall()
        return [dict(r) for r in rows if self.visible(p, dict(r))][:limit]
