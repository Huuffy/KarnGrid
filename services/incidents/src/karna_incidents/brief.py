"""Response briefing for one attacked device (Cyber demo page, Mitigate step): GET /response/brief/{device_id}.

Facts first, all from Karñ data and config, scoped to the caller:
- when:      the open incident's occurrence / detection / noticed times and the CERT-In due time
- predicted: the attack class the detectors (rules + ML) assigned, with counts, priorities and ATT&CK techniques
- call:      who to call, in order: the crew on shift nearest the device (with phone, when the caller may see PII),
             the owning office, the control room on the device's route, the vendor, the CERT-In PoC and CSIRT-Power
- substitute and cost of isolating per level (isolation impact), cost if not stopped (config/isolation.yaml unstopped)

Then, on request (POST .../ai), one LLM call turns those facts into a short action briefing. Answers are cached per
(device, incident, model): the same incident never costs a second call. The model sees facts only, no phone numbers.
"""
from __future__ import annotations

import hashlib
import json
import time
from datetime import datetime, timezone
from typing import Any
from zoneinfo import ZoneInfo

import httpx
import structlog
from fastapi import Depends, FastAPI, HTTPException, Request

from karna_common import llm
from karna_common.auth import Principal, require

from . import certin
from .isolation_impact import Impact

log = structlog.get_logger("incidents.brief")
IST = ZoneInfo("Asia/Kolkata")
ASSETS = "http://127.0.0.1:8002"
SENTINEL = "http://127.0.0.1:8017"

DDL = """
CREATE TABLE IF NOT EXISTS inc_llm_brief (
  key TEXT PRIMARY KEY, device_id TEXT NOT NULL, incident_id TEXT, model TEXT NOT NULL, created_at REAL NOT NULL,
  created_by TEXT NOT NULL, input_tokens INTEGER NOT NULL, output_tokens INTEGER NOT NULL, latency_ms INTEGER NOT NULL,
  answer TEXT NOT NULL
);
"""

SYSTEM = (
    "You are the duty cyber-security officer in an Indian smart-city and power-grid command centre. You get facts "
    "about one attacked device as JSON. Use only those facts; never invent people, numbers or events. Answer with one "
    "JSON object and nothing else, in plain English a non-specialist understands, with these keys: "
    '"headline" (one sentence: what is happening and how serious), '
    '"predicted_attack" ({"type": short name, "stage": where in the attack it is, "why": one sentence citing the detections}), '
    '"when" (one sentence with the first detection time in IST and how long ago relative to now_ist), '
    '"isolate" ({"level": one of the level keys given, "why": one sentence weighing the substitute and the two costs}), '
    '"call_order" (list of {"who": exactly as given in the facts, "why": short reason}, most urgent first, at most 5), '
    '"substitute" (one sentence: what takes over while the device is isolated, or that nothing does), '
    '"cost" (one sentence comparing the cost of isolating with the cost if not stopped, in rupees), '
    '"next_steps" (list of at most 4 short imperative steps).'
)


def ist(ts: float | None) -> str | None:
    if not ts:
        return None
    return datetime.fromtimestamp(ts, timezone.utc).astimezone(IST).strftime("%d %b %Y %H:%M:%S IST")


def _inr(x: float) -> int:
    return int(round(x))


class Briefing:
    def __init__(self, svc: Any, iso: Any):
        self.svc, self.iso, self.imp = svc, iso, Impact(iso)
        self.svc.oltp.con().executescript(DDL)

    # ---------------------------------------------------------------- facts
    def _incident(self, p: Principal, device_id: str) -> dict[str, Any] | None:
        rows = self.svc.oltp.con().execute(
            "SELECT i.id FROM inc_incident i JOIN inc_asset a ON a.incident_id = i.id WHERE a.device_id = ? "
            "AND i.status NOT IN ('recovered','closed') ORDER BY coalesce(i.detected_at, i.noticed_at) DESC LIMIT 5",
            (device_id,)).fetchall()
        for r in rows:
            try:
                return self.svc.get(p, r["id"])
            except Exception:   # not in the caller's scope
                continue
        return None

    def _detections(self, auth: str, device_id: str) -> list[dict[str, Any]]:
        try:
            r = httpx.get(f"{SENTINEL}/cyber-alerts", params={"device_id": device_id, "include_shadow": True, "limit": 100},
                          headers={"Authorization": auth}, timeout=10)
            return r.json().get("items", []) if r.status_code == 200 else []
        except httpx.HTTPError:
            return []

    def _contacts(self, auth: str, device_id: str) -> dict[str, Any]:
        try:
            r = httpx.get(f"{ASSETS}/contacts/{device_id}", headers={"Authorization": auth}, timeout=15)
            return r.json() if r.status_code == 200 else {}
        except httpx.HTTPError:
            return {}

    @staticmethod
    def _on_shift(shift: str | None, hour: int) -> bool:
        try:
            a, b = (int(x) for x in str(shift).split("-"))
        except ValueError:
            return False
        return a <= hour < b if a < b else (hour >= a or hour < b)

    def facts(self, p: Principal, device_id: str, auth: str, since: float | None = None) -> dict[str, Any]:
        imp = self.imp.impact(p, device_id)            # raises NotFound outside scope
        dev = imp["device"]
        lake_dev = (self.svc.devices([device_id]) or [{}])[0]
        inc = self._incident(p, device_id)
        dets = self._detections(auth, device_id)
        now = time.time()

        # predicted attack type: what the detectors said, trusted (non-shadow) first
        def trusted(a: dict[str, Any]) -> bool:
            return not str(a.get("title", "")).startswith("[shadow]") and a.get("priority") != "P4"
        recent = sorted(dets, key=lambda a: max(a.get("ts") or 0, a.get("last_ts") or 0), reverse=True)
        classes: dict[str, dict[str, Any]] = {}
        for a in recent:
            c = classes.setdefault(a.get("canonical_class") or "unknown", {"count": 0, "trusted": 0, "best_priority": "P9",
                                                                           "sources": set(), "techniques": set()})
            c["count"] += 1
            c["trusted"] += int(trusted(a))
            c["best_priority"] = min(c["best_priority"], a.get("priority") or "P9")
            c["sources"].add(str(a.get("source", "")).split(":")[0])
            # techniques arrive as ids or as {id, name} objects (resolved by sentinel)
            c["techniques"].update(str(t.get("id") if isinstance(t, dict) else t) for t in (a.get("techniques") or []))
        ranked = sorted(classes.items(), key=lambda kv: (-kv[1]["trusted"], kv[1]["best_priority"], -kv[1]["count"]))
        predicted = [{"class": k, "detections": v["count"], "trusted": v["trusted"], "best_priority": v["best_priority"],
                      "by": sorted(v["sources"]), "techniques": sorted(v["techniques"])[:6]} for k, v in ranked[:4]]
        # "when": with `since` (the demo's launch time) only this run counts; an alert that was already open and fired
        # again counts from its latest firing, not from when it first opened.
        def fired(a: dict[str, Any]) -> float:
            ts, last = a.get("ts") or 0, a.get("last_ts") or a.get("ts") or 0
            return ts if not since or ts >= since else last
        window = [a for a in dets if not since or max(a.get("ts") or 0, a.get("last_ts") or 0) >= since]
        first_det = min((fired(a) for a in window if fired(a)), default=None)
        last_det = max((max(a.get("ts") or 0, a.get("last_ts") or 0) for a in window), default=None)

        # who to call, in order
        hour = datetime.now(IST).hour
        con = self._contacts(auth, device_id)
        calls: list[dict[str, Any]] = []
        crews = con.get("crews") or []
        if crews:
            c0 = crews[0]
            people = c0.get("people") or []
            duty = [x for x in people if self._on_shift(x.get("shift"), hour)] or people[:1]
            for x in duty[:2]:
                calls.append({"who": f"{x.get('person_name')} ({x.get('designation')}, field crew {c0.get('crew_id')})",
                              "phone": x.get("phone") or x.get("phone_masked"), "role": "field crew on shift",
                              "eta_min": c0.get("eta_min_estimated"), "distance_km": c0.get("distance_km")})
            ou = c0.get("org_unit") or {}
            if ou:
                calls.append({"who": f"{ou.get('name')} office ({ou.get('owner')})", "phone": None,
                              "role": "owning office: approves work on the asset"})
        route = imp.get("route") or []
        if len(route) > 1:
            hub = route[-1]
            calls.append({"who": f"{hub.get('name')} control room", "phone": None,
                          "role": "control room the device reports to: switch to the substitute, watch the process"})
        if lake_dev.get("vendor"):
            calls.append({"who": f"{lake_dev['vendor']} product security team (PSIRT)", "phone": None,
                          "role": f"vendor of the {lake_dev.get('model') or dev['class']}: firmware and indicators"})
        poc = None
        try:
            r = self.svc.oltp.con().execute("SELECT name, designation, organisation, email FROM inc_ccmp_contact "
                                            "WHERE role='certin_poc'").fetchone()
            poc = dict(r) if r else None
        except Exception:
            poc = None
        form = certin.form_settings()
        if poc:
            calls.append({"who": f"{poc['name']} ({poc['designation']})", "phone": None, "email": poc["email"],
                          "role": "CERT-In point of contact: files the 6-hour report"})
        calls.append({"who": "CSIRT-Power", "phone": None, "email": form["csirt_power_email"],
                      "role": "sector CSIRT: copy of the CERT-In report"})

        # costs
        levels = {k: {"name": v.get("name"), "per_hour_inr": _inr(v.get("per_hour_inr") or 0),
                      "one_off_inr": _inr(v.get("one_off_inr") or 0), "telemetry": v.get("telemetry"),
                      "commands": v.get("commands")} for k, v in (imp.get("levels") or {}).items()}
        un = self.iso.cfg.get("unstopped") or {}
        horizon = float(un.get("horizon_h", 6))
        rate = (un.get("by_class") or {}).get(dev["class"]) or un.get("default") or {}
        consumers = int((imp.get("downstream") or {}).get("consumers") or 0)
        per_hour = float(rate.get("per_hour_inr", 0)) + consumers * float(un.get("per_consumer_hour_inr", 0))
        unstopped = {"what": rate.get("what"), "per_hour_inr": _inr(per_hour), "one_off_inr": _inr(rate.get("one_off_inr", 0)),
                     "one_off_what": rate.get("one_off_what"), "horizon_h": horizon,
                     "total_inr": _inr(per_hour * horizon + float(rate.get("one_off_inr", 0))),
                     "consumers": consumers, "basis": un.get("basis")}
        for v in levels.values():
            v["total_inr"] = _inr(v["per_hour_inr"] * horizon + v["one_off_inr"])

        return {
            "device": {"id": device_id, "name": dev.get("name"), "class": dev["class"], "target": dev.get("target"),
                       "criticality": dev.get("criticality"), "area": dev.get("sldc_code"), "vendor": lake_dev.get("vendor"),
                       "model": lake_dev.get("model"), "lon": dev.get("lon"), "lat": dev.get("lat"),
                       "internet_exposed": bool(lake_dev.get("internet_exposed"))},
            "incident": ({"id": inc["id"], "title": inc["title"], "status": inc["status"], "severity": inc["severity"],
                          "certin_category": inc.get("certin_category"),
                          "occurred_ist": ist(inc.get("occurred_at")), "detected_ist": ist(inc.get("detected_at")),
                          "noticed_ist": ist(inc.get("noticed_at")), "certin_due_ist": ist(inc.get("certin_due_at")),
                          "certin_due_ts": inc.get("certin_due_at")} if inc else None),
            "when": {"first_detection_ist": ist(first_det), "last_detection_ist": ist(last_det), "first_detection_ts": first_det,
                     "minutes_ago": round((now - first_det) / 60, 1) if first_det else None, "now_ist": ist(now)},
            "predicted": predicted,
            "call": calls,
            "substitute": {"rule": imp.get("substitute_rule"), "items": (imp.get("substitutes") or [])[:3]},
            "route": [{"name": r.get("name"), "type": r.get("type"), "lon": r.get("lon"), "lat": r.get("lat")} for r in route],
            "crew": imp.get("crew"),
            "isolation_levels": levels,
            "cascade": self._cascade(imp),
            "unstopped": unstopped,
            "cost_basis": imp.get("cost_basis"),
            "currency": "INR",
            "power_note": imp.get("power"),
        }

    @staticmethod
    def _cascade(imp: dict[str, Any]) -> dict[str, Any]:
        """What loses power or control if the attacker wins: a substation's supplied essential sites (hospitals, water,
        transport, ...) with their backup hours, or for a device at a site, the substation that powers it."""
        site = imp.get("site") or {}
        sites = []
        for l in site.get("links") or []:
            o = l.get("other") or {}
            if l.get("kind") == "supply" and l.get("direction") == "out" and o.get("lon") is not None:
                sites.append({"id": o.get("id"), "name": o.get("name"), "type": o.get("type"), "sector": o.get("sector") or l.get("label"),
                              "backup_hours": o.get("backup_hours"), "lon": o.get("lon"), "lat": o.get("lat")})
        sites.sort(key=lambda x: (x["backup_hours"] if x["backup_hours"] is not None else 99))
        return {"kind": site.get("kind"), "substation": site.get("id"), "feeders": site.get("feeders"), "dts": site.get("dts"),
                "by_sector": site.get("fed_by_sector") or {}, "sites": sites[:40],
                "fed_by": site.get("fed_by"), "downstream": (imp.get("downstream") or {}).get("by_class") or {}}

    # ---------------------------------------------------------------- AI briefing (cached; at most one call)
    def _key(self, facts: dict[str, Any]) -> str:
        inc = facts.get("incident") or {}
        raw = f"{facts['device']['id']}|{inc.get('id')}|{llm.model_id()}"
        return hashlib.sha256(raw.encode()).hexdigest()[:32]

    def cached(self, facts: dict[str, Any]) -> dict[str, Any] | None:
        r = self.svc.oltp.con().execute("SELECT * FROM inc_llm_brief WHERE key=?", (self._key(facts),)).fetchone()
        if r is None:
            return None
        return {"answer": json.loads(r["answer"]), "model": r["model"], "input_tokens": r["input_tokens"],
                "output_tokens": r["output_tokens"], "latency_ms": r["latency_ms"], "created_at": r["created_at"],
                "created_by": r["created_by"], "cached": True}

    def ai(self, p: Principal, facts: dict[str, Any], fresh: bool = False) -> dict[str, Any]:
        hit = None if fresh else self.cached(facts)
        if hit:
            return hit
        if not llm.available():
            raise HTTPException(503, detail="no_llm_key")
        # the model sees facts only: no phone numbers or emails
        slim = json.loads(json.dumps(facts, default=str))
        for c in slim["call"]:
            c.pop("phone", None)
            c.pop("email", None)
        slim["substitute"]["items"] = [{k: s.get(k) for k in ("name", "class", "where", "km")} for s in slim["substitute"]["items"]]
        slim.pop("route", None)
        try:
            a = llm.converse(SYSTEM, json.dumps(slim, ensure_ascii=False), max_tokens=900)
            ans = llm.json_from(a.text)
        except llm.LlmError as e:
            log.warning("brief_llm_failed", error=str(e)[:200])
            raise HTTPException(502, detail=f"llm_failed: {str(e)[:160]}") from None
        now = time.time()
        inc = facts.get("incident") or {}
        with self.svc.oltp.tx() as c:
            c.execute("INSERT OR REPLACE INTO inc_llm_brief VALUES (?,?,?,?,?,?,?,?,?,?)",
                      (self._key(facts), facts["device"]["id"], inc.get("id"), a.model, now, p.username, a.input_tokens,
                       a.output_tokens, a.latency_ms, json.dumps(ans)))
        self.svc.audit.append(p.username, "response.brief.ai", target=facts["device"]["id"],
                              detail={"incident": inc.get("id"), "model": a.model, "tokens": a.input_tokens + a.output_tokens})
        return {"answer": ans, "model": a.model, "input_tokens": a.input_tokens, "output_tokens": a.output_tokens,
                "latency_ms": a.latency_ms, "created_at": now, "created_by": p.username, "cached": False}


def register(app: FastAPI, svc: Any, iso: Any, call: Any) -> None:
    b = Briefing(svc, iso)

    @app.get("/response/brief/{device_id}")
    def brief(device_id: str, request: Request, since: float | None = None,
              p: Principal = Depends(require("incident:read"))) -> dict[str, Any]:
        """Facts for responding to an attack on one device, plus the cached AI briefing if one was made. `since`
        (epoch s) limits "when it started" to detections from that time on (the demo's launch)."""
        facts = call(b.facts, p, device_id, request.headers.get("authorization", ""), since)
        return {**facts, "ai": b.cached(facts), "ai_available": llm.available(), "ai_model": llm.model_id() or None}

    @app.post("/response/brief/{device_id}/ai")
    def brief_ai(device_id: str, request: Request, since: float | None = None, fresh: bool = False,
                 p: Principal = Depends(require("incident:act"))) -> dict[str, Any]:
        """One LLM call for this device's incident (cached: pressing again returns the stored answer; fresh=true
        replaces it with a new call on the current facts)."""
        facts = call(b.facts, p, device_id, request.headers.get("authorization", ""), since)
        return b.ai(p, facts, fresh)
