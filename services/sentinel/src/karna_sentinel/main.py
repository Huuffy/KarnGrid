"""sentinel (port 8017): the dedicated cyber alert system (19). Collect → detect → enrich → score → stories →
route/notify/escalate → CERT-In → operator-approved actions → metrics.

Run: .venv/Scripts/python -m uvicorn karna_sentinel.main:build_app --factory --host 127.0.0.1 --port 8017
"""
from __future__ import annotations

import asyncio
import json
import time
from collections import defaultdict, deque
from contextlib import asynccontextmanager
from datetime import datetime
from typing import Any

import structlog
from fastapi import Body, Depends, HTTPException, Query as Q

from karna_common.app import create_app
from karna_common.audit import AuditLog
from karna_common.auth import Principal, public, require
from karna_common.bus import Bus
from karna_common.lake import LakeReader
from karna_common.oltp import Oltp
from karna_common.service_auth import require_service
from karna_common.settings import ROOT, load_toml
from karna_contracts import Scope, ScopeLevel
from karna_contracts.common import Strict

from .center import OPEN, Center
from .detect import Detection, DeviceCtx, Detector, load_rules

def _plain() -> dict[str, dict[str, str]]:
    import yaml as _yaml
    from karna_common.settings import ROOT as _ROOT
    return (_yaml.safe_load((_ROOT / "config" / "cyber_rules" / "taxonomy.yaml").read_text(encoding="utf-8")) or {}).get("plain", {})


PLAIN = _plain()   # config/cyber_rules/taxonomy.yaml `plain`: names and explanations for operators

log = structlog.get_logger("sentinel")
NATIONAL = Scope(level=ScopeLevel.national, code="IN")
NET_KINDS = ("network", "control", "remote_access")


class VerdictBody(Strict):
    verdict: str                      # true_positive | false_positive | wrong_class | benign_expected
    corrected_class: str | None = None
    note: str | None = None


class NoteBody(Strict):
    note: str | None = None
    assignee: str | None = None


class SuppressBody(Strict):
    reason: str
    hours: float
    rule_source: str | None = None
    device_id: str | None = None
    sldc_code: str | None = None


class OncallBody(Strict):
    scope_key: str
    tier: int
    recipient: str
    channels: str = "ws,push,email,sms"


def _ts(v: Any) -> float:
    return float(v) if isinstance(v, (int, float)) else datetime.fromisoformat(str(v)).timestamp()


def load_context(lake: LakeReader) -> tuple[dict[str, DeviceCtx], dict[str, set[str]], set[str], dict[str, str]]:
    kev = {r["cve"] for r in lake.sql_public("SELECT cve FROM cyber__kev")}
    kev_dev = {r["device_id"] for r in lake.sql_scoped("fleet__device_vulnerability", NATIONAL, "device_id, cve")
               if r["cve"] in kev}
    ess = defaultdict(int)
    for r in lake.sql_scoped("fleet__topology_edge", NATIONAL, "src, count(*) AS n", tail="AND kind='supply' GROUP BY src"):
        ess[r["src"]] = r["n"]
    devices = {r["device_id"]: DeviceCtx(r["device_id"], r["class"], int(r["criticality"]), r["region"], r["sldc_code"],
                                         r["site_id"], bool(r["internet_exposed"]), int(r["cve_count"]), r["device_id"] in kev_dev,
                                         ess.get(r["site_id"], 0))
               for r in lake.sql_scoped("fleet__device", NATIONAL,
                                        "device_id, class, criticality, region, sldc_code, site_id, internet_exposed, cve_count")}
    adj: dict[str, set[str]] = defaultdict(set)
    for r in lake.sql_scoped("fleet__topology_edge", NATIONAL, "src, dst", tail=f"AND kind IN {NET_KINDS}"):
        adj[r["src"]].add(r["dst"])
        adj[r["dst"]].add(r["src"])
    iocs = {r["ioc"] for r in lake.sql_public(
        "SELECT DISTINCT host AS ioc FROM intel__urlhaus_in WHERE host IS NOT NULL UNION "
        "SELECT DISTINCT ip FROM intel__urlhaus_in WHERE ip IS NOT NULL UNION "
        "SELECT DISTINCT dst_ip FROM intel__feodo_c2 WHERE dst_ip IS NOT NULL")}
    revoked = _revoked(lake)
    return devices, adj, iocs, revoked


def _has(lake: LakeReader, view: str, col: str) -> bool:
    try:
        return any(r["column_name"] == col for r in lake.sql_public(f"SELECT column_name FROM (DESCRIBE {view})"))
    except Exception:
        return False


def _revoked(lake: LakeReader) -> dict[str, str]:
    try:
        rows = lake.sql_public("SELECT * FROM cyber__attack_ics_revoked_map")
    except Exception:
        return {}
    out = {}
    for r in rows:
        keys = list(r)
        old = r.get("revoked_id") or r.get("old_id") or r.get(keys[0])
        new = r.get("replacement_id") or r.get("new_id") or r.get(keys[1] if len(keys) > 1 else keys[0])
        if old and new:
            out[str(old)] = str(new)
    return out


def load_brain() -> tuple[Any, str]:
    try:
        from karna_ml.serve import CyberBrain  # trained artefacts from the ML track
        b = CyberBrain()
        return b, "loaded"
    except Exception as e:  # honest status: rules still run; S29/S30 show the model as not loaded
        return None, f"not loaded: {type(e).__name__}: {e}"[:200]


def build_app(oltp: Oltp | None = None, lake: LakeReader | None = None, bus: Any = None, context: tuple | None = None,
              brain: Any = "auto", run_background: bool = True) -> Any:
    oltp = oltp or Oltp()
    lake = lake or LakeReader()
    devices, adj, iocs, revoked = context if context is not None else load_context(lake)
    if brain == "auto":
        brain, brain_status = load_brain()
    else:
        brain_status = "loaded" if brain is not None else "not loaded: disabled"
    bus = bus or Bus(oltp, "sentinel")
    audit = AuditLog(oltp, "sentinel")
    th = load_toml("thresholds")
    detector = Detector(devices, load_rules(revoked=revoked), iocs, brain)
    if brain is not None and th["cyber_alert"].get("ml_shadow_unless_gate", True):
        try:
            import json as _json
            reg = _json.loads((ROOT / "ml" / "artefacts" / "registry.json").read_text(encoding="utf-8"))["models"].get("M36", {})
            detector.shadow = reg.get("gate_pass") is not True
            nov = [g for g in reg.get("gates", []) if str(g.get("metric", "")).startswith("novelty.")]
            detector.shadow_novelty = not nov or not all(g.get("pass") is True for g in nov)
        except Exception:
            detector.shadow = detector.shadow_novelty = True
        if detector.shadow:
            brain_status += " (shadow mode: M36 classifier below its plan gates; its detections are P4 and do not notify"
            brain_status += "; novelty passes its own gates and alerts)" if not detector.shadow_novelty else ")"
    center = Center(oltp, audit, bus.publish, devices, neighbours=lambda d: adj.get(d, set()))
    recent_sec: dict[str, deque] = defaultdict(lambda: deque(maxlen=50))   # device -> (ts, class)
    recent_phys: dict[str, deque] = defaultdict(lambda: deque(maxlen=50))
    cp_window = th["event_memory"]["cp_window_min"] * 60
    cp1_rank = {"P1": 1, "P2": 2, "P3": 3, "P4": 4}
    cp1_min = cp1_rank[th["event_memory"].get("cp1_min_priority", "P3")]
    cp1_skip = set(th["event_memory"].get("cp1_physical_exclude", []))

    def emit(dets: list[Detection]) -> list[dict[str, Any]]:
        out = []
        for d in dets:
            a = center.ingest(d)
            # only a trusted detection is a security event for CP-1: shadow-mode model output (P4, "[shadow]") is
            # deliberately untrusted and must not be promoted to a P1/P2 "cyber-physical" alert by correlation
            if a:
                trusted = not str(a.get("title", "")).startswith("[shadow]") and cp1_rank.get(a.get("priority"), 9) <= cp1_min
            else:   # a repeat on an open alert: trust by detector (rules and novelty yes, the ML layer only via its alert)
                trusted = not d.source.startswith("ml")
            if d.device_id and not d.source.startswith("correlation") and trusted:
                recent_sec[d.device_id].append((d.ts or time.time(), d.canonical_class))
                out += _cp1(d.device_id, d.ts or time.time())
            if a:
                out.append(a)
        return out

    def _upstream(did: str) -> set[str]:
        return {did} | adj.get(did, set())

    def _cp1(did: str, ts: float) -> list[dict[str, Any]]:
        """CP-1: physical anomaly + security event on the same or an adjacent device within the window."""
        for n in _upstream(did):
            for pts, rule in recent_phys.get(n, ()):
                if abs(ts - pts) <= cp_window:
                    a = center.ingest(Detection(did, "correlation:CP-1", "tamper_fdi", 0.9, ["T0832", "T0855"],
                                                f"Cyber-physical: security event + {rule} on {n}", None,
                                                {"physical_rule": rule, "physical_device": n}, {"rule": "CP-1"}, ts))
                    return [a] if a else []
        return []

    ml_queue: list[tuple[str, str, dict[str, Any], float]] = []

    async def on_flow(env) -> None:
        d = env.data
        ts = _ts(d["ts"])
        emit(detector.on_flow(d["device_id"], d["surface"], d.get("features", {}), ts, use_ml=False))  # rules: cheap, inline
        if detector.brain is not None:
            ml_queue.append((d["device_id"], d["surface"], d.get("features", {}), ts))

    async def ml_worker() -> None:
        """Micro-batches flows for the ML layer every 0.5 s, scored in a worker thread (event loop stays free)."""
        while True:
            if ml_queue:
                batch = ml_queue[:2000]
                del ml_queue[:2000]
                try:
                    dets = await asyncio.to_thread(detector.ml_batch, batch)
                    await asyncio.to_thread(emit, dets)
                except Exception as e:   # never let the ML worker die
                    log.error("ml_worker_failed", error=str(e)[:300])
            await asyncio.sleep(0.5)

    async def on_event(env) -> None:
        d = env.data
        emit(detector.on_event(d.get("device_id"), d["kind"], d.get("details", {}), _ts(d["ts"])))

    async def on_decoy(env) -> None:
        emit(detector.on_decoy({**env.data, "region": env.region, "sldc_code": env.sldc_code}))

    async def on_ioc(env) -> None:
        for k in ("ioc", "host", "ip", "url"):
            if env.data.get(k):
                detector.iocs.add(env.data[k])

    async def on_alert(env) -> None:
        d = env.data
        if d.get("device_id") and d.get("kind") in ("threshold", "rate", "flatline", "ml_anomaly") and d.get("rule") not in cp1_skip:
            now = time.time()
            recent_phys[d["device_id"]].append((now, d.get("rule")))
            for n in _upstream(d["device_id"]):
                if any(now - t <= cp_window for t, _ in recent_sec.get(n, ())):
                    emit([Detection(d["device_id"], "correlation:CP-1", "tamper_fdi", 0.9, ["T0832", "T0855"],
                                    f"Cyber-physical: {d.get('rule')} with a security event on {n}", None,
                                    {"physical_rule": d.get("rule"), "security_device": n}, {"rule": "CP-1"}, now)])
                    break

    async def on_risk(env) -> None:
        d = env.data
        em = th["event_memory"]
        did = d.get("device_id") or d.get("entity_id")
        now = time.time()
        if d.get("kind") == "trip" and d.get("p_natural") is not None and float(d["p_natural"]) < em["p_natural_max"]:
            if any(now - t <= cp_window for n in _upstream(did) for t, _ in recent_sec.get(n, ())):
                emit([Detection(did, "correlation:CP-2", "injection_command", 0.95, ["T0855", "T0831"],
                                "Unnatural trip with a security event nearby (possible cyber-caused outage)", None,
                                {"p_natural": d["p_natural"], "precedents": d.get("precedent_ids")}, {"rule": "CP-2", "model": "M34"}, now)])
        if d.get("kind") == "campaign" and float(d.get("p", 0)) >= em["campaign_match_p"] and int(d.get("steps", 0)) >= em["campaign_min_steps"]:
            emit([Detection(did, "correlation:CAMP-1", "other_attack", float(d["p"]), d.get("next_techniques", []),
                            f"Matches real campaign {d.get('campaign')} ({d.get('steps')} steps)", None,
                            {"campaign": d.get("campaign"), "matched": d.get("matched")}, {"rule": "CAMP-1", "model": "M35"}, now)])

    async def on_truth(env) -> None:
        center.on_truth(env.data)

    handlers = {"sec.flow.>": on_flow, "sec.event.>": on_event, "decoy.touch.>": on_decoy, "intel.ioc.>": on_ioc,
                "alert.opened": on_alert, "risk.updated": on_risk, "sim.truth.>": on_truth}

    @asynccontextmanager
    async def lifespan(app):
        tasks = []
        if run_background:
            for pat, h in handlers.items():
                await bus.subscribe(pat, f"sentinel-{pat}", h)

            async def timers():
                limit = th["cyber_alert"]["watchdog_silent_area_min"] * 60
                alerted: set[str] = set()
                while True:
                    center.escalate_due()
                    now = time.time()
                    for area in detector.silent_areas(now, limit):
                        if area not in alerted:
                            alerted.add(area)
                            center.ingest(Detection(None, "watchdog", "other_attack", 1.0, ["T0878"],
                                                    f"Detection pipeline silent for {area} (no flows for {int(limit/60)} min)",
                                                    None, {"sldc_code": area}, {"rule": "WATCHDOG"}, now))
                    alerted &= set(detector.silent_areas(now, limit))
                    await asyncio.sleep(15)
            tasks = [asyncio.create_task(timers()), asyncio.create_task(bus.relay_forever()), asyncio.create_task(ml_worker())]
        yield
        for t in tasks:
            t.cancel()

    app = create_app("sentinel", lifespan=lifespan, ready_checks={"devices": lambda: bool(devices)})
    app.state.center, app.state.detector, app.state.handlers, app.state.bus = center, detector, handlers, bus

    def scope_sql(p: Principal) -> tuple[str, list[Any]]:
        if p.scope.level == ScopeLevel.national:
            return "TRUE", []
        if p.scope.level == ScopeLevel.region:
            return "region = ?", [p.scope.code]
        return "sldc_code = ?", [p.scope.code]

    def alert_scoped(aid: str, p: Principal) -> dict[str, Any]:
        w, prm = scope_sql(p)
        r = center.c.execute(f"SELECT * FROM sx_alert WHERE alert_id=? AND {w}", [aid, *prm]).fetchone()
        if not r:
            raise HTTPException(404, detail="not_found")
        return dict(r)

    def decode(a: dict[str, Any]) -> dict[str, Any]:
        for k in ("score_parts", "techniques", "evidence", "explain", "enrichment"):
            if isinstance(a.get(k), str):
                a[k] = json.loads(a[k])
        return a

    @app.get("/health/detection")
    def detection_health(p: Principal = Depends(require("cyberalert:read"))) -> dict[str, Any]:
        return {"rules": len(detector.rules), "iocs": len(detector.iocs), "ml": brain_status, "devices": len(devices),
                "areas_reporting": len(detector.flows_seen)}

    @app.get("/cyber-alerts")
    def list_alerts(priority: str | None = None, state: str | None = Q(None, description="open or a state"),
                    technique: str | None = None, since: float | None = None, limit: int = Q(200, le=1000), offset: int = 0,
                    domain: str | None = Q(None, description="grid|its|water|ami|muni"), include_shadow: bool = False,
                    region: str | None = None, sldc_code: str | None = None, device_id: str | None = None,
                    p: Principal = Depends(require("cyberalert:read"))) -> dict[str, Any]:
        w, prm = scope_sql(p)
        for col, v in (("region", region), ("sldc_code", sldc_code), ("device_id", device_id)):
            if v:
                w += f" AND {col} = ?"
                prm.append(v)
        if priority:
            w += " AND priority = ?"
            prm.append(priority)
        if state == "open":
            w += f" AND state IN ({','.join('?' * len(OPEN))})"
            prm += list(OPEN)
        elif state:
            w += " AND state = ?"
            prm.append(state)
        if domain:
            w += " AND domain = ?"
            prm.append(domain)
        if not include_shadow:
            w += " AND title NOT LIKE '[shadow]%'"
        if technique:
            w += " AND techniques LIKE ?"
            prm.append(f'%"{technique}"%')
        if since:
            w += " AND ts >= ?"
            prm.append(since)
        rows = center.c.execute(f"SELECT * FROM sx_alert WHERE {w} ORDER BY CASE priority WHEN 'P1' THEN 0 WHEN 'P2' THEN 1 "
                                f"WHEN 'P3' THEN 2 ELSE 3 END, ts DESC LIMIT ? OFFSET ?", [*prm, limit, offset]).fetchall()
        return {"items": [decode(dict(r)) for r in rows]}

    @app.get("/taxonomy/plain")
    def taxonomy_plain(p: Principal = Depends(require("cyberalert:read"))) -> dict[str, Any]:
        """Plain-language name, meaning, why it matters and first action per attack class (taxonomy.yaml `plain`)."""
        from karna_common.settings import load_toml as _lt
        return {"classes": PLAIN, "novelty_min": _lt("thresholds")["cyber_alert"]["novelty_min"]}

    @app.get("/campaigns")
    def campaigns(domain: str | None = Q(None, description="grid|its|water|ami|muni"), limit: int = Q(30, le=200),
                  p: Principal = Depends(require("cyberalert:read"))) -> dict[str, Any]:
        """Open alerting detections grouped into campaigns (target x attack class): one row instead of one per device.
        Shadow (ML below its gate) is excluded; it is counted separately."""
        w, prm = scope_sql(p)
        w += f" AND state IN ({','.join('?' * len(OPEN))})"
        prm += list(OPEN)
        if domain:
            w += " AND domain = ?"
            prm.append(domain)
        base = f"FROM sx_alert WHERE {w}"
        rows = center.c.execute(
            "SELECT coalesce(domain,'grid') AS domain, canonical_class, count(*) AS alerts, count(DISTINCT device_id) AS devices, "
            "count(DISTINCT sldc_code) AS areas, group_concat(DISTINCT sldc_code) AS area_codes, "
            "min(CASE priority WHEN 'P1' THEN 1 WHEN 'P2' THEN 2 WHEN 'P3' THEN 3 ELSE 4 END) AS worst, "
            "sum(CASE WHEN ack_ts IS NULL THEN 1 ELSE 0 END) AS unacked, min(ts) AS first_seen, max(coalesce(last_ts, ts)) AS last_seen, "
            "max(title) AS title, group_concat(DISTINCT source) AS sources "
            f"{base} AND title NOT LIKE '[shadow]%' GROUP BY 1, 2 ORDER BY worst, alerts DESC LIMIT ?", [*prm, limit]).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["worst"] = f"P{d['worst']}"
            d["area_codes"] = sorted((d["area_codes"] or "").split(","))[:12]
            d["sources"] = sorted(set((d["sources"] or "").split(",")))
            techs: dict[str, int] = {}
            samples = []
            for (tj, dev) in center.c.execute(
                    f"SELECT techniques, device_id {base} AND coalesce(domain,'grid')=? AND canonical_class=? "
                    "AND title NOT LIKE '[shadow]%' ORDER BY ts DESC LIMIT 200", [*prm, d["domain"], d["canonical_class"]]):
                for t in json.loads(tj or "[]"):
                    k = t.get("id") if isinstance(t, dict) else str(t)
                    techs[k] = techs.get(k, 0) + 1
                if dev and dev not in samples and len(samples) < 40:
                    samples.append(dev)
            d["techniques"] = [k for k, _ in sorted(techs.items(), key=lambda x: -x[1])[:4]]
            d["sample_devices"] = samples
            d["plain"] = PLAIN.get(d["canonical_class"])
            out.append(d)
        shadow = center.c.execute(f"SELECT count(*) {base} AND title LIKE '[shadow]%'", prm).fetchone()[0]
        return {"campaigns": out, "shadow_open": shadow, "active_window_s": center.cfg["story_window_min"] * 60}

    @app.post("/campaigns/ack")
    def ack_campaign(body: dict[str, Any] = Body(...), p: Principal = Depends(require("cyberalert:act"))) -> dict[str, Any]:
        """Acknowledge every unacknowledged open alert of one campaign (target x class) in scope. Each alert goes
        through the normal transition (audited); capped per call."""
        w, prm = scope_sql(p)
        ids = [r[0] for r in center.c.execute(
            f"SELECT alert_id FROM sx_alert WHERE {w} AND state='new' AND coalesce(domain,'grid')=? AND canonical_class=? "
            "AND title NOT LIKE '[shadow]%' LIMIT 2000", [*prm, str(body.get("domain")), str(body.get("canonical_class"))])]
        done = 0
        for aid in ids:
            try:
                center.transition(aid, "ack", p.username, body.get("note") or "acknowledged as a campaign")
                done += 1
            except ValueError:
                pass
        return {"acknowledged": done}

    @app.get("/internal/judge/detections")
    def judge_detections(since: float, caller: str = Depends(require_service("sentinel"))) -> dict[str, Any]:
        """Red/Blue/Judge: every detection (incl. shadow) seen or updated since `since`, for scoring a twin run."""
        if caller != "judge":
            raise HTTPException(403, detail="caller_not_allowed")
        rows = center.c.execute("SELECT alert_id, device_id, priority, canonical_class, source, surface, ts, last_ts, state, "
                                "title LIKE '[shadow]%' AS shadow FROM sx_alert WHERE coalesce(last_ts, ts) >= ? "
                                "ORDER BY ts LIMIT 20000", (since,)).fetchall()
        return {"items": [dict(r) for r in rows]}

    @app.get("/cyber-alerts/{aid}")
    def get_alert(aid: str, p: Principal = Depends(require("cyberalert:read"))) -> dict[str, Any]:
        a = decode(alert_scoped(aid, p))
        a["notifications"] = [dict(r) | {"ack_token_hash": None} for r in
                              center.c.execute("SELECT * FROM sx_notification WHERE alert_id=? ORDER BY ts", (aid,))]
        a["verdicts"] = [dict(r) for r in center.c.execute("SELECT * FROM sx_verdict WHERE alert_id=?", (aid,))]
        a["actions"] = [dict(r) for r in center.c.execute("SELECT * FROM sx_action WHERE alert_id=?", (aid,))]
        return a

    @app.post("/cyber-alerts/{aid}/verdict")
    def verdict(aid: str, body: VerdictBody, p: Principal = Depends(require("cyberalert:act"))) -> dict[str, Any]:
        alert_scoped(aid, p)
        if body.verdict not in ("true_positive", "false_positive", "wrong_class", "benign_expected"):
            raise HTTPException(422, detail="verdict")
        return decode(center.transition(aid, "verdict", p.username, body.note, verdict=body.verdict, corrected_class=body.corrected_class))

    @app.post("/cyber-alerts/{aid}/actions/quarantine")
    def quarantine(aid: str, p: Principal = Depends(require("device:quarantine"))) -> dict[str, Any]:
        a = alert_scoped(aid, p)
        if not a["device_id"]:
            raise HTTPException(422, detail="no_device")
        bus.publish("device.quarantine.requested", {"device_id": a["device_id"], "alert_id": aid, "by": p.username},
                    region=a["region"], sldc_code=a["sldc_code"])
        return center.record_action(aid, a["story_id"], "quarantine", p.username, {"device_id": a["device_id"]})

    @app.post("/cyber-alerts/{aid}/actions/block-ioc")
    def block_ioc(aid: str, p: Principal = Depends(require("ioc:block"))) -> dict[str, Any]:
        a = decode(alert_scoped(aid, p))
        dst = a["evidence"].get("dst")
        if not dst:
            raise HTTPException(422, detail="no_ioc_on_alert")
        bus.publish("cyber.ioc.blocked", {"ioc": dst, "alert_id": aid, "by": p.username}, region=a["region"], sldc_code=a["sldc_code"])
        return center.record_action(aid, a["story_id"], "block_ioc", p.username, {"ioc": dst})

    @app.post("/cyber-alerts/{aid}/{action}")
    def act(aid: str, action: str, body: NoteBody | None = Body(default=None),
            p: Principal = Depends(require("cyberalert:act"))) -> dict[str, Any]:
        alert_scoped(aid, p)
        if action not in ("ack", "assign", "escalate", "resolve"):
            raise HTTPException(404, detail="unknown_action")
        try:
            return decode(center.transition(aid, action, p.username, body.note if body else None, body.assignee if body else None))
        except ValueError as e:
            raise HTTPException(409, detail=str(e)) from None

    @app.post("/ack/{token}", dependencies=[Depends(public("one-time 30-min acknowledgement link from a notification"))])
    def ack_link(token: str) -> dict[str, Any]:
        r = center.ack_by_token(token)
        if not r:
            raise HTTPException(410, detail="link_expired_or_used")
        return {"acknowledged": r["alert_id"]}

    @app.get("/stories")
    def stories(state: str = "open", limit: int = Q(100, le=500), domain: str | None = None,
                p: Principal = Depends(require("cyberalert:read"))) -> list[dict[str, Any]]:
        w, prm = scope_sql(p)
        if domain:
            w += " AND domain = ?"
            prm.append(domain)
        w += " AND alert_count > 0"
        rows = center.c.execute(f"SELECT * FROM sx_story WHERE {w} AND state=? ORDER BY CASE priority WHEN 'P1' THEN 0 WHEN 'P2' "
                                f"THEN 1 WHEN 'P3' THEN 2 ELSE 3 END, last_seen DESC LIMIT ?", [*prm, state, limit]).fetchall()
        return [{**dict(r), **{k: json.loads(r[k]) for k in ("stages", "techniques", "devices", "classes")}} for r in rows]

    @app.get("/stories/{sid}")
    def story(sid: str, p: Principal = Depends(require("cyberalert:read"))) -> dict[str, Any]:
        w, prm = scope_sql(p)
        s = center.c.execute(f"SELECT * FROM sx_story WHERE story_id=? AND {w}", [sid, *prm]).fetchone()
        if not s:
            raise HTTPException(404, detail="not_found")
        out = {**dict(s), **{k: json.loads(s[k]) for k in ("stages", "techniques", "devices", "classes")}}
        out["timeline"] = [decode(dict(r)) for r in center.c.execute("SELECT * FROM sx_alert WHERE story_id=? ORDER BY ts", (sid,))]
        return out

    @app.get("/domains")
    def by_domain(p: Principal = Depends(require("cyberalert:read"))) -> dict[str, Any]:
        """Per target domain: open cyber alerts by priority, shadow (ML below its gate) count, resolved, MTTA, top classes."""
        w, prm = scope_sql(p)
        out: dict[str, Any] = {}
        blank = lambda: {"open": {}, "shadow": 0, "resolved": 0, "mtta_s": None, "classes": {}}  # noqa: E731
        for r in center.c.execute(f"SELECT coalesce(domain, 'grid') d, priority, state, (title LIKE '[shadow]%') sh, count(*) n, "
                                  f"avg(ack_ts - ts) mtta FROM sx_alert WHERE {w} GROUP BY 1, 2, 3, 4", prm):
            d = out.setdefault(r["d"], blank())
            if r["sh"]:
                d["shadow"] += r["n"]
            elif r["state"] == "resolved":
                d["resolved"] += r["n"]
            else:
                d["open"][r["priority"]] = d["open"].get(r["priority"], 0) + r["n"]
            if r["mtta"] is not None:
                d["mtta_s"] = round(r["mtta"], 1)
        for r in center.c.execute(f"SELECT coalesce(domain, 'grid') d, canonical_class c, count(*) n FROM sx_alert WHERE {w} "
                                  f"AND title NOT LIKE '[shadow]%' GROUP BY 1, 2 ORDER BY n DESC", prm):
            out.setdefault(r["d"], blank())["classes"][r["c"]] = r["n"]
        return out

    @app.get("/coverage")
    def coverage(p: Principal = Depends(require("cyberalert:read"))) -> dict[str, Any]:
        techs = lake.sql_public("SELECT * FROM cyber__attack_ics_technique")
        idcol = next((c for c in ("technique_id", "external_id", "id") if techs and c in techs[0]), None)
        all_ids = sorted({str(t[idcol]) for t in techs}) if idcol else []
        tid = lambda t: t.get("id") if isinstance(t, dict) else str(t)   # noqa: E731  (resolved entries are {id, name, original})
        covered = sorted({tid(t) for r in detector.rules for t in r["techniques"]})
        seen = sorted({tid(t) for (j,) in center.c.execute("SELECT techniques FROM sx_alert").fetchall() for t in json.loads(j or "[]")})
        return {"techniques": len(all_ids), "covered_by_rules": covered, "seen": seen,
                "coverage_pct": round(100 * len(set(covered) & set(all_ids)) / len(all_ids), 1) if all_ids else None,
                "ml": brain_status}

    @app.get("/metrics")
    def metrics(p: Principal = Depends(require("cyberalert:read"))) -> dict[str, Any]:
        w, prm = scope_sql(p)
        return center.metrics(w, prm)

    @app.get("/rules")
    def rules(p: Principal = Depends(require("cyberalert:read"))) -> list[dict[str, Any]]:
        return detector.rules

    @app.get("/suppressions")
    def suppressions(p: Principal = Depends(require("cyberalert:read"))) -> list[dict[str, Any]]:
        return [dict(r) for r in center.c.execute("SELECT * FROM sx_suppression WHERE expires_at>?", (time.time(),))]

    @app.post("/suppressions")
    def add_suppression(body: SuppressBody, p: Principal = Depends(require("cyberalert:admin"))) -> dict[str, Any]:
        try:
            return center.suppress(p.username, body.reason, body.hours, body.rule_source, body.device_id, body.sldc_code)
        except ValueError as e:
            raise HTTPException(422, detail=str(e)) from None

    @app.get("/notifications")
    def notifications(limit: int = Q(200, le=1000), device_id: str | None = Q(None, max_length=64),
                      since: float | None = None, p: Principal = Depends(require("cyberalert:read"))) -> list[dict[str, Any]]:
        """Who was told about alerts (channel, recipient, tier, status), optionally for one device since a time."""
        w, prm = scope_sql(p)
        extra, ep = "", []
        if device_id:
            extra += " AND a.device_id = ?"
            ep.append(device_id)
        if since:
            extra += " AND n.ts >= ?"
            ep.append(since)
        rows = center.c.execute(f"SELECT n.*, a.title AS alert_title, a.priority AS alert_priority FROM sx_notification n "
                                f"JOIN sx_alert a USING (alert_id) WHERE "
                                f"{w.replace('region', 'a.region').replace('sldc_code', 'a.sldc_code')}{extra} ORDER BY n.ts DESC LIMIT ?",
                                [*prm, *ep, limit]).fetchall()
        return [dict(r) | {"ack_token_hash": None} for r in rows]

    @app.post("/oncall")
    def oncall(body: OncallBody, p: Principal = Depends(require("cyberalert:admin"))) -> dict[str, Any]:
        center.c.execute("INSERT OR REPLACE INTO sx_oncall VALUES (?,?,?,?)", (body.scope_key, body.tier, body.recipient, body.channels))
        audit.append(p.username, "CYBER_ONCALL_CHANGE", target=body.scope_key, detail=body.model_dump())
        return body.model_dump()

    return app
