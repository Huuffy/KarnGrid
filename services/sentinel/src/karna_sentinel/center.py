"""Sentinel alert centre: cyber alerts, attack stories, storm control, routing,
notifications + escalation ladder, verdicts/FP learning, suppressions, actions, metrics. SQLite tables sx_*."""
from __future__ import annotations

import dataclasses
import hashlib
import json
import secrets
import time
import uuid
from typing import Any, Callable

import yaml

from karna_common.audit import AuditLog
from karna_common.oltp import Oltp
from karna_common.settings import ROOT, load_toml

from .detect import KILLCHAIN_ORDER, OT_SURFACES, STAGE, DeviceCtx, Detection, Scorer

DDL = """
CREATE TABLE IF NOT EXISTS sx_story (
  story_id TEXT PRIMARY KEY, title TEXT NOT NULL, priority TEXT NOT NULL, state TEXT NOT NULL, region TEXT, sldc_code TEXT,
  anchor TEXT NOT NULL, first_seen REAL NOT NULL, last_seen REAL NOT NULL, stages TEXT NOT NULL DEFAULT '[]',
  techniques TEXT NOT NULL DEFAULT '[]', devices TEXT NOT NULL DEFAULT '[]', classes TEXT NOT NULL DEFAULT '[]',
  alert_count INTEGER NOT NULL DEFAULT 0, campaign TEXT, incident_id TEXT, reportable INTEGER NOT NULL DEFAULT 0,
  sabotage INTEGER NOT NULL DEFAULT 0, domain TEXT);
CREATE TABLE IF NOT EXISTS sx_alert (
  alert_id TEXT PRIMARY KEY, story_id TEXT, ts REAL NOT NULL, device_id TEXT, region TEXT, sldc_code TEXT,
  priority TEXT NOT NULL, score REAL NOT NULL, score_parts TEXT NOT NULL, canonical_class TEXT NOT NULL,
  confidence REAL NOT NULL, techniques TEXT NOT NULL, source TEXT NOT NULL, surface TEXT, title TEXT NOT NULL,
  state TEXT NOT NULL, dedupe_key TEXT NOT NULL, count INTEGER NOT NULL DEFAULT 1, last_ts REAL NOT NULL,
  evidence TEXT NOT NULL, explain TEXT NOT NULL, enrichment TEXT NOT NULL, assignee TEXT, ack_ts REAL, verdict TEXT,
  escalation_level INTEGER NOT NULL DEFAULT 0, next_escalation REAL, domain TEXT, resolved_ts REAL);
CREATE INDEX IF NOT EXISTS sx_alert_open ON sx_alert(state, sldc_code);
CREATE INDEX IF NOT EXISTS sx_alert_dedupe ON sx_alert(dedupe_key, state);
CREATE TABLE IF NOT EXISTS sx_verdict (alert_id TEXT, ts REAL, actor TEXT, verdict TEXT, corrected_class TEXT, note TEXT);
CREATE TABLE IF NOT EXISTS sx_suppression (suppression_id TEXT PRIMARY KEY, rule_source TEXT, device_id TEXT, sldc_code TEXT,
  reason TEXT NOT NULL, created_by TEXT NOT NULL, created_at REAL NOT NULL, expires_at REAL NOT NULL);
CREATE TABLE IF NOT EXISTS sx_notification (notification_id TEXT PRIMARY KEY, alert_id TEXT, story_id TEXT, ts REAL,
  channel TEXT, recipient TEXT, tier INTEGER, status TEXT, ack_token_hash TEXT, ack_expires REAL, acked_at REAL);
CREATE TABLE IF NOT EXISTS sx_oncall (scope_key TEXT NOT NULL, tier INTEGER NOT NULL, recipient TEXT NOT NULL,
  channels TEXT NOT NULL, PRIMARY KEY (scope_key, tier, recipient));
CREATE TABLE IF NOT EXISTS sx_action (action_id TEXT PRIMARY KEY, alert_id TEXT, story_id TEXT, action TEXT, actor TEXT,
  ts REAL, params TEXT, status TEXT);
CREATE TABLE IF NOT EXISTS sx_fp_weight (source TEXT NOT NULL, device_class TEXT NOT NULL, weight REAL NOT NULL,
  PRIMARY KEY (source, device_class));
CREATE TABLE IF NOT EXISTS sx_truth (scenario TEXT, step TEXT, ts REAL, device_id TEXT, canonical_class TEXT, detected_ts REAL,
  alert_id TEXT, PRIMARY KEY (scenario, step));
"""
OPEN = ("new", "ack", "assigned", "escalated")
ACK_S = lambda c: {"P1": c["ack_p1_min"] * 60, "P2": c["ack_p2_min"] * 60, "P3": c["ack_p3_min"] * 60, "P4": None}  # noqa: E731
PRI = ["P4", "P3", "P2", "P1"]
_TAX = yaml.safe_load((ROOT / "config" / "cyber_rules" / "taxonomy.yaml").read_text(encoding="utf-8"))
REPORTABLE = {k for k, v in _TAX["classes"].items() if v.get("reportable")}
OT_CLASSES, IOT_CLASSES = set(_TAX["ot_device_classes"]), set(_TAX["iot_device_classes"])


def certin_category(cls: str, surface: str | None, dev: DeviceCtx | None) -> int:
    """Suggest the Annexure-I category (config/certin_categories.yaml); the analyst confirms in S8."""
    if surface in OT_SURFACES or (dev and dev.cls in OT_CLASSES):
        return 9
    if cls == "dos_ddos":
        return 8
    if cls in ("ransomware", "malware_backdoor_c2", "botnet"):
        return 5
    if surface == "http":
        return 10 if cls != "tamper_fdi" else 4
    if surface == "cloud":
        return 18
    if cls == "data_exfil":
        return 11
    if cls in ("mitm_spoof",) and surface == "url":
        return 7
    if dev and dev.cls in IOT_CLASSES:
        return 13
    return 2 if cls in ("injection_command", "tamper_fdi") else 3


class Center:
    def __init__(self, oltp: Oltp, audit: AuditLog, publish: Callable[..., Any], devices: dict[str, DeviceCtx],
                 neighbours: Callable[[str], set[str]] | None = None, clock: Callable[[], float] = time.time,
                 notifier: Callable[[dict[str, Any]], None] | None = None):
        self.oltp, self.audit, self.publish, self.devices, self.clock = oltp, audit, publish, devices, clock
        self.neighbours = neighbours or (lambda d: set())
        self.cfg = load_toml("thresholds")["cyber_alert"]
        self.scorer = Scorer(self.cfg)
        self.notifier = notifier or (lambda n: None)
        self.categories = yaml.safe_load((ROOT / "config" / "certin_categories.yaml").read_text(encoding="utf-8"))["categories"]
        oltp.migrate(DDL)
        self._storm: dict[str, list[float]] = {}
        from karna_common.lake import domains_config
        _dc = domains_config()
        self._dcls, self._dsurf = _dc["device_class"], _dc["surface"]
        for ddl in ("ALTER TABLE sx_alert ADD COLUMN domain TEXT", "ALTER TABLE sx_alert ADD COLUMN resolved_ts REAL",
                    "ALTER TABLE sx_story ADD COLUMN domain TEXT"):
            try:
                oltp.con().execute(ddl)
            except Exception:
                pass

    def domain_of(self, d: Detection, dev: DeviceCtx | None) -> str:
        if dev and dev.cls in self._dcls:
            return self._dcls[dev.cls]
        return self._dsurf.get(d.surface or "", "grid")

    @property
    def c(self):
        return self.oltp.con()

    def row(self, table: str, key: str, val: str) -> dict[str, Any] | None:
        r = self.c.execute(f"SELECT * FROM {table} WHERE {key}=?", (val,)).fetchone()
        return dict(r) if r else None

    # ---------------- ingest a detection ----------------
    def _suppressed(self, d: Detection, dev: DeviceCtx | None, now: float) -> bool:
        return self.c.execute("SELECT 1 FROM sx_suppression WHERE expires_at>? AND (rule_source IS NULL OR rule_source=?) AND "
                              "(device_id IS NULL OR device_id=?) AND (sldc_code IS NULL OR sldc_code=?) LIMIT 1",
                              (now, d.source, d.device_id, dev.sldc_code if dev else None)).fetchone() is not None

    def _fp_weight(self, d: Detection, dev: DeviceCtx | None) -> float:
        r = self.c.execute("SELECT weight FROM sx_fp_weight WHERE source=? AND device_class=?",
                           (d.source, dev.cls if dev else "-")).fetchone()
        return r["weight"] if r else 1.0

    def ingest(self, d: Detection) -> dict[str, Any] | None:
        now = self.clock()
        dev = self.devices.get(d.device_id) if d.device_id else None
        if self._suppressed(d, dev, now):
            return None
        d.confidence = round(d.confidence * self._fp_weight(d, dev), 4)
        priority, score, parts = self.scorer.score(d, dev)
        shadow = bool(d.explain.get("shadow"))
        if shadow:   # model below its gate: record for evaluation, never page or open CERT-In
            priority = "P4"
            d.title = f"[shadow] {d.title}"
        region, area = (dev.region, dev.sldc_code) if dev else (d.evidence.get("region"), d.evidence.get("sldc_code"))
        key = f"{d.source}:{d.device_id}:{d.canonical_class}"
        cur = self.c.execute("SELECT * FROM sx_alert WHERE dedupe_key=? AND state IN ('new','ack','assigned','escalated') "
                             "ORDER BY ts DESC LIMIT 1", (key,)).fetchone()
        if cur:
            newp = priority if PRI.index(priority) > PRI.index(cur["priority"]) else cur["priority"]
            self.c.execute("UPDATE sx_alert SET count=count+1, last_ts=?, priority=? WHERE alert_id=?", (now, newp, cur["alert_id"]))
            return None
        # storm control: > cap new alerts per scope per minute -> fold into the story as counts only
        sk = area or region or "IN"
        win = [t for t in self._storm.get(sk, []) if t > now - 60]
        win.append(now)
        self._storm[sk] = win
        storm = len(win) > self.cfg["storm_cap_per_scope_per_min"]
        enrichment = {"device": dataclasses.asdict(dev) if dev else None, "certin_category": certin_category(d.canonical_class, d.surface, dev),
                      "killchain_stage": STAGE.get(d.canonical_class, ("unknown", 0))[0]}
        story = self._story_for(d, dev, priority, now) if not shadow else {"story_id": None}
        aid = f"CX-{uuid.uuid4().hex[:12]}"
        ack_s = ACK_S(self.cfg)[priority]
        self.c.execute(
            "INSERT INTO sx_alert (alert_id, story_id, ts, device_id, region, sldc_code, priority, score, score_parts, canonical_class, "
            "confidence, techniques, source, surface, title, state, dedupe_key, last_ts, evidence, explain, enrichment, next_escalation) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (aid, story["story_id"], now, d.device_id, region, area, priority, score, json.dumps(parts), d.canonical_class,
             d.confidence, json.dumps(d.techniques), d.source, d.surface, d.title, "new", key, now,
             json.dumps(d.evidence, default=str), json.dumps(d.explain, default=str), json.dumps(enrichment, default=str),
             now + ack_s if ack_s else None))
        dom = self.domain_of(d, dev)
        self.c.execute("UPDATE sx_alert SET domain=? WHERE alert_id=?", (dom, aid))
        if story.get("story_id"):
            self.c.execute("UPDATE sx_story SET domain=coalesce(domain, ?) WHERE story_id=?", (dom, story["story_id"]))
        self.audit.append("sentinel", "CYBER_ALERT_OPENED", target=aid,
                          detail={"priority": priority, "class": d.canonical_class, "device": d.device_id, "source": d.source})
        a = self.row("sx_alert", "alert_id", aid)
        self.publish("cyber.alert.opened", self._evt(a), region=region, sldc_code=area)
        if not shadow:
            self._update_story(story["story_id"], a, d, dev)
        if not storm and not shadow and priority in ("P1", "P2", "P3"):
            self._notify(a, tier=0)
        return a

    def _evt(self, a: dict[str, Any]) -> dict[str, Any]:
        return {"alert_id": a["alert_id"], "story_id": a["story_id"], "priority": a["priority"], "canonical_class": a["canonical_class"],
                "confidence": a["confidence"], "techniques": json.loads(a["techniques"]), "device_id": a["device_id"],
                "title": a["title"], "state": a["state"]}

    # ---------------- stories ----------------
    def _story_for(self, d: Detection, dev: DeviceCtx | None, priority: str, now: float) -> dict[str, Any]:
        window = self.cfg["story_window_min"] * 60
        candidates = {d.device_id} | (self.neighbours(d.device_id) if d.device_id else set())
        if dev and dev.site_id:
            candidates |= {k for k, v in self.devices.items() if v.site_id == dev.site_id} if len(self.devices) < 50000 else set()
        for s in self.c.execute("SELECT * FROM sx_story WHERE state='open' AND last_seen>=? ORDER BY last_seen DESC", (now - window,)):
            if candidates & set(json.loads(s["devices"])) or (not d.device_id and s["anchor"] == d.source):
                return dict(s)
        sid = f"ST-{uuid.uuid4().hex[:10]}"
        self.c.execute("INSERT INTO sx_story (story_id, title, priority, state, region, sldc_code, anchor, first_seen, last_seen) "
                       "VALUES (?,?,?,?,?,?,?,?,?)", (sid, d.title, priority, "open", dev.region if dev else None,
                                                      dev.sldc_code if dev else None, d.device_id or d.source, now, now))
        return self.row("sx_story", "story_id", sid)

    def _update_story(self, sid: str, a: dict[str, Any], d: Detection, dev: DeviceCtx | None) -> None:
        s = self.row("sx_story", "story_id", sid)
        stages = set(json.loads(s["stages"])) | {STAGE.get(d.canonical_class, ("unknown", 0))[0]}
        techs = sorted(set(json.loads(s["techniques"])) | set(d.techniques))
        devs = sorted(set(json.loads(s["devices"])) | ({d.device_id} if d.device_id else set()))
        classes = sorted(set(json.loads(s["classes"])) | {d.canonical_class})
        pr = max([s["priority"], a["priority"]], key=PRI.index)
        ordered = [x for x in KILLCHAIN_ORDER if x in stages]
        if len(ordered) >= 3 and pr != "P1":  # multi-stage progression escalates the story one level
            pr = PRI[min(3, PRI.index(pr) + 1)]
        reportable = int(pr in ("P1", "P2") and bool(set(classes) & REPORTABLE))
        title = s["title"] if s["alert_count"] else d.title
        if len(devs) > 1:
            title = f"Attack across {len(devs)} devices: {' → '.join(ordered) or d.canonical_class}"
        self.c.execute("UPDATE sx_story SET priority=?, last_seen=?, stages=?, techniques=?, devices=?, classes=?, alert_count=alert_count+1, "
                       "reportable=?, title=? WHERE story_id=?",
                       (pr, a["ts"], json.dumps(ordered or sorted(stages)), json.dumps(techs), json.dumps(devs), json.dumps(classes),
                        reportable, title, sid))
        s2 = self.row("sx_story", "story_id", sid)
        self.publish("cyber.story.updated", {"story_id": sid, "priority": pr, "stages": ordered, "devices": devs,
                                             "techniques": techs, "title": title}, region=s2["region"], sldc_code=s2["sldc_code"])
        sabotage = int(bool(s["sabotage"]) or (d.canonical_class in ("injection_command", "tamper_fdi") and bool(dev and dev.criticality >= 4)))
        self.c.execute("UPDATE sx_story SET sabotage=? WHERE story_id=?", (sabotage, sid))
        if reportable and (not s["reportable"] or sabotage > s["sabotage"]):  # first report, or sabotage discovered later (24 h clock)
            cat = certin_category(d.canonical_class, d.surface, dev)
            self.publish("cyber.story.reportable", {
                "story_id": sid, "title": title, "priority": pr, "canonical_class": d.canonical_class, "techniques": techs,
                "devices": devs, "first_seen": s2["first_seen"], "certin_category_suggestion": cat,
                "certin_category_text": self.categories.get(cat), "is_sabotage": bool(sabotage),
                "on_protected_system": bool(dev and dev.criticality >= 5)},
                region=s2["region"], sldc_code=s2["sldc_code"])
            self.audit.append("sentinel", "CYBER_STORY_REPORTABLE", target=sid, detail={"certin_category": cat})

    # ---------------- routing / notifications / escalation ----------------
    def recipients(self, region: str | None, area: str | None, tier: int) -> list[dict[str, Any]]:
        keys = [f"SLDC:{area}" if area else None, f"RLDC:{region}" if region else None, "NLDC"]
        keys = [k for k in keys if k][tier:] or ["NLDC"]
        rows = self.c.execute(f"SELECT * FROM sx_oncall WHERE scope_key=? ORDER BY tier", (keys[0],)).fetchall()
        if rows:
            return [dict(r) for r in rows]
        return [{"scope_key": keys[0], "tier": tier, "recipient": f"{keys[0]} SOC desk (synthetic)", "channels": "ws,push,email,sms"}]

    def _notify(self, a: dict[str, Any], tier: int) -> list[dict[str, Any]]:
        out = []
        for rc in self.recipients(a["region"], a["sldc_code"], tier):
            for ch in rc["channels"].split(","):
                tok = secrets.token_urlsafe(24)
                n = {"notification_id": f"NT-{uuid.uuid4().hex[:10]}", "alert_id": a["alert_id"], "story_id": a["story_id"],
                     "ts": self.clock(), "channel": ch, "recipient": rc["recipient"], "tier": tier,
                     "status": "sent" if ch in ("ws", "push") else "queued",  # email/SMS: drafted & queued, never sent in demo
                     "ack_token_hash": hashlib.sha256(tok.encode()).hexdigest(), "ack_expires": self.clock() + 1800, "acked_at": None}
                self.c.execute("INSERT INTO sx_notification VALUES (:notification_id,:alert_id,:story_id,:ts,:channel,:recipient,:tier,"
                               ":status,:ack_token_hash,:ack_expires,:acked_at)", n)
                self.notifier(n | {"ack_token": tok, "priority": a["priority"], "title": a["title"]})
                self.publish("cyber.notify.sent", {k: n[k] for k in ("notification_id", "alert_id", "channel", "recipient", "tier", "status")},
                             region=a["region"], sldc_code=a["sldc_code"])
                out.append(n | {"ack_token": tok})
        self.audit.append("sentinel", "CYBER_NOTIFY", target=a["alert_id"], detail={"tier": tier, "n": len(out)})
        return out

    def escalate_due(self) -> int:
        """Ack timers: unacknowledged alerts move up a tier (SLDC → RLDC → NLDC) and re-notify; P1 pages NLDC after 15 min."""
        now, n = self.clock(), 0
        for a in self.c.execute("SELECT * FROM sx_alert WHERE state='new' AND next_escalation IS NOT NULL AND next_escalation<=?", (now,)).fetchall():
            a = dict(a)
            tier = min(2, a["escalation_level"] + 1)
            ack_s = ACK_S(self.cfg)[a["priority"]] or 3600
            if a["priority"] == "P1" and now - a["ts"] >= self.cfg["p1_page_nldc_after_min"] * 60:
                tier = 2
            self.c.execute("UPDATE sx_alert SET escalation_level=?, next_escalation=? WHERE alert_id=?", (tier, now + ack_s, a["alert_id"]))
            self._notify(a, tier)
            self.audit.append("sentinel", "CYBER_ESCALATED", target=a["alert_id"], detail={"tier": tier})
            n += 1
        return n

    def ack_by_token(self, token: str) -> dict[str, Any] | None:
        h = hashlib.sha256(token.encode()).hexdigest()
        r = self.c.execute("UPDATE sx_notification SET acked_at=? WHERE ack_token_hash=? AND acked_at IS NULL AND ack_expires>=? "
                           "RETURNING alert_id, recipient", (self.clock(), h, self.clock())).fetchone()
        if not r:
            return None
        self.transition(r["alert_id"], "ack", r["recipient"])
        return dict(r)

    # ---------------- analyst actions ----------------
    def transition(self, alert_id: str, action: str, actor: str, note: str | None = None, assignee: str | None = None,
                   verdict: str | None = None, corrected_class: str | None = None) -> dict[str, Any]:
        a = self.row("sx_alert", "alert_id", alert_id)
        if not a:
            raise KeyError(alert_id)
        allowed = {"ack": ("new",), "assign": ("new", "ack"), "escalate": ("new", "ack", "assigned"),
                   "resolve": OPEN, "verdict": OPEN + ("resolved",)}
        if action not in allowed or a["state"] not in allowed[action]:
            raise ValueError(f"cannot {action} from {a['state']}")
        to = {"ack": "ack", "assign": "assigned", "escalate": "escalated", "resolve": "resolved", "verdict": a["state"]}[action]
        if to == "resolved":
            self.c.execute("UPDATE sx_alert SET resolved_ts=? WHERE alert_id=?", (self.clock(), alert_id))
        self.c.execute("UPDATE sx_alert SET state=?, assignee=coalesce(?, assignee), ack_ts=coalesce(ack_ts, ?), next_escalation=? "
                       "WHERE alert_id=?", (to, assignee, self.clock() if action != "verdict" else None,
                                            None if action != "verdict" else a["next_escalation"], alert_id))
        if action == "verdict":
            self.c.execute("INSERT INTO sx_verdict VALUES (?,?,?,?,?,?)", (alert_id, self.clock(), actor, verdict, corrected_class, note))
            dev = self.devices.get(a["device_id"])
            if verdict == "false_positive":
                self.c.execute("INSERT INTO sx_fp_weight VALUES (?,?,0.85) ON CONFLICT(source, device_class) DO UPDATE SET "
                               "weight=max(0.3, weight*0.85)", (a["source"], dev.cls if dev else "-"))
                self.c.execute("UPDATE sx_alert SET state='resolved', verdict='false_positive' WHERE alert_id=?", (alert_id,))
            else:
                self.c.execute("UPDATE sx_alert SET verdict=? WHERE alert_id=?", (verdict, alert_id))
        if action == "escalate":
            s = self.row("sx_story", "story_id", a["story_id"])
            if s and not s["reportable"]:
                self.c.execute("UPDATE sx_story SET reportable=1 WHERE story_id=?", (s["story_id"],))
                dev = self.devices.get(a["device_id"])
                cat = certin_category(a["canonical_class"], a["surface"], dev)
                self.publish("cyber.story.reportable", {"story_id": s["story_id"], "title": s["title"], "priority": s["priority"],
                                                        "canonical_class": a["canonical_class"], "techniques": json.loads(s["techniques"]),
                                                        "devices": json.loads(s["devices"]), "first_seen": s["first_seen"],
                                                        "certin_category_suggestion": cat, "certin_category_text": self.categories.get(cat),
                                                        "is_sabotage": False, "on_protected_system": bool(dev and dev.criticality >= 5),
                                                        "escalated_by": actor}, region=s["region"], sldc_code=s["sldc_code"])
        self.audit.append(actor, f"CYBER_ALERT_{action.upper()}", target=alert_id,
                          detail={"from": a["state"], "to": to, "note": note, "verdict": verdict, "corrected_class": corrected_class})
        b = self.row("sx_alert", "alert_id", alert_id)
        self.publish("cyber.alert.updated", self._evt(b), region=b["region"], sldc_code=b["sldc_code"])
        return b

    def record_action(self, alert_id: str | None, story_id: str | None, action: str, actor: str, params: dict[str, Any]) -> dict[str, Any]:
        aid = f"AC-{uuid.uuid4().hex[:10]}"
        self.c.execute("INSERT INTO sx_action VALUES (?,?,?,?,?,?,?,?)",
                       (aid, alert_id, story_id, action, actor, self.clock(), json.dumps(params, default=str), "requested"))
        self.audit.append(actor, "CYBER_ACTION", target=alert_id or story_id, detail={"action": action, **params})
        return {"action_id": aid, "action": action, "status": "requested"}

    def suppress(self, actor: str, reason: str, hours: float, rule_source: str | None, device_id: str | None,
                 sldc_code: str | None) -> dict[str, Any]:
        if hours <= 0 or hours > 24 * 14:
            raise ValueError("suppression must expire within 14 days")
        sid = f"SP-{uuid.uuid4().hex[:10]}"
        self.c.execute("INSERT INTO sx_suppression VALUES (?,?,?,?,?,?,?,?)",
                       (sid, rule_source, device_id, sldc_code, reason, actor, self.clock(), self.clock() + hours * 3600))
        self.audit.append(actor, "CYBER_SUPPRESSION", target=sid, detail={"rule": rule_source, "device": device_id,
                                                                          "area": sldc_code, "hours": hours, "reason": reason})
        return self.row("sx_suppression", "suppression_id", sid)

    # ---------------- ground truth & metrics ----------------
    def on_truth(self, t: dict[str, Any]) -> None:
        ts = t.get("ts")
        ts = ts if isinstance(ts, (int, float)) else __import__("datetime").datetime.fromisoformat(str(ts)).timestamp()
        self.c.execute("INSERT OR IGNORE INTO sx_truth (scenario, step, ts, device_id, canonical_class) VALUES (?,?,?,?,?)",
                       (t["scenario"], t["step"], ts, t.get("device_id"), t.get("canonical_class")))

    def metrics(self, where: str = "TRUE", params: list[Any] | None = None) -> dict[str, Any]:
        params = params or []
        c = self.c
        # match truth to first alert on that device after truth ts (MTTD)
        for t in c.execute("SELECT * FROM sx_truth WHERE detected_ts IS NULL").fetchall():
            a = c.execute("SELECT alert_id, ts FROM sx_alert WHERE device_id=? AND ts>=? ORDER BY ts LIMIT 1",
                          (t["device_id"], t["ts"] - 5)).fetchone()
            if a:
                c.execute("UPDATE sx_truth SET detected_ts=?, alert_id=? WHERE scenario=? AND step=?",
                          (a["ts"], a["alert_id"], t["scenario"], t["step"]))
        tr = c.execute("SELECT count(*) n, count(detected_ts) d, avg(detected_ts - ts) mttd FROM sx_truth").fetchone()
        al = c.execute(f"SELECT count(*) n, avg(ack_ts - ts) mtta, sum(verdict='false_positive') fp, count(verdict) judged, "
                       f"sum(priority='P1' AND state IN ('new','ack','assigned','escalated')) open_p1, "
                       f"sum(priority='P2' AND state IN ('new','ack','assigned','escalated')) open_p2 FROM sx_alert WHERE {where}", params).fetchone()
        return {"alerts": al["n"], "open_p1": al["open_p1"] or 0, "open_p2": al["open_p2"] or 0,
                "mtta_s": round(al["mtta"], 1) if al["mtta"] else None,
                "fp_rate": round((al["fp"] or 0) / al["judged"], 3) if al["judged"] else None,
                "truth_episodes": tr["n"], "detected": tr["d"], "detection_rate": round(tr["d"] / tr["n"], 3) if tr["n"] else None,
                "mttd_s": round(tr["mttd"], 1) if tr["mttd"] is not None else None}
