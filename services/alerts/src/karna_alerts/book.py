"""Alert lifecycle: dedupe, triage state machine, SLA, maintenance suppression, site correlation, RAG rollup.
Every state change is audit-logged and published (alert.opened / alert.updated)."""
from __future__ import annotations

import json
import time
import uuid
from typing import Any, Callable

from karna_common.audit import AuditLog
from karna_common.oltp import Oltp

from .engine import SEV_ORDER, DeviceInfo, Signal

DDL = """
CREATE TABLE IF NOT EXISTS al_alert (
  alert_id TEXT PRIMARY KEY, rule TEXT NOT NULL, kind TEXT NOT NULL, dedupe_key TEXT NOT NULL,
  device_id TEXT, site_id TEXT, region TEXT, sldc_code TEXT, severity TEXT NOT NULL, title TEXT NOT NULL,
  state TEXT NOT NULL, condition_active INTEGER NOT NULL, ts_open REAL NOT NULL, ts_last REAL NOT NULL,
  ts_cleared REAL, count INTEGER NOT NULL DEFAULT 1, sla_due REAL NOT NULL, sla_breached INTEGER NOT NULL DEFAULT 0,
  assignee TEXT, incident_id TEXT, task_id TEXT, parent_id TEXT, suppressed INTEGER NOT NULL DEFAULT 0,
  evidence TEXT NOT NULL DEFAULT '{}', techniques TEXT NOT NULL DEFAULT '[]', domain TEXT, ts_resolved REAL
);
CREATE INDEX IF NOT EXISTS al_open ON al_alert(state, sldc_code);
CREATE UNIQUE INDEX IF NOT EXISTS al_dedupe_open ON al_alert(dedupe_key) WHERE state NOT IN ('resolved','false_positive');
CREATE INDEX IF NOT EXISTS al_site_open ON al_alert(site_id, state, ts_open);
CREATE INDEX IF NOT EXISTS al_parent ON al_alert(parent_id);
CREATE INDEX IF NOT EXISTS al_dedupe ON al_alert(dedupe_key, state);
CREATE INDEX IF NOT EXISTS al_rule_open ON al_alert(state, rule, domain);
CREATE TABLE IF NOT EXISTS al_review (alert_id TEXT NOT NULL, ts REAL NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL,
  from_state TEXT, to_state TEXT, note TEXT);
CREATE TABLE IF NOT EXISTS al_window (window_id TEXT PRIMARY KEY, device_id TEXT, site_id TEXT, start REAL, end REAL, reason TEXT);
"""

OPEN = ("new", "ack", "in_review", "assigned", "escalated")
TRANSITIONS = {
    "ack": ({"new"}, "ack"),
    "review": ({"new", "ack"}, "in_review"),
    "assign": ({"new", "ack", "in_review"}, "assigned"),
    "escalate": ({"new", "ack", "in_review", "assigned"}, "escalated"),
    "resolve": (set(OPEN), "resolved"),
    "false-positive": ({"new", "ack", "in_review", "assigned"}, "false_positive"),
}
from karna_common.settings import load_toml as _lt
_P = _lt("policy")["alerts"]
SLA_S = dict(_P["sla_s"])
CORRELATE_MIN, CORRELATE_WINDOW_S = _P["correlate_min_alerts"], _P["correlate_window_s"]
FLUSH_S = _P.get("repeat_flush_s", 30)
AUTO_RESOLVE_KINDS = {"stale"}   # conditions that recover by themselves (see config/alert_rules auto_resolve)


class TransitionError(Exception):
    pass


class AlertBook:
    def __init__(self, oltp: Oltp, audit: AuditLog, publish: Callable[..., Any], devices: dict[str, DeviceInfo],
                 clock: Callable[[], float] = time.time):
        self.oltp, self.audit, self.publish, self.devices, self.clock = oltp, audit, publish, devices, clock
        oltp.migrate(DDL)
        self._pending_counts: dict[str, list[float]] = {}
        from karna_common.lake import domains_config
        self._dmap = domains_config()["device_class"]
        for ddl in ("ALTER TABLE al_alert ADD COLUMN domain TEXT", "ALTER TABLE al_alert ADD COLUMN ts_resolved REAL"):
            try:   # databases created before these columns existed
                oltp.con().execute(ddl)
            except Exception:
                pass   # alert_id -> [unflushed repeats, last flush ts]

    @property
    def c(self):
        return self.oltp.con()

    def _row(self, alert_id: str) -> dict[str, Any] | None:
        r = self.c.execute("SELECT * FROM al_alert WHERE alert_id=?", (alert_id,)).fetchone()
        return dict(r) if r else None

    def _emit(self, subject: str, a: dict[str, Any]) -> None:
        self.publish(subject, {"alert_id": a["alert_id"], "rule": a["rule"], "kind": a["kind"], "severity": a["severity"],
                               "state": a["state"], "device_id": a["device_id"], "site_id": a["site_id"], "title": a["title"],
                               "techniques": json.loads(a["techniques"]), "evidence": json.loads(a["evidence"]),
                               "incident_id": a.get("incident_id"), "parent_id": a.get("parent_id")},
                     region=a["region"], sldc_code=a["sldc_code"])

    def suppressed(self, dev: DeviceInfo, now: float) -> bool:
        return self.c.execute("SELECT 1 FROM al_window WHERE start<=? AND end>=? AND (device_id=? OR site_id=?) LIMIT 1",
                              (now, now, dev.device_id, dev.site_id)).fetchone() is not None

    def apply(self, s: Signal) -> dict[str, Any] | None:
        """Open, update or clear the alert for a signal. Returns the alert row when something changed."""
        dev = self.devices[s.device_id]
        now = self.clock()
        key = s.detail.get("dedupe_key") or f"{s.rule}:{s.device_id}:{s.detail.get('metric', '')}"
        cur = self.c.execute("SELECT * FROM al_alert WHERE dedupe_key=? AND state IN ('new','ack','in_review','assigned','escalated')",
                             (key,)).fetchone()
        if not s.active:
            if cur and cur["condition_active"]:
                self.c.execute("UPDATE al_alert SET condition_active=0, ts_cleared=?, ts_last=? WHERE alert_id=?",
                               (now, now, cur["alert_id"]))
                if s.kind in AUTO_RESOLVE_KINDS and cur["state"] in ("new", "ack"):   # self-recovering condition
                    self.c.execute("UPDATE al_alert SET state='resolved', ts_resolved=? WHERE alert_id=?", (now, cur["alert_id"]))
                    self.c.execute("INSERT INTO al_review VALUES (?,?,?,?,?,?,?)",
                                   (cur["alert_id"], now, "system", "auto-resolve", cur["state"], "resolved", "condition cleared"))
                    self.audit.append("system", "ALERT_AUTO_RESOLVE", target=cur["alert_id"], detail={"rule": cur["rule"]})
                a = self._row(cur["alert_id"])
                self._emit("alert.updated", a)
                return a
            return None
        if cur:
            sev = s.severity if SEV_ORDER[s.severity] > SEV_ORDER[cur["severity"]] else cur["severity"]
            pend = self._pending_counts.setdefault(cur["alert_id"], [0, 0.0])
            pend[0] += 1
            if sev == cur["severity"] and cur["condition_active"] and now - pend[1] < FLUSH_S:
                return None   # same open alert, unchanged: count in memory, flush at most every FLUSH_S
            extra, pend[0], pend[1] = pend[0] - 1, 0, now
            self.c.execute("UPDATE al_alert SET count=count+? WHERE alert_id=?", (extra, cur["alert_id"]))
            self.c.execute("UPDATE al_alert SET ts_last=?, count=count+1, condition_active=1, ts_cleared=NULL, severity=?, "
                           "evidence=? WHERE alert_id=?", (now, sev, json.dumps({**s.detail, "value": s.value}, default=str), cur["alert_id"]))
            if sev != cur["severity"] or not cur["condition_active"]:
                a = self._row(cur["alert_id"])
                self._emit("alert.updated", a)
                return a
            return None
        aid = f"AL-{uuid.uuid4().hex[:12]}"
        sup = int(self.suppressed(dev, now))
        self.c.execute(
            "INSERT INTO al_alert (alert_id, rule, kind, dedupe_key, device_id, site_id, region, sldc_code, severity, title, "
            "state, condition_active, ts_open, ts_last, sla_due, suppressed, evidence, domain) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (aid, s.rule, s.kind, key, s.device_id, dev.site_id, dev.region, dev.sldc_code, s.severity, s.title, "new", 1,
             now, now, now + SLA_S.get(s.severity, 86400), sup, json.dumps({**s.detail, "value": s.value}, default=str),
             self._dmap.get(dev.cls, "grid")))
        self.audit.append("system", "ALERT_OPENED", target=aid, detail={"rule": s.rule, "device": s.device_id,
                                                                         "severity": s.severity, "suppressed": bool(sup)})
        a = self._row(aid)
        if not sup:
            self._emit("alert.opened", a)
            self._correlate(a)
        return a

    def _correlate(self, a: dict[str, Any]) -> None:
        """>= 3 open alerts under one site within 10 min -> one parent site alert (children linked)."""
        if not a["site_id"] or a["rule"] == "SITE":
            return
        rows = self.c.execute("SELECT alert_id, severity FROM al_alert WHERE site_id=? AND rule!='SITE' AND parent_id IS NULL "
                              "AND state IN ('new','ack','in_review','assigned') AND ts_open>=?",
                              (a["site_id"], self.clock() - CORRELATE_WINDOW_S)).fetchall()
        if len(rows) < CORRELATE_MIN:
            return
        parent = self.c.execute("SELECT alert_id FROM al_alert WHERE site_id=? AND rule='SITE' AND state IN "
                                "('new','ack','in_review','assigned','escalated')", (a["site_id"],)).fetchone()
        if parent:
            pid = parent["alert_id"]
        else:
            sev = max((r["severity"] for r in rows), key=lambda x: SEV_ORDER[x])
            pid = f"AL-{uuid.uuid4().hex[:12]}"
            now = self.clock()
            self.c.execute("INSERT INTO al_alert (alert_id, rule, kind, dedupe_key, device_id, site_id, region, sldc_code, "
                           "severity, title, state, condition_active, ts_open, ts_last, sla_due, evidence) VALUES "
                           "(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                           (pid, "SITE", "correlation", f"SITE:{a['site_id']}:{int(now)}", None, a["site_id"], a["region"],
                            a["sldc_code"], sev, f"Multiple alerts at one site ({len(rows)})", "new", 1, now, now,
                            now + SLA_S[sev], json.dumps({"children": len(rows)})))
            self._emit("alert.opened", self._row(pid))
        self.c.execute(f"UPDATE al_alert SET parent_id=? WHERE alert_id IN ({','.join('?' * len(rows))})",
                       [pid, *[r["alert_id"] for r in rows]])

    def transition(self, alert_id: str, action: str, actor: str, note: str | None = None, assignee: str | None = None) -> dict[str, Any]:
        if action not in TRANSITIONS:
            raise TransitionError("unknown_action")
        allowed, to = TRANSITIONS[action]
        with self.oltp.tx() as c:
            a = c.execute("SELECT * FROM al_alert WHERE alert_id=?", (alert_id,)).fetchone()
            if a is None:
                raise KeyError(alert_id)
            if a["state"] not in allowed:
                raise TransitionError(f"cannot {action} from {a['state']}")
            c.execute("UPDATE al_alert SET state=?, assignee=coalesce(?, assignee) WHERE alert_id=?", (to, assignee, alert_id))
            if to in ("resolved", "false_positive"):
                c.execute("UPDATE al_alert SET ts_resolved=? WHERE alert_id=?", (self.clock(), alert_id))
            c.execute("INSERT INTO al_review VALUES (?,?,?,?,?,?,?)", (alert_id, self.clock(), actor, action, a["state"], to, note))
        self.audit.append(actor, f"ALERT_{action.upper().replace('-', '_')}", target=alert_id,
                          detail={"from": a["state"], "to": to, "note": note, "assignee": assignee})
        row = self._row(alert_id)
        self._emit("alert.updated", row)
        return row

    def link(self, alert_id: str, *, incident_id: str | None = None, task_id: str | None = None) -> None:
        self.c.execute("UPDATE al_alert SET incident_id=coalesce(?, incident_id), task_id=coalesce(?, task_id) WHERE alert_id=?",
                       (incident_id, task_id, alert_id))

    def check_sla(self) -> int:
        r = self.c.execute("UPDATE al_alert SET sla_breached=1 WHERE sla_breached=0 AND sla_due<? AND state IN ('new','ack')",
                           (self.clock(),))
        return r.rowcount

    def window(self, w: dict[str, Any], open_: bool) -> None:
        if open_:
            self.c.execute("INSERT OR REPLACE INTO al_window VALUES (?,?,?,?,?,?)",
                           (w["window_id"], w.get("device_id"), w.get("site_id"), _ts(w["start"]), _ts(w["end"]), w.get("reason")))
        else:
            self.c.execute("DELETE FROM al_window WHERE window_id=?", (w["window_id"],))

    # ---------------- RAG rollup (thresholds.toml [rollup]) ----------------
    def device_rag(self, exclude_rules: tuple[str, ...] = ()) -> dict[str, str]:
        """Device RAG from alerts whose condition is active now. Rules in `exclude_rules` (data-quality signals such as
        a frozen reading, or derived site alerts) stay in the queue but do not colour the hierarchy."""
        out: dict[str, str] = {}
        ex = f" AND rule NOT IN ({','.join('?' * len(exclude_rules))})" if exclude_rules else ""
        for r in self.c.execute("SELECT device_id, severity FROM al_alert WHERE device_id IS NOT NULL AND suppressed=0 AND "
                                "condition_active=1 AND state IN ('new','ack','in_review','assigned','escalated')" + ex,
                                list(exclude_rules)):
            rag = "red" if r["severity"] in ("critical", "high") else "amber" if r["severity"] == "medium" else "green"
            prev = out.get(r["device_id"], "green")
            out[r["device_id"]] = max(prev, rag, key=["green", "amber", "red"].index)
        return out

    def rollup(self, live_devices: dict[str, DeviceInfo], reporting: set[str], rules: dict[str, float]) -> dict[str, Any]:
        """Per SLDC / region / national. A node is evaluated only if at least one of its live devices reports."""
        drag = self.device_rag(tuple(rules.get("exclude_rules", ())))
        nodes: dict[str, dict[str, Any]] = {}

        def bump(key: str, rag: str, crit: int) -> None:
            n = nodes.setdefault(key, {"devices": 0, "reporting": 0, "red": 0, "amber": 0, "critical_red": 0})
            n["devices"] += 1
            if rag != "grey":
                n["reporting"] += 1
            if rag == "red":
                n["red"] += 1
                n["critical_red"] += int(crit >= 4)
            elif rag == "amber":
                n["amber"] += 1

        for did, d in live_devices.items():
            rag = drag.get(did, "green" if did in reporting else "grey")
            for key in (f"SLDC:{d.sldc_code}" if d.sldc_code else None, f"RLDC:{d.region}" if d.region else None, "NLDC"):
                if key:
                    bump(key, rag, d.criticality)
        for n in nodes.values():
            if not n["reporting"]:
                n["rag"], n["reason"] = "grey", "no live devices reporting"
            elif n["critical_red"] or n["red"] / n["reporting"] * 100 > rules["red_pct"]:
                n["rag"], n["reason"] = "red", f"{n['red']} red ({n['critical_red']} critical-tier) of {n['reporting']}"
            elif n["amber"] or n["red"]:
                n["rag"], n["reason"] = "amber", f"{n['amber']} amber, {n['red']} red of {n['reporting']}"
            else:
                n["rag"], n["reason"] = "green", f"{n['reporting']} devices reporting, no open alerts"
        return nodes


def _ts(v: Any) -> float:
    if isinstance(v, (int, float)):
        return float(v)
    from datetime import datetime
    return datetime.fromisoformat(str(v)).timestamp()
