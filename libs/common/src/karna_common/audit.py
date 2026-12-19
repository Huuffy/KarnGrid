"""Append-only, hash-chained audit log in SQLite.

UPDATE and DELETE are blocked by triggers. Appends serialise through BEGIN IMMEDIATE so the chain stays
linear across services. Checkpoints (seq, hash) are what the ledger anchors.
"""
from __future__ import annotations

import json
import time
from typing import Any

from karna_security import chain

from .oltp import Oltp

DDL = """
CREATE TABLE IF NOT EXISTS audit_log (
  seq        INTEGER PRIMARY KEY,
  ts         REAL NOT NULL,
  service    TEXT NOT NULL,
  actor      TEXT NOT NULL,
  action     TEXT NOT NULL,
  target     TEXT,
  outcome    TEXT NOT NULL,
  detail     TEXT NOT NULL,
  prev_hash  TEXT NOT NULL,
  hash       TEXT NOT NULL UNIQUE
);
CREATE TRIGGER IF NOT EXISTS audit_log_no_update BEFORE UPDATE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;
CREATE TRIGGER IF NOT EXISTS audit_log_no_delete BEFORE DELETE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;
CREATE INDEX IF NOT EXISTS audit_log_target ON audit_log(target);
CREATE INDEX IF NOT EXISTS audit_log_actor ON audit_log(actor, seq);
CREATE INDEX IF NOT EXISTS audit_log_action ON audit_log(action, seq);
CREATE INDEX IF NOT EXISTS audit_log_ts ON audit_log(ts);
"""


def _entry(row: dict[str, Any]) -> dict[str, Any]:
    return {k: row[k] for k in ("seq", "ts", "service", "actor", "action", "target", "outcome", "detail")}


class AuditLog:
    def __init__(self, oltp: Oltp, service: str):
        import os

        from .settings import get_settings
        # Running under karna.py (KARNA_SERVICE set): every service appends to ONE shared chain in audit_db,
        # independent of its own per-service workflow database. Tests keep the explicit oltp they pass in.
        if os.environ.get("KARNA_SERVICE"):
            oltp = Oltp(get_settings().audit_db)
        self.oltp, self.service = oltp, service
        oltp.migrate(DDL)

    def append(self, actor: str, action: str, *, target: str | None = None, outcome: str = "ok",
               detail: dict[str, Any] | None = None) -> int:
        with self.oltp.tx() as c:
            last = c.execute("SELECT seq, hash FROM audit_log ORDER BY seq DESC LIMIT 1").fetchone()
            seq, prev = (last["seq"] + 1, last["hash"]) if last else (1, chain.GENESIS)
            row = {"seq": seq, "ts": round(time.time(), 3), "service": self.service, "actor": actor,
                   "action": action, "target": target, "outcome": outcome,
                   "detail": json.dumps(detail or {}, sort_keys=True, default=str)}
            h = chain.link(prev, _entry(row))
            c.execute("INSERT INTO audit_log VALUES (:seq,:ts,:service,:actor,:action,:target,:outcome,:detail,"
                      ":prev_hash,:hash)", {**row, "prev_hash": prev, "hash": h})
        return seq

    def verify(self) -> tuple[bool, int | None]:
        rows = self.oltp.con().execute("SELECT * FROM audit_log ORDER BY seq").fetchall()
        ok, idx = chain.verify_chain((_entry(dict(r)), r["prev_hash"], r["hash"]) for r in rows)
        return ok, (rows[idx]["seq"] if idx is not None else None)

    def checkpoint(self) -> dict[str, Any] | None:
        r = self.oltp.con().execute("SELECT seq, hash FROM audit_log ORDER BY seq DESC LIMIT 1").fetchone()
        return {"seq": r["seq"], "hash": r["hash"]} if r else None

    def search(self, *, actor: str | None = None, action: str | None = None, service: str | None = None,
               target: str | None = None, q: str | None = None, outcome: str | None = None, since: float | None = None,
               until: float | None = None, limit: int = 100, offset: int = 0, ascending: bool = False,
               people_only: bool = False) -> dict[str, Any]:
        """Filtered read of the whole trail (newest first by default). `action` matches a prefix (isolation. = all
        isolation steps); `q` searches target and detail text."""
        w, prm = ["1=1"], []
        for col, v in (("actor", actor), ("service", service), ("target", target), ("outcome", outcome)):
            if v:
                w.append(f"{col} = ?")
                prm.append(v)
        if action:
            w.append("action LIKE ?")
            prm.append(action.rstrip("%") + "%")
        if q:
            w.append("(target = ? OR detail LIKE ? OR actor = ?)")
            prm += [q, f"%{q}%", q]
        if people_only:   # actions by people, not services or system timers
            w.append("actor NOT LIKE 'svc:%' AND actor NOT LIKE 'system%'")
        if since is not None:
            w.append("ts >= ?")
            prm.append(since)
        if until is not None:
            w.append("ts <= ?")
            prm.append(until)
        where = " AND ".join(w)
        c = self.oltp.con()
        total = c.execute(f"SELECT count(*) FROM audit_log WHERE {where}", prm).fetchone()[0]
        rows = c.execute(f"SELECT * FROM audit_log WHERE {where} ORDER BY seq {'ASC' if ascending else 'DESC'} LIMIT ? OFFSET ?",
                         [*prm, limit, offset]).fetchall()
        return {"total": total, "items": [dict(r) | {"detail": json.loads(r["detail"])} for r in rows]}

    def mentioning(self, keys: list[str], limit: int = 2000) -> list[dict[str, Any]]:
        """Entries whose target is, or whose detail mentions, any of `keys` (one scan for all of them), oldest first."""
        if not keys:
            return []
        cond = " OR ".join(["target = ? OR detail LIKE ?"] * len(keys))
        prm = [x for k in keys for x in (k, f"%{k}%")]
        rows = self.oltp.con().execute(f"SELECT * FROM audit_log WHERE {cond} ORDER BY seq LIMIT ?", [*prm, limit]).fetchall()
        return [dict(r) | {"detail": json.loads(r["detail"])} for r in rows]

    def facets(self) -> dict[str, Any]:
        c = self.oltp.con()
        return {"services": [{"value": r[0], "n": r[1]} for r in c.execute("SELECT service, count(*) FROM audit_log GROUP BY 1 ORDER BY 2 DESC")],
                "actions": [{"value": r[0], "service": r[1], "n": r[2]} for r in c.execute(
                    "SELECT action, service, count(*) FROM audit_log GROUP BY 1, 2 ORDER BY 3 DESC")],
                "actors": [{"value": r[0], "n": r[1]} for r in c.execute(
                    "SELECT actor, count(*) FROM audit_log GROUP BY 1 ORDER BY 2 DESC LIMIT 300")]}

    def recent(self, limit: int = 100, actions: list[str] | None = None) -> list[dict[str, Any]]:
        sql, params = "SELECT * FROM audit_log", []
        if actions:
            sql += f" WHERE action IN ({','.join('?' * len(actions))})"
            params = actions
        rows = self.oltp.con().execute(sql + " ORDER BY seq DESC LIMIT ?", [*params, limit]).fetchall()
        return [dict(r) | {"detail": json.loads(r["detail"])} for r in rows]
