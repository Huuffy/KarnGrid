"""Audited migration: close alerts of one rule (default STALE) that an outage or a rule change left open, e.g. STALE
alerts a broker outage produced (devices looked silent because NATS was down /
old telemetry was replayed), then close SITE roll-ups left with no open children. Run with the alerts service STOPPED.
Devices that are really silent re-alert after one stale window once alerts is running again.

    .venv\\Scripts\\python -I tools/ops/resolve_outage_stale.py --reason "NATS outage 31 Oct 23:5x IST" [--dry-run]
"""
from __future__ import annotations

import argparse
import os
import time

os.environ.setdefault("KARNA_SERVICE", "alerts")   # per-service OLTP file + the shared audit chain

from karna_common.audit import AuditLog  # noqa: E402
from karna_common.oltp import Oltp  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--reason", required=True)
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--rule", default="STALE")
    ap.add_argument("--classes", default="", help="comma list: only alerts on these device classes (fleet lake)")
    a = ap.parse_args()
    oltp = Oltp()
    c = oltp.con()
    rows = c.execute("SELECT alert_id, device_id FROM al_alert WHERE rule=? AND state NOT IN ('resolved','closed')", (a.rule,)).fetchall()
    if a.classes:
        import duckdb
        from karna_common.settings import get_settings
        lake = duckdb.connect(str(get_settings().lake_db), read_only=True)
        keep = {r[0] for r in lake.execute("SELECT device_id FROM fleet__device WHERE class IN (SELECT unnest(?))",
                                           [a.classes.split(",")]).fetchall()}
        rows = [r for r in rows if r["device_id"] in keep]
    stale = [r["alert_id"] for r in rows]
    print(f"open {a.rule}{' on ' + a.classes if a.classes else ''}:", len(stale))
    if a.dry_run:
        return 0
    now = time.time()
    with oltp.tx() as t:
        t.executemany("UPDATE al_alert SET state='resolved', condition_active=0, ts_cleared=?, ts_resolved=? WHERE alert_id=?",
                      [(now, now, i) for i in stale])
        t.executemany("INSERT INTO al_review VALUES (?,?,?,?,?,?,?)",
                      [(i, now, "system:migration", "auto-resolve", "new", "resolved", a.reason) for i in stale])
        sites = [r["alert_id"] for r in t.execute(
            "SELECT p.alert_id FROM al_alert p WHERE p.rule='SITE' AND p.state NOT IN ('resolved','closed') AND NOT EXISTS "
            "(SELECT 1 FROM al_alert ch WHERE ch.parent_id=p.alert_id AND ch.state NOT IN ('resolved','closed'))")]
        t.executemany("UPDATE al_alert SET state='resolved', condition_active=0, ts_cleared=?, ts_resolved=? WHERE alert_id=?",
                      [(now, now, i) for i in sites])
        t.executemany("INSERT INTO al_review VALUES (?,?,?,?,?,?,?)",
                      [(i, now, "system:migration", "auto-resolve", "new", "resolved", "all children resolved") for i in sites])
    AuditLog(oltp, "alerts").append("system:migration", "ALERT_BULK_RESOLVE", outcome="ok",
                                    detail={"rule": a.rule, "classes": a.classes, "resolved": len(stale), "site_rollups_resolved": len(sites), "reason": a.reason})
    print(f"resolved {len(stale)} {a.rule} and {len(sites)} SITE roll-ups (audited)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
