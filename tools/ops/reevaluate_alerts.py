"""Re-evaluate open alerts after an alert-rule fix (run with the alerts service stopped).

1 Nov 2026: threshold and flatline clear signals did not carry the metric, so those alerts never cleared; rates and
flatlines read sensor noise / coarse replay as faults; HVDC was judged on AC bands. Open alerts of the affected rules
are resolved with reason "rule fix: re-evaluated"; every transition gets a review row and an entry in the shared
hash-chained audit log. The corrected engine re-opens only conditions that still hold.

Usage: .venv/Scripts/python tools/ops/reevaluate_alerts.py --rules FLATLINE OIL-RISE ... [--dry-run]
"""
import argparse
import os
import time

os.environ.setdefault("KARNA_SERVICE", "alerts")   # per-service database + shared audit chain, as under karna.py

from karna_common.audit import AuditLog  # noqa: E402
from karna_common.oltp import Oltp  # noqa: E402

OPEN = ("new", "ack", "in_review", "assigned", "escalated")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--rules", nargs="+", required=True)
    ap.add_argument("--reason", default="rule fix 1 Nov 2026: re-evaluated under corrected rules")
    ap.add_argument("--dry-run", action="store_true")
    a = ap.parse_args()
    oltp = Oltp()
    audit = AuditLog(oltp, "alerts")
    c = oltp.con()
    q = (f"SELECT alert_id, rule, state FROM al_alert WHERE state IN ({','.join('?' * len(OPEN))}) "
         f"AND rule IN ({','.join('?' * len(a.rules))})")
    rows = c.execute(q, [*OPEN, *a.rules]).fetchall()
    print(f"{len(rows)} open alerts of {a.rules} in {oltp.path}")
    if a.dry_run:
        return 0
    now = time.time()
    for i in range(0, len(rows), 2000):
        chunk = rows[i:i + 2000]
        with oltp.tx() as tx:
            for r in chunk:
                tx.execute("UPDATE al_alert SET state='resolved', condition_active=0, ts_cleared=coalesce(ts_cleared, ?), "
                           "ts_resolved=? WHERE alert_id=?", (now, now, r[0]))
                tx.execute("INSERT INTO al_review VALUES (?,?,?,?,?,?,?)",
                           (r[0], now, "system", "re-evaluate", r[2], "resolved", a.reason))
        for r in chunk:
            audit.append("system", "ALERT_REEVALUATED", target=r[0], detail={"rule": r[1], "from": r[2], "reason": a.reason})
        print(f"  {min(i + 2000, len(rows))}/{len(rows)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
