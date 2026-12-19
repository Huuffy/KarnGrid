"""Merge per-device story incidents into one incident per attack per control area (run with incidents stopped).

1 Nov 2026: before the correlation fix, every reportable sentinel story opened its own incident, so one CAN-fuzzing
campaign made 435 CERT-In incidents. Open, unreported story incidents are grouped by (title, CERT-In category,
control area); the earliest of each group is kept, the others' affected devices and stories move onto it with a
timeline note, and they are closed as "merged into <id>". Every change gets an entry in the hash-chained audit log.

Usage: .venv/Scripts/python tools/ops/merge_story_incidents.py [--dry-run]
"""
import argparse
import os
import time

os.environ.setdefault("KARNA_SERVICE", "incidents")   # per-service database + shared audit chain, as under karna.py

from karna_common.audit import AuditLog  # noqa: E402
from karna_common.oltp import Oltp  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dry-run", action="store_true")
    a = ap.parse_args()
    oltp = Oltp()
    audit = AuditLog(oltp, "incidents")
    c = oltp.con()
    rows = c.execute("SELECT id, title, certin_category, coalesce(sldc_code,'') AS area, source_id, noticed_at "
                     "FROM inc_incident WHERE source_kind='story' AND status NOT IN ('closed','recovered') "
                     "AND certin_reported_at IS NULL ORDER BY noticed_at, id").fetchall()
    groups: dict[tuple, list] = {}
    for r in rows:
        groups.setdefault((r["title"], r["certin_category"], r["area"]), []).append(r)
    merges = [(g[0], g[1:]) for g in groups.values() if len(g) > 1]
    n = sum(len(x[1]) for x in merges)
    print(f"{len(rows)} open unreported story incidents -> {len(groups)} after merging ({n} merged) in {oltp.path}")
    if a.dry_run:
        return 0
    now = time.time()
    for keep, dups in merges:
        with oltp.tx() as tx:
            for d in dups:
                tx.execute("INSERT OR IGNORE INTO inc_asset SELECT ?, device_id, role FROM inc_asset WHERE incident_id=?",
                           (keep["id"], d["id"]))
                tx.execute("INSERT INTO inc_event (incident_id, ts, actor, phase, note) VALUES (?,?,?,?,?)",
                           (keep["id"], now, "system", "identify", f"story {d['source_id']} merged in from {d['id']}"))
                tx.execute("INSERT INTO inc_event (incident_id, ts, actor, phase, note) VALUES (?,?,?,?,?)",
                           (d["id"], now, "system", "close", f"merged into {keep['id']} (one incident per attack per area)"))
                tx.execute("UPDATE inc_incident SET status='closed', closed_at=?, updated_at=?, is_reportable=0 WHERE id=?",
                           (now, now, d["id"]))
            tx.execute("UPDATE inc_incident SET updated_at=? WHERE id=?", (now, keep["id"]))
        for d in dups:
            audit.append("system", "incident.merged", target=d["id"], detail={"into": keep["id"], "story": d["source_id"]})
    print("done")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
