"""Demo pass: one real-data attack replay per target domain, then the issue-resolution flow
detect -> triage (ack + verdict) -> isolate (L1-L4, step-up, two-person) -> dispatch crew -> escalate/resolve, and a
per-target report from /assets/domains/summary. Dev only: needs the stack running and demo accounts.

    .venv\\Scripts\\python tools/demo/run_targets.py [--wait 180] [--no-start]
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from client import Session  # noqa: E402

PLAN = {   # scenario -> (target, isolation level for the first attacked device)
    "T1": ("its", "L3"),
    "T2": ("water", "L3"),
    "T3": ("ami", "L2"),
    "T4": ("muni", "L2"),
}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--wait", type=int, default=180, help="max seconds to wait for detections")
    ap.add_argument("--no-start", action="store_true")
    ap.add_argument("--only", default="", help="comma list of scenarios, e.g. T2")
    a = ap.parse_args()
    if a.only:
        for k in [k for k in PLAN if k not in a.only.split(",")]:
            PLAN.pop(k)
    admin = Session("nldc.admin", step_up=True)
    analyst = Session("nldc.analyst", step_up=True)
    out: dict[str, dict] = {}
    t0 = time.time()
    if not a.no_start:
        for sc in PLAN:
            try:
                admin.post(f"/simulator/scenario/{sc}/stop")
            except RuntimeError:
                pass   # not running
            try:
                r = admin.post(f"/simulator/scenario/{sc}/start")
                print(f"started {sc}: {json.dumps(r['targets'])[:160]}")
            except RuntimeError as e:
                print(f"start {sc}: {e}")
    pending = set(PLAN)
    while pending and time.time() - t0 < a.wait:
        time.sleep(10)
        for sc in sorted(pending):
            dom = PLAN[sc][0]
            items = analyst.get("/sentinel/cyber-alerts", domain=dom, state="open", limit=50)["items"]
            fails = analyst.get("/alerts/alerts", domain=dom, state="open", limit=50)["items"]
            if items:
                out[sc] = {"target": dom, "cyber": items, "failures": fails, "detected_after_s": round(time.time() - t0)}
                pending.discard(sc)
        print(f"t+{round(time.time() - t0)}s detected: {sorted(set(PLAN) - pending)} waiting: {sorted(pending)}")
    for sc in sorted(pending):
        print(f"{sc}: no cyber alert within {a.wait}s (not faked: reported as not detected)")
    # failures appear later (silence after ~100 s + stale window): refresh before resolving
    time.sleep(max(0, 150 - (time.time() - t0)))
    for sc, (dom, level) in PLAN.items():
        if sc not in out:
            continue
        o = out[sc]
        o["failures"] = analyst.get("/alerts/alerts", domain=dom, state="open", limit=50)["items"]
        top = sorted(o["cyber"], key=lambda x: (x["priority"], -x["score"]))[0]
        steps = []
        aid, dev = top["alert_id"], top["device_id"]
        analyst.post(f"/sentinel/cyber-alerts/{aid}/ack", {"note": "demo pass: triaged"})
        steps.append("ack")
        analyst.post(f"/sentinel/cyber-alerts/{aid}/verdict", {"verdict": "true_positive", "note": "replayed attack confirmed"})
        steps.append("verdict true_positive")
        try:
            iso = analyst.post("/incidents/isolation", {"device_id": dev, "level": level, "alert_id": aid,
                                                        "reason": f"{sc}: {top['canonical_class']} on {dev}", "ttl_s": 1800})
            if iso["state"] == "pending_approval":
                iso = admin.post(f"/incidents/isolation/{iso['id']}/approve")
                steps.append(f"isolate {level} (two-person: {iso['requested_by']} + {iso['approved_by']})")
            else:
                steps.append(f"isolate {level}")
            o["isolation"] = {k: iso[k] for k in ("id", "level", "state", "effects")}
        except RuntimeError as e:
            steps.append(f"isolate failed: {str(e)[:120]}")
        if top["priority"] in ("P1", "P2"):
            try:
                analyst.post(f"/sentinel/cyber-alerts/{aid}/escalate", {"note": "incident + CERT-In clock"})
                steps.append("escalate -> incident (CERT-In 6 h)")
            except RuntimeError as e:
                steps.append(f"escalate: {str(e)[-60:]}")
        if o["failures"]:
            f = o["failures"][0]
            try:
                d = analyst.post(f"/alerts/alerts/{f['alert_id']}/dispatch")
                steps.append(f"dispatch crew for '{f['title']}' ({d['request_id']})")
            except RuntimeError as e:
                steps.append(f"dispatch: {str(e)[-60:]}")
        try:
            analyst.post(f"/sentinel/cyber-alerts/{aid}/resolve", {"note": "isolated; IOCs extracted; device verified"})
            steps.append("resolve")
        except RuntimeError as e:
            steps.append(f"resolve: {str(e)[-60:]}")
        o["flow"] = {"alert": {k: top[k] for k in ("alert_id", "priority", "canonical_class", "title", "device_id", "source")},
                     "steps": steps}
    summ = analyst.get("/assets/domains/summary")["targets"]
    report = {}
    for sc, (dom, _) in PLAN.items():
        o = out.get(sc, {})
        s = summ.get(dom, {})
        report[sc] = {
            "target": dom,
            "detected_after_s": o.get("detected_after_s"),
            "cyber_alerts_open": len(o.get("cyber", [])),
            "classes": sorted({x["canonical_class"] for x in o.get("cyber", [])}),
            "failures_open": [x["title"] for x in o.get("failures", [])][:3],
            "flow": o.get("flow"),
            "isolation": o.get("isolation"),
            "summary": {k: s.get(k) for k in ("cyber_attacks", "system_failures", "resolution")},
        }
    dest = Path("store/run/demo_pass.json")
    dest.write_text(json.dumps(report, indent=2, default=str), encoding="utf-8")
    for sc, r in report.items():
        print(f"\n== {sc} {r['target']}: detected after {r['detected_after_s']} s, {r['cyber_alerts_open']} cyber alerts {r['classes']}")
        print(f"   failures: {r['failures_open']}")
        if r["flow"]:
            print(f"   alert {r['flow']['alert']['priority']} {r['flow']['alert']['title'][:80]}")
            print(f"   flow: {' -> '.join(r['flow']['steps'])}")
    print(f"\nreport: {dest}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
