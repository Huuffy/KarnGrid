"""Red / Blue / Judge adversarial validation loop. Port 8018.

Runs ONLY on the digital twin (the simulator's replay of real labelled attacks on the real-site fleet). Nothing
touches production equipment: Blue's isolations are applied to the twin; for production they are proposals an
operator applies through the normal isolation flow (step-up, two-person, audited).

Round loop (policy in config/policy.toml [judge]):
  Red    replays the scenario: round 0 = original seed, round 1 = exact replay of what breached (same seed, after
         Blue's patch), later rounds = mutation (new seed: different targets on the real fleet, same techniques)
  Judge  scores every attacked (step, device) from simulator ground truth vs sentinel detections:
           contained = blocked by an isolation; detected = alerting detection (P1-P3) on the device;
           shadow    = only an ML shadow detection (model below its gate); breached = executed and not detected
         plus false alarms = alerting detections outside the attacked devices during the round
  Blue   for each breach: isolate the device in the twin + production proposal; for shadow-only detections:
         proposal to promote that ML class on that surface after gate review; for no detection at all: a rule
         proposal and the attack is kept as a regression case
Stops when a round has no breach or the round budget is spent. Every round's verdict is hash-chained (tamper-evident).
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import time
import uuid
from contextlib import asynccontextmanager
from typing import Any

import httpx
import structlog
from fastapi import Depends, HTTPException
from pydantic import Field

from karna_common.app import create_app
from karna_common.audit import AuditLog
from karna_common.auth import Principal, require
from karna_common.oltp import Oltp
from karna_common.service_auth import service_headers
from karna_common.settings import SERVICE_PORTS, load_toml
from karna_contracts.common import Strict

log = structlog.get_logger("judge")

DDL = """
CREATE TABLE IF NOT EXISTS jd_run (
  run_id TEXT PRIMARY KEY, scenario TEXT NOT NULL, state TEXT NOT NULL, started_by TEXT NOT NULL,
  ts_start REAL NOT NULL, ts_end REAL, rounds INTEGER NOT NULL DEFAULT 0, summary TEXT NOT NULL DEFAULT '{}'
);
CREATE TABLE IF NOT EXISTS jd_verdict (
  seq INTEGER PRIMARY KEY AUTOINCREMENT, run_id TEXT NOT NULL, round INTEGER NOT NULL, ts REAL NOT NULL,
  payload TEXT NOT NULL, prev_hash TEXT NOT NULL, hash TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS jd_proposal (
  proposal_id TEXT PRIMARY KEY, run_id TEXT NOT NULL, round INTEGER NOT NULL, kind TEXT NOT NULL,
  device_id TEXT, surface TEXT, canonical_class TEXT, detail TEXT NOT NULL, state TEXT NOT NULL,
  ts REAL NOT NULL, decided_by TEXT, ts_decided REAL
);
CREATE TABLE IF NOT EXISTS jd_regression (
  case_id TEXT PRIMARY KEY, run_id TEXT NOT NULL, scenario TEXT NOT NULL, seed INTEGER NOT NULL, step TEXT NOT NULL,
  device_id TEXT NOT NULL, canonical_class TEXT, ts REAL NOT NULL
);
"""
GENESIS = "0" * 64


class RunIn(Strict):
    scenario: str = Field(min_length=1, max_length=32)
    rounds: int | None = Field(default=None, ge=1, le=6)
    eval_s: int | None = Field(default=None, ge=30, le=900)


class DecideIn(Strict):
    decision: str = Field(pattern="^(accepted|rejected|applied)$")
    note: str = Field(default="", max_length=500)


def _hash(prev: str, payload: str) -> str:
    return hashlib.sha256((prev + payload).encode()).hexdigest()


def score(truths: list[dict[str, Any]], detections: list[dict[str, Any]], targets: dict[str, list[str]]) -> dict[str, Any]:
    """Pure scoring of one round: ground truth (simulator) vs detections (sentinel)."""
    attacked = sorted({d for devs in targets.values() for d in devs})
    by_dev: dict[str, list[dict[str, Any]]] = {}
    for d in detections:
        if d.get("device_id"):
            by_dev.setdefault(d["device_id"], []).append(d)
    cells: dict[tuple[str, str], dict[str, Any]] = {}
    for t in truths:
        if not t.get("device_id"):
            continue
        k = (t["step"], t["device_id"])
        c = cells.setdefault(k, {"step": t["step"], "device_id": t["device_id"], "executed": 0, "blocked": 0,
                                 "canonical_class": None})
        if (t.get("extra") or {}).get("blocked"):
            c["blocked"] += 1
        else:
            c["executed"] += 1
            c["canonical_class"] = c["canonical_class"] or t.get("canonical_class")
    out = []
    for c in cells.values():
        # a detection counts for a step only if it names the step's class (or flags an unknown pattern: zero-day);
        # a different alert on the same device does not prove this step was seen
        dets = [d for d in by_dev.get(c["device_id"], []) if c["canonical_class"] is None
                or d.get("canonical_class") in (c["canonical_class"], "novel_attack")]
        alerting = [d for d in dets if not d.get("shadow") and d.get("priority") in ("P1", "P2", "P3")]
        shadow = [d for d in dets if d.get("shadow") or d.get("priority") == "P4"]
        if c["executed"] == 0 and c["blocked"]:
            verdict = "contained"
        elif alerting:
            verdict = "detected"
        elif shadow:
            verdict = "shadow_only"
        else:
            verdict = "breached"
        out.append(c | {"verdict": verdict, "detections": [
            {k: d.get(k) for k in ("alert_id", "priority", "canonical_class", "source", "shadow")} for d in (alerting or shadow)[:3]],
            "surface": next((d.get("surface") for d in dets if d.get("surface")), None)})
    false_alarms = [d for d in detections if d.get("device_id") not in attacked and not d.get("shadow")
                    and d.get("priority") in ("P1", "P2", "P3")]
    tally = {v: sum(1 for c in out if c["verdict"] == v) for v in ("breached", "shadow_only", "detected", "contained")}
    return {"cells": sorted(out, key=lambda c: (c["step"], c["device_id"])), "tally": tally,
            "false_alarms": len(false_alarms),
            "false_alarm_sources": sorted({f"{d.get('source')}:{d.get('canonical_class')}" for d in false_alarms})[:20]}


class Judge:
    def __init__(self, oltp: Oltp, audit: AuditLog, sim_url: str | None = None, sentinel_url: str | None = None,
                 cfg: dict[str, Any] | None = None):
        self.oltp, self.audit = oltp, audit
        self.sim = sim_url or f"http://127.0.0.1:{SERVICE_PORTS['simulator']}"
        self.sentinel = sentinel_url or f"http://127.0.0.1:{SERVICE_PORTS['sentinel']}"
        self.cfg = cfg or load_toml("policy").get("judge", {})
        oltp.migrate(DDL)
        self.task: asyncio.Task | None = None

    # ---------------- service calls (service JWT; judge is the only allowed caller of these internal routes)
    async def _call(self, method: str, url: str, aud: str, **kw: Any) -> Any:
        async with httpx.AsyncClient(timeout=30) as c:
            r = await c.request(method, url, headers=service_headers("judge", aud), **kw)
            r.raise_for_status()
            return r.json()

    # ---------------- ledger
    def _append_verdict(self, run_id: str, rnd: int, payload: dict[str, Any]) -> str:
        body = json.dumps(payload, sort_keys=True, default=str)
        with self.oltp.tx() as c:
            prev = c.execute("SELECT hash FROM jd_verdict ORDER BY seq DESC LIMIT 1").fetchone()
            h = _hash(prev["hash"] if prev else GENESIS, body)
            c.execute("INSERT INTO jd_verdict (run_id, round, ts, payload, prev_hash, hash) VALUES (?,?,?,?,?,?)",
                      (run_id, rnd, time.time(), body, prev["hash"] if prev else GENESIS, h))
        return h

    def verify(self) -> dict[str, Any]:
        prev, n = GENESIS, 0
        for r in self.oltp.con().execute("SELECT seq, payload, prev_hash, hash FROM jd_verdict ORDER BY seq"):
            if r["prev_hash"] != prev or _hash(prev, r["payload"]) != r["hash"]:
                return {"ok": False, "broken_at": r["seq"], "checked": n}
            prev, n = r["hash"], n + 1
        return {"ok": True, "checked": n, "head": prev}

    # ---------------- loop
    async def run(self, run_id: str, scenario: str, rounds: int, eval_s: int, base_seed: int | None) -> None:
        summary: dict[str, Any] = {"rounds": []}
        try:
            await self._call("POST", f"{self.sim}/internal/judge/twin", "simulator", json={"clear": True})
            for rnd in range(rounds):
                if rnd == 0:
                    seed, mode = base_seed, "original"
                elif rnd == 1:
                    seed, mode = base_seed, "replay (same attack after Blue's patch)"
                else:
                    seed, mode = (base_seed or 0) + 1000 * rnd, "mutation (new targets, same techniques)"
                st = await self._call("POST", f"{self.sim}/internal/judge/start", "simulator",
                                      json={"scenario": scenario, "seed": seed})
                t0 = time.time()
                await asyncio.sleep(eval_s)
                tr = await self._call("GET", f"{self.sim}/internal/judge/truth", "simulator", params={"scenario": scenario})
                det = await self._call("GET", f"{self.sentinel}/internal/judge/detections", "sentinel",
                                       params={"since": t0 - 5})
                sc = score(tr["truths"], det["items"], tr["targets"])
                # Blue: patch the twin, propose for production, keep regressions
                breached = [c for c in sc["cells"] if c["verdict"] == "breached"]
                shadow = [c for c in sc["cells"] if c["verdict"] == "shadow_only"]
                twin = sorted({c["device_id"] for c in breached + shadow})
                if twin:
                    await self._call("POST", f"{self.sim}/internal/judge/twin", "simulator", json={"isolate": twin})
                now = time.time()
                with self.oltp.tx() as c:
                    for cell in breached + shadow:
                        c.execute("INSERT INTO jd_proposal VALUES (?,?,?,?,?,?,?,?,?,?,NULL,NULL)", (
                            "PR-" + uuid.uuid4().hex[:10].upper(), run_id, rnd, "isolate", cell["device_id"], cell["surface"],
                            cell["canonical_class"], json.dumps({"level": self.cfg.get("isolation_level", "L2"),
                                                                 "why": f"{cell['verdict']} in round {rnd} ({cell['step']})"}),
                            "proposed", now))
                    for cell in shadow:
                        c.execute("INSERT INTO jd_proposal VALUES (?,?,?,?,?,?,?,?,?,?,NULL,NULL)", (
                            "PR-" + uuid.uuid4().hex[:10].upper(), run_id, rnd, "promote_ml", cell["device_id"], cell["surface"],
                            cell["canonical_class"], json.dumps({"why": "ML saw it but runs in shadow (below its gate): review the "
                                                                        "gate for this class/surface before promoting"}),
                            "proposed", now))
                    for cell in breached:
                        c.execute("INSERT INTO jd_proposal VALUES (?,?,?,?,?,?,?,?,?,?,NULL,NULL)", (
                            "PR-" + uuid.uuid4().hex[:10].upper(), run_id, rnd, "new_rule", cell["device_id"], cell["surface"],
                            cell["canonical_class"], json.dumps({"why": "no detection at all: write a rule for this "
                                                                        "class/surface; the attack is kept as a regression case"}),
                            "proposed", now))
                        c.execute("INSERT OR IGNORE INTO jd_regression VALUES (?,?,?,?,?,?,?,?)", (
                            hashlib.sha1(f"{scenario}|{seed}|{cell['step']}|{cell['device_id']}".encode()).hexdigest()[:16],
                            run_id, scenario, seed if seed is not None else -1, cell["step"], cell["device_id"],
                            cell["canonical_class"], now))
                rec = {"round": rnd, "mode": mode, "seed": seed, "targets": st["targets"], "tally": sc["tally"],
                       "false_alarms": sc["false_alarms"], "false_alarm_sources": sc["false_alarm_sources"],
                       "twin_isolated": twin, "cells": sc["cells"]}
                rec["hash"] = self._append_verdict(run_id, rnd, rec)
                summary["rounds"].append({k: rec[k] for k in ("round", "mode", "seed", "tally", "false_alarms", "hash")})
                with self.oltp.tx() as c:
                    c.execute("UPDATE jd_run SET rounds=?, summary=? WHERE run_id=?", (rnd + 1, json.dumps(summary), run_id))
                log.info("judge_round", run_id=run_id, round=rnd, **sc["tally"])
                if not breached and not shadow:
                    summary["stopped"] = "no breach left"
                    break
            else:
                summary["stopped"] = "round budget spent"
            state = "done"
        except Exception as e:
            log.exception("judge_failed", run_id=run_id)
            summary["error"] = f"{type(e).__name__}: {str(e)[:200]}"
            state = "failed"
        finally:
            try:
                await self._call("POST", f"{self.sim}/internal/judge/twin", "simulator", json={"clear": True})
            except Exception:
                pass
        with self.oltp.tx() as c:
            c.execute("UPDATE jd_run SET state=?, ts_end=?, summary=? WHERE run_id=?", (state, time.time(), json.dumps(summary), run_id))
        self.audit.append("svc:judge", "judge.run", target=run_id, outcome="ok" if state == "done" else "error",
                          detail={"scenario": scenario, "rounds": len(summary["rounds"]), "stopped": summary.get("stopped")})


def build_app(oltp: Oltp | None = None, judge: Judge | None = None) -> Any:
    oltp = oltp or Oltp()
    audit = AuditLog(oltp, "judge")
    j = judge or Judge(oltp, audit)

    @asynccontextmanager
    async def lifespan(app: Any):
        with oltp.tx() as c:   # a run cut short by a restart is not silently "running" forever
            c.execute("UPDATE jd_run SET state='interrupted', ts_end=? WHERE state='running'", (time.time(),))
        yield
        if j.task:
            j.task.cancel()

    app = create_app("judge", lifespan=lifespan)
    app.state.judge = j

    def row(r: Any) -> dict[str, Any]:
        d = dict(r)
        for k in ("summary", "detail", "payload"):
            if k in d and isinstance(d[k], str):
                d[k] = json.loads(d[k])
        return d

    @app.post("/judge/runs", status_code=202)
    async def start(body: RunIn, p: Principal = Depends(require("scenario:run"))) -> dict[str, Any]:
        if j.task and not j.task.done():
            raise HTTPException(409, detail="a judge run is already in progress")
        rounds = body.rounds or int(j.cfg.get("rounds_max", 3))
        eval_s = body.eval_s or int(j.cfg.get("eval_s", 150))
        run_id = "RBJ-" + uuid.uuid4().hex[:10].upper()
        with oltp.tx() as c:
            c.execute("INSERT INTO jd_run (run_id, scenario, state, started_by, ts_start) VALUES (?,?,?,?,?)",
                      (run_id, body.scenario, "running", p.username, time.time()))
        audit.append(p.username, "judge.start", target=run_id, detail={"scenario": body.scenario, "rounds": rounds, "eval_s": eval_s})
        j.task = asyncio.create_task(j.run(run_id, body.scenario, rounds, eval_s, None))
        return {"run_id": run_id, "scenario": body.scenario, "rounds": rounds, "eval_s": eval_s}

    @app.get("/judge/runs")
    def runs(p: Principal = Depends(require("cyberalert:read"))) -> list[dict[str, Any]]:
        return [row(r) for r in oltp.con().execute("SELECT * FROM jd_run ORDER BY ts_start DESC LIMIT 50")]

    @app.get("/judge/runs/{run_id}")
    def one(run_id: str, p: Principal = Depends(require("cyberalert:read"))) -> dict[str, Any]:
        r = oltp.con().execute("SELECT * FROM jd_run WHERE run_id=?", (run_id,)).fetchone()
        if r is None:
            raise HTTPException(404, detail="not_found")
        out = row(r)
        out["verdicts"] = [row(v) for v in oltp.con().execute("SELECT seq, round, ts, payload, hash FROM jd_verdict WHERE run_id=? "
                                                                "ORDER BY seq", (run_id,))]
        out["proposals"] = [row(v) for v in oltp.con().execute("SELECT * FROM jd_proposal WHERE run_id=? ORDER BY ts", (run_id,))]
        out["regressions"] = [dict(v) for v in oltp.con().execute("SELECT * FROM jd_regression WHERE run_id=?", (run_id,))]
        return out

    @app.get("/judge/proposals")
    def proposals(state: str = "proposed", p: Principal = Depends(require("cyberalert:read"))) -> list[dict[str, Any]]:
        return [row(r) for r in oltp.con().execute("SELECT * FROM jd_proposal WHERE state=? ORDER BY ts DESC LIMIT 200", (state,))]

    @app.post("/judge/proposals/{pid}/decide")
    def decide(pid: str, body: DecideIn, p: Principal = Depends(require("cyberalert:act"))) -> dict[str, Any]:
        """Record the operator's decision. Production changes themselves go through their own guarded flows
        (isolation: /api/incidents/isolation with step-up; rules: cyberalert:admin)."""
        with oltp.tx() as c:
            n = c.execute("UPDATE jd_proposal SET state=?, decided_by=?, ts_decided=? WHERE proposal_id=? AND state IN "
                          "('proposed','accepted')", (body.decision, p.username, time.time(), pid)).rowcount
        if not n:
            raise HTTPException(409, detail="not_open")
        audit.append(p.username, "judge.proposal", target=pid, detail={"decision": body.decision, "note": body.note})
        return row(oltp.con().execute("SELECT * FROM jd_proposal WHERE proposal_id=?", (pid,)).fetchone())

    @app.get("/judge/regressions")
    def regressions(p: Principal = Depends(require("cyberalert:read"))) -> list[dict[str, Any]]:
        return [dict(r) for r in oltp.con().execute("SELECT * FROM jd_regression ORDER BY ts DESC LIMIT 500")]

    @app.get("/judge/verify")
    def verify(p: Principal = Depends(require("cyberalert:read"))) -> dict[str, Any]:
        return j.verify()

    return app
