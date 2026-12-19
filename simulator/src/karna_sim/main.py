"""Simulator control API (port 8088, WP-S12).

Run: .venv/Scripts/python -m uvicorn karna_sim.main:build_app --factory --host 127.0.0.1 --port 8088

Environment (all optional):
  KARNA_SIM_SEED (7) · KARNA_SIM_TIME_SCALE (1.0) · KARNA_SIM_INTERVAL_S (5) · KARNA_SIM_FLOW_RATE (20 flows/s)
  KARNA_SIM_TRANSPORT (auto|mqtt|http|inproc|record) · KARNA_SIM_INGEST_URL (http://127.0.0.1:8003)
  KARNA_SIM_STORE_URL (http://127.0.0.1:8016) · KARNA_SIM_AREAS (comma list of SLDC codes; default all)
  KARNA_SIM_PACKS (comma list; default national_replay,grid_fleet,ids_replay) · KARNA_SIM_AUTOSTART (1)

Scenario control and reset need `scenario:run` (admin) and the demo flag (`KARNA_DEMO_ACCOUNTS_ENABLED`); both are
audited. Ground truth is published on `sim.truth.<scenario>`.
"""
from __future__ import annotations

import asyncio
import os
import time
from contextlib import asynccontextmanager
from typing import Any

import structlog
from fastapi import Body, Depends, HTTPException, Query as Q

from karna_common.service_auth import require_service
from pydantic import Field

from karna_common.app import create_app
from karna_common.audit import AuditLog
from karna_common.auth import Principal, require
from karna_common.bus import Bus
from karna_common.oltp import Oltp
from karna_common.settings import get_settings
from karna_contracts.common import Strict

from .engine import DEFAULT_PACKS, Engine
from .fleet import load_live_fleet
from .io import HttpTransport, KeyRing, MqttTransport, RecordTransport, StorePoster
from .lake import SimLake
from .scenarios import ScenarioError, describe
from .signals import SimClock

log = structlog.get_logger("simulator")


def env(name: str, default: str) -> str:
    return os.environ.get(f"KARNA_SIM_{name}", default)


class StartRequest(Strict):
    seed: int | None = None
    time_scale: float | None = Field(default=None, gt=0, le=600)


class ScaleRequest(Strict):
    time_scale: float = Field(gt=0, le=600)


def make_engine(*, lake: SimLake | None = None, transport: Any = None, keyring: KeyRing | None = None, bus: Any = None,
                clock: SimClock | None = None, oltp: Oltp | None = None, store: StorePoster | None = None,
                areas: list[str] | None = None, seed: int | None = None) -> Engine:
    s = get_settings()
    lake = lake or SimLake()
    interval = int(env("INTERVAL_S", "5"))
    areas = areas if areas is not None else [a for a in env("AREAS", "").split(",") if a]
    fleet = load_live_fleet(lake, areas or None, interval_s=interval)
    ingest_url = env("INGEST_URL", "http://127.0.0.1:8003")
    key_refresh = None
    isolated_fetch = None
    if transport is None:
        mode = env("TRANSPORT", "auto")
        if mode in ("auto", "mqtt"):
            mq = MqttTransport(s.root, s.keys_dir)
            if mode == "mqtt" or mq.usable():
                transport = mq
        if transport is None and mode == "record":
            transport = RecordTransport(keep=10_000)
        if transport is None:
            transport = HttpTransport(ingest_url)
    if keyring is None:
        keyring = KeyRing()
        try:
            keyring.enrol_http(ingest_url, [d.device_id for d in fleet.devices])
        except Exception as e:
            log.warning("enrol_failed", error=str(e), hint="start ingest first; telemetry is not sent unsigned")
        key_refresh = lambda: keyring.refresh_http(ingest_url) if keyring.keys else \
            keyring.enrol_http(ingest_url, [d.device_id for d in fleet.devices])

        def isolated_fetch() -> set[str]:
            import httpx
            from karna_common.service_auth import service_headers
            r = httpx.get(f"{ingest_url}/ingest/internal/quarantined", headers=service_headers("simulator", "ingest"),
                          timeout=5)
            out = set(r.json()["device_ids"]) if r.status_code == 200 else set()
            try:   # operator isolations L1-L4 (incidents), including devices that are not on the live path
                r2 = httpx.get(f"{env('INCIDENTS_URL', 'http://127.0.0.1:8005')}/internal/isolation/active",
                               headers=service_headers("simulator", "incidents"), timeout=5)
                if r2.status_code == 200:
                    out |= set(r2.json()["devices"])
            except Exception:
                pass
            return out
    oltp = oltp or Oltp()
    bus = bus if bus is not None else Bus(oltp, "simulator")
    eng = Engine(lake=lake, fleet=fleet, keyring=keyring, transport=transport, bus=bus,
                 clock=clock or SimClock(float(env("TIME_SCALE", "1.0"))), seed=seed if seed is not None else
                 int(env("SEED", "7")), interval_s=interval,
                 packs=tuple(p for p in env("PACKS", ",".join(DEFAULT_PACKS)).split(",") if p),
                 store=store or StorePoster(env("STORE_URL", "http://127.0.0.1:8016")),
                 flow_rate_per_s=float(env("FLOW_RATE", "20")), key_refresh=key_refresh,
                 tx=oltp.tx if isinstance(bus, Bus) else None)
    if isolated_fetch is not None:
        cache: dict[str, Any] = {"t": 0.0, "v": set()}

        def isolated() -> set[str]:
            if time.time() - cache["t"] > 5:
                try:
                    cache["v"] = isolated_fetch()
                except Exception:
                    pass
                cache["t"] = time.time()
            return cache["v"]
        eng.scenarios.isolated = isolated
    eng.services["ingest_url"] = ingest_url
    return eng


def build_app(engine: Engine | None = None, *, autostart: bool | None = None, oltp: Oltp | None = None) -> Any:
    s = get_settings()
    oltp = oltp or Oltp()
    audit = AuditLog(oltp, "simulator")
    state: dict[str, Any] = {"engine": engine, "task": None}
    run_loop = autostart if autostart is not None else env("AUTOSTART", "1") == "1"

    @asynccontextmanager
    async def lifespan(app):
        tasks = []
        if state["engine"] is None:
            state["engine"] = await asyncio.to_thread(make_engine, oltp=oltp)
        eng: Engine = state["engine"]
        eng.scenarios.load()
        if isinstance(eng.bus, Bus):
            tasks.append(asyncio.create_task(eng.bus.relay_forever()))
        if run_loop:
            tasks.append(asyncio.create_task(eng.run_forever()))
        yield
        eng.stop()
        for t in tasks:
            t.cancel()
        try:
            eng.transport.close()
        except Exception:
            pass

    app = create_app("simulator", lifespan=lifespan,
                     ready_checks={"engine": lambda: state["engine"] is not None})

    def E() -> Engine:
        if state["engine"] is None:
            raise HTTPException(503, detail="engine_starting")
        return state["engine"]

    def demo_only(p: Principal) -> None:
        if not s.demo_accounts_enabled or s.is_prod:
            raise HTTPException(403, detail="demo_flag_off")

    @app.get("/scenarios")
    def scenarios(p: Principal = Depends(require("scenario:run"))) -> list[dict[str, Any]]:
        eng = E()
        if not eng.scenarios.specs:
            eng.scenarios.load()
        return [describe(sc) for sc in eng.scenarios.specs.values()]

    @app.get("/scenario/status")
    def status(p: Principal = Depends(require("scenario:run"))) -> dict[str, Any]:
        eng = E()
        return {"engine": eng.status(), "runs": eng.scenarios.status(), "history": eng.scenarios.history[-20:],
                "state_hash": eng.scenarios.state_hash()}

    @app.post("/scenario/{name}/start")
    def start(name: str, body: StartRequest | None = None,
              p: Principal = Depends(require("scenario:run"))) -> dict[str, Any]:
        demo_only(p)
        eng = E()
        body = body or StartRequest()
        try:
            if body.time_scale:
                eng.clock.set_scale(body.time_scale)
            run = eng.scenarios.start(name, seed=body.seed)
        except ScenarioError as e:
            audit.append(p.username, "scenario.start", target=name, outcome="rejected", detail={"error": str(e)})
            raise HTTPException(409 if "already" in str(e) else 404 if "unknown" in str(e) else 422,
                                detail=str(e)) from None
        audit.append(p.username, "scenario.start", target=name,
                     detail={"seed": body.seed if body.seed is not None else run.sc.seed, "targets": run.targets})
        return {"scenario": name, "status": run.status, "targets": run.targets}

    @app.post("/scenario/{name}/stop")
    def stop(name: str, p: Principal = Depends(require("scenario:run"))) -> dict[str, Any]:
        demo_only(p)
        ok = E().scenarios.stop(name)
        if not ok:
            raise HTTPException(404, detail="not_running")
        audit.append(p.username, "scenario.stop", target=name)
        return {"scenario": name, "status": "stopped"}

    @app.post("/reset")
    def reset(p: Principal = Depends(require("scenario:run"))) -> dict[str, Any]:
        demo_only(p)
        eng = E()
        before = eng.scenarios.state_hash()
        out = eng.scenarios.reset()
        ing = None
        try:
            import httpx
            from karna_common.service_auth import service_headers
            r = httpx.post(f"{eng.services.get('ingest_url', 'http://127.0.0.1:8003')}/ingest/internal/reset",
                           headers=service_headers("simulator", "ingest"), timeout=10)
            ing = r.json() if r.status_code == 200 else {"status": r.status_code}
        except Exception as e:
            ing = {"error": type(e).__name__}
        out |= {"state_hash_before": before, "ingest": ing}
        audit.append(p.username, "simulator.reset", detail=out)
        return out

    @app.post("/sim/time-scale")
    def time_scale(body: ScaleRequest, p: Principal = Depends(require("scenario:run"))) -> dict[str, Any]:
        demo_only(p)
        E().clock.set_scale(body.time_scale)
        audit.append(p.username, "simulator.time_scale", detail={"time_scale": body.time_scale})
        return {"time_scale": body.time_scale}

    @app.get("/sim/truth")
    def truth(scenario: str, p: Principal = Depends(require("scenario:run"))) -> list[dict[str, Any]]:
        run = E().scenarios.runs.get(scenario)
        if run is None:
            raise HTTPException(404, detail="no_run")
        return run.truths[-2000:]

    # ---------------- Red/Blue/Judge (judge service only; digital twin, never production equipment)
    def _judge_only(caller: str) -> None:
        if caller != "judge":
            raise HTTPException(403, detail="caller_not_allowed")

    @app.post("/internal/judge/start")
    def judge_start(body: dict[str, Any] = Body(...), caller: str = Depends(require_service("simulator"))) -> dict[str, Any]:
        """Red: (re)play a scenario with a seed. A new seed re-picks the targets on the real fleet (mutation)."""
        _judge_only(caller)
        eng = E()
        name = str(body.get("scenario", ""))
        if name in eng.scenarios.runs and eng.scenarios.runs[name].status == "running":
            eng.scenarios.stop(name)
        try:
            run = eng.scenarios.start(name, seed=body.get("seed"))
        except ScenarioError as e:
            raise HTTPException(404 if "unknown" in str(e) else 422, detail=str(e)) from None
        audit.append("svc:judge", "scenario.start", target=name, detail={"seed": body.get("seed"), "targets": run.targets})
        return {"scenario": name, "start": run.start_t, "targets": run.targets,
                "duration_s": run.sc.duration_s, "expected": run.sc.expected}

    @app.get("/internal/judge/truth")
    def judge_truth(scenario: str, caller: str = Depends(require_service("simulator"))) -> dict[str, Any]:
        _judge_only(caller)
        run = E().scenarios.runs.get(scenario)
        if run is None:
            raise HTTPException(404, detail="no_run")
        return {"status": run.status, "start": run.start_t, "targets": run.targets, "truths": run.truths[-5000:],
                "steps": [{"id": s.step.id, "done": s.done, "started": s.started} for s in run.states]}

    def _hits(sr: Any) -> list[dict[str, Any]]:
        """Where the attack has reached, in order: per device the first hit, frames sent and refused by isolation."""
        out: dict[str, dict[str, Any]] = {}
        for t in sr.truths:
            d = t.get("device_id")
            if not d:
                continue
            h = out.setdefault(d, {"device_id": d, "first": t.get("ts"), "step": t.get("step"), "sent": 0, "refused": 0})
            h["refused" if (t.get("extra") or {}).get("blocked") else "sent"] += 1
        return list(out.values())   # insertion order = order first reached

    # ---------------- attack console runner (the Launch button): runs the real command and keeps its output
    console: dict[str, Any] = {"runs": {}}

    @app.post("/console/run")
    def console_run(body: dict[str, Any] = Body(...), p: Principal = Depends(require("attack:launch"))) -> dict[str, Any]:
        """Run `karna.py attack run <scenario>` as a child process; the page polls its output. One run at a time."""
        import re as _re
        import subprocess
        import sys
        import threading
        import uuid as _uuid
        demo_only(p)
        sc = str(body.get("scenario", "")).upper()
        if not _re.fullmatch(r"[A-Z]\d{1,2}", sc):
            raise HTTPException(422, detail="bad_scenario")
        if any(r["proc"].poll() is None for r in console["runs"].values()):
            raise HTTPException(409, detail="an attack is already running")
        cmd = [sys.executable, "-u", "-m", "karna_sim.attack_cli", sc, "--actor", p.username]
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, encoding="utf-8",
                                errors="replace", env={**os.environ, "PYTHONIOENCODING": "utf-8"},
                                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        rid = _uuid.uuid4().hex[:12]
        run = {"id": rid, "scenario": sc, "by": p.username, "started": time.time(), "proc": proc, "lines": [],
               "shown_cmd": f"karna.py attack run {sc} --actor {p.username}"}
        console["runs"] = {rid: run}

        def pump() -> None:
            assert proc.stdout is not None
            for line in proc.stdout:
                run["lines"].append(line.rstrip("\n"))
            run["exit"] = proc.wait()
        threading.Thread(target=pump, daemon=True).start()
        audit.append(p.username, "attack.console.launch", target=sc, detail={"run": rid, "cmd": run["shown_cmd"]})
        return {"run_id": rid, "scenario": sc, "command": run["shown_cmd"]}

    @app.get("/console/latest")
    def console_latest(after: int = 0, p: Principal = Depends(require("attack:launch"))) -> dict[str, Any]:
        """Output of the current (or last) console run from line `after`."""
        run = next(iter(console["runs"].values()), None)
        if run is None:
            return {"run_id": None, "lines": [], "next": 0, "running": False}
        lines = run["lines"]
        sr = E().scenarios.runs.get(run["scenario"])
        return {"run_id": run["id"], "scenario": run["scenario"], "command": run["shown_cmd"], "by": run["by"],
                "started": run["started"], "lines": lines[after:after + 500], "next": min(len(lines), after + 500),
                "running": run["proc"].poll() is None, "exit": run.get("exit"),
                "targets": sr.targets if sr else {}, "scenario_status": sr.status if sr else None,
                "steps": [{"id": st.step.id, "at_s": st.step.at_s, "started": st.started, "done": st.done,
                           "techniques": st.step.techniques,
                           "devices": sorted({t["device_id"] for t in sr.truths if t.get("step") == st.step.id and t.get("device_id")})}
                          for st in sr.states] if sr else [],
                "hits": _hits(sr) if sr else [],
                "telemetry": {d: [[ts, m] for ts, m in buf] for d, buf in E().watched.items()}}

    @app.get("/console/preview")
    def console_preview(scenario: str = Q(..., pattern=r"^[A-Z]\d{1,2}$"), p: Principal = Depends(require("attack:launch"))) -> dict[str, Any]:
        """Before launch: the live devices this scenario will attack, and their current readings (healthy baseline)."""
        eng = E()
        try:
            targets = eng.scenarios.preview(scenario)
        except ScenarioError as e:
            raise HTTPException(404, detail=str(e)) from None
        ids = [d for v in targets.values() for d in v][:12]
        if set(ids) - set(eng.watched):
            eng.watch(ids)
        return {"scenario": scenario, "targets": targets,
                "telemetry": {d: [[ts, m] for ts, m in eng.watched.get(d, [])] for d in ids}}

    @app.post("/console/stop")
    def console_stop(p: Principal = Depends(require("attack:launch"))) -> dict[str, Any]:
        demo_only(p)
        run = next(iter(console["runs"].values()), None)
        if run is None or run["proc"].poll() is not None:
            raise HTTPException(404, detail="not_running")
        run["proc"].terminate()
        E().scenarios.stop(run["scenario"])
        audit.append(p.username, "attack.console.stop", target=run["scenario"], detail={"run": run["id"]})
        return {"stopped": run["id"]}

    # ---------------- attack console (the `karna.py attack run` command; demo only, real fleet targets)
    def _redteam_only(caller: str) -> None:
        if caller != "redteam":
            raise HTTPException(403, detail="caller_not_allowed")
        if not s.demo_accounts_enabled or s.is_prod:
            raise HTTPException(403, detail="demo_flag_off")

    @app.post("/internal/redteam/start")
    def redteam_start(body: dict[str, Any] = Body(...), caller: str = Depends(require_service("simulator"))) -> dict[str, Any]:
        """Start a scenario for the attack console; the person who pressed Launch is recorded in the audit log."""
        _redteam_only(caller)
        eng = E()
        name, actor = str(body.get("scenario", "")), str(body.get("actor", "redteam"))[:64]
        if name in eng.scenarios.runs and eng.scenarios.runs[name].status == "running":
            eng.scenarios.stop(name)
        try:
            run = eng.scenarios.start(name, seed=body.get("seed"))
        except ScenarioError as e:
            raise HTTPException(404 if "unknown" in str(e) else 422, detail=str(e)) from None
        audit.append(actor, "scenario.start", target=name, detail={"via": "attack console", "targets": run.targets})
        eng.watch([d for ids in run.targets.values() for d in ids][:12])
        techs = sorted({t for st in run.states for t in st.step.techniques})
        try:
            names = {r["technique_id"]: r["name"] for r in eng.lake.rows(
                "SELECT technique_id, name FROM cyber__attack_ics_technique WHERE technique_id IN (SELECT unnest(?))",
                [techs])} if techs else {}
        except Exception:   # names are cosmetic; the console still runs without them
            names = {}
        info = {d: eng.lookup(d) for ids in run.targets.values() for d in ids}
        return {"scenario": name, "title": run.sc.title, "story": run.sc.spec.get("story"), "start": run.start_t,
                "targets": run.targets, "target_info": info, "technique_names": names, "duration_s": run.sc.duration_s,
                "steps": [{"id": st.step.id, "at_s": st.step.at_s, "action": st.step.action,
                           "techniques": st.step.techniques, "params": {k: v for k, v in st.step.params.items()
                                                                         if isinstance(v, (str, int, float))}}
                          for st in run.states]}

    @app.get("/internal/redteam/progress")
    def redteam_progress(scenario: str, after: int = 0, caller: str = Depends(require_service("simulator"))) -> dict[str, Any]:
        _redteam_only(caller)
        eng = E()
        run = eng.scenarios.runs.get(scenario)
        if run is None:
            raise HTTPException(404, detail="no_run")
        return {"status": run.status, "elapsed_s": round(eng.clock.now() - run.start_t, 1),
                "truths": run.truths[after:after + 400], "next": min(len(run.truths), after + 400),
                "steps": [{"id": st.step.id, "started": st.started, "done": st.done} for st in run.states],
                "errors": run.log[-3:]}

    @app.post("/internal/judge/twin")
    def judge_twin(body: dict[str, Any] = Body(...), caller: str = Depends(require_service("simulator"))) -> dict[str, Any]:
        """Blue: isolate devices in the digital twin only (attack steps against them are recorded as contained)."""
        _judge_only(caller)
        sm = E().scenarios
        if body.get("clear"):
            sm.twin_isolated.clear()
        sm.twin_isolated |= {str(d) for d in body.get("isolate", [])}
        audit.append("svc:judge", "twin.isolate", detail={"twin_isolated": len(sm.twin_isolated), "clear": bool(body.get("clear"))})
        return {"twin_isolated": sorted(sm.twin_isolated)}

    @app.get("/sim/coverage")
    def coverage(p: Principal = Depends(require("security:read"))) -> list[dict[str, Any]]:
        ids = E().packs.get("ids_replay")
        return ids.coverage() if ids else []

    return app
