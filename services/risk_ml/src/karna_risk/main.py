"""risk-ml service (port 8008): risk scores, explanations, what-if/apply, recommendations, attack paths, blast radius,
forecasts, two-stage LP diversion, event memory (M34/M35) and the AI views.

Run: .venv/Scripts/python -m uvicorn karna_risk.main:build_app --factory --host 127.0.0.1 --port 8008
"""
from __future__ import annotations

import asyncio
import json
import math
import threading
import time
import uuid
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import numpy as np
import structlog
from fastapi import Body, Depends, HTTPException, Query as Q

from karna_common.app import create_app
from karna_common.audit import AuditLog
from karna_common.auth import Principal, require
from karna_common.bus import Bus
from karna_common.lake import LakeReader
from karna_common.oltp import Oltp
from karna_common.settings import ROOT, load_toml
from karna_contracts import ScopeLevel
from karna_contracts.common import Strict

from . import planning
from .model import CROWN, FIXES, RiskModel, attack_paths, attack_paths_corridor, build_nx, chokepoints

log = structlog.get_logger("risk_ml")
DDL = """
CREATE TABLE IF NOT EXISTS rk_applied_fix (fix_id TEXT PRIMARY KEY, device_id TEXT, fixes TEXT, actor TEXT, ts REAL,
  risk_removed REAL, note TEXT);
CREATE TABLE IF NOT EXISTS rk_diversion (plan_id TEXT PRIMARY KEY, created_at REAL, created_by TEXT, shocks TEXT, plan TEXT,
  state TEXT, approved_by TEXT, approved_at REAL);
"""


class WhatIf(Strict):
    device_ids: list[str]
    fixes: list[str]


class Apply(Strict):
    fixes: list[str]
    note: str | None = None


class DiversionReq(Strict):
    shocks_mw: dict[str, float]      # SLDC code -> extra demand (MW) or lost generation (positive = shortfall)
    reserve_pct: float | None = None


class MatchReq(Strict):
    trip: dict[str, Any]
    k: int = 5


def _ml(name: str) -> tuple[Any, str]:
    try:
        from karna_ml.serve import load
        return load(name), "loaded"
    except Exception as e:
        return None, f"not loaded: {type(e).__name__}: {str(e)[:120]}"


def build_app(oltp: Oltp | None = None, lake: LakeReader | None = None, bus: Any = None, model: RiskModel | None = None,
              meta: dict[str, Any] | None = None, run_background: bool = True, load_models: bool = True) -> Any:
    oltp = oltp or Oltp()
    lake = lake or LakeReader()
    if model is None:
        from .loader import load
        fleet, graph, meta = load(lake)
        model = RiskModel(fleet, graph)
    meta = meta or {}
    f = model.f
    bus = bus or Bus(oltp, "risk_ml")
    audit = AuditLog(oltp, "risk_ml")
    oltp.migrate(DDL)
    cfg = load_toml("risk")
    lock = threading.RLock()
    state: dict[str, Any] = {"G": None, "chokepoints_at": None, "dirty": False, "last_rag": {}}
    models: dict[str, tuple[Any, str]] = {}
    for name in ("M34", "M35", "M15", "M17", "M33") if load_models else ():
        models[name] = _ml(name)
    if models.get("M17", (None,))[0] is not None:
        model.m17 = lambda m, L: models["M17"][0].predict_proba_fleet(m) if hasattr(models["M17"][0], "predict_proba_fleet") else L

    def graph() -> Any:
        if state["G"] is None:
            with lock:
                if state["G"] is None:
                    state["G"] = build_nx(f, model.g, model.edge_p())
                    state["rev"] = state["G"].reverse(copy=False)
                    state["from_src"] = {}       # Dijkstra distances per attack source, valid for this graph
                    state["paths_cache"] = {}
        return state["G"]

    def warm_paths() -> None:
        """Build the attack graph and the Dijkstra distances from the national attack sources (internet and the
        first vendor VPNs), so the first /paths call only runs the per-target part."""
        t = time.time()
        G = graph()
        srcs = ["INTERNET"] + [f.ids[i] for i in np.where(f.cls == "vendor_vpn")[0]][:3]
        idx = [i for i in np.where(np.isin(f.cls, list(CROWN)))[0]]
        idx.sort(key=lambda i: -model.cur["score"][i])
        targets = [f.ids[i] for i in idx[:8]]
        with lock:
            ps = attack_paths_corridor(G, targets, srcs, 3, cfg["paths"]["corridor_slack"], state["from_src"], state["rev"])
        state["paths_cache"][("national", "IN", tuple(targets), 3)] = (time.time(), ps)   # the national default view
        log.info("paths_warm", s=round(time.time() - t, 1), paths=len(ps))

    def compute_chokepoints() -> None:
        """Sampled betweenness takes ~100 s on the full fleet and holds the GIL, so the result is cached on disk
        keyed by a hash of the attack graph and recomputed only when the topology changes."""
        import hashlib
        t = time.time()
        key = hashlib.sha256(np.ascontiguousarray(model.g.src).tobytes() + np.ascontiguousarray(model.g.dst).tobytes()
                             + np.ascontiguousarray(model.g.p).tobytes()).hexdigest()[:16]
        cache = ROOT / "store" / "risk" / f"chokepoints_{key}.json"
        if cache.exists():
            cp = {int(k): v for k, v in json.loads(cache.read_text(encoding="utf-8")).items()}
        else:
            cp = chokepoints(graph(), f)
            cache.parent.mkdir(parents=True, exist_ok=True)
            cache.write_text(json.dumps(cp), encoding="utf-8")
        with lock:
            model.set_chokepoints(cp)
            state["chokepoints_at"] = time.time()
        log.info("chokepoints", n=len(cp), s=round(time.time() - t, 1))

    # ---------- events ----------
    async def on_cyber_alert(env) -> None:
        d = env.data
        i = f.idx.get(d.get("device_id") or "")
        if i is not None and d.get("confidence"):
            model.live_evidence[i] = max(model.live_evidence[i], float(d["confidence"]))
            state["dirty"] = True

    async def on_cyber_resolved(env) -> None:
        d = env.data
        i = f.idx.get(d.get("device_id") or "")
        if i is not None and d.get("state") == "resolved":
            model.live_evidence[i] = 0.0
            state["dirty"] = True

    def publish_changes() -> int:
        n = 0
        last = state["last_rag"]
        for i in np.where(model.cur["score"] >= 10)[0].tolist() + list(last):
            i = int(i)
            rag = model.rag(i)
            if last.get(i, "green") != rag:   # baseline green: only amber/red (and recoveries) are announced
                last[i] = rag
                bus.publish("risk.updated", {"entity_type": "device", "entity_id": f.ids[i], "device_id": f.ids[i],
                                             "score": round(float(model.cur["score"][i]), 2), "likelihood": round(float(model.cur["L"][i]), 4),
                                             "impact": round(float(model.cur["I"][i]), 4), "rag": rag},
                            region=str(f.region[i]), sldc_code=str(f.sldc[i]))
                n += 1
        return n

    @asynccontextmanager
    async def lifespan(app):
        tasks = []
        if run_background:
            await bus.subscribe("cyber.alert.opened", "risk-cyber-opened", on_cyber_alert)
            await bus.subscribe("cyber.alert.updated", "risk-cyber-updated", on_cyber_resolved)
            threading.Thread(target=compute_chokepoints, daemon=True).start()
            threading.Thread(target=warm_paths, daemon=True).start()   # attack graph + source distances before the first /paths

            async def tick():
                k = 0
                while True:
                    if state["dirty"]:
                        with lock:
                            model.recompute()
                        state["dirty"] = False
                        publish_changes()
                    k += 1
                    if k % 60 == 0:  # full recompute every 5 min
                        with lock:
                            model.recompute()
                        publish_changes()
                    await asyncio.sleep(5)
            tasks = [asyncio.create_task(tick()), asyncio.create_task(bus.relay_forever())]
        yield
        for t in tasks:
            t.cancel()

    app = create_app("risk_ml", lifespan=lifespan, ready_checks={"model": lambda: model.n > 0})
    app.state.model, app.state.bus = model, bus

    # ---------- scope helpers ----------
    def mask(p: Principal) -> np.ndarray:
        if p.scope.level == ScopeLevel.national:
            return np.ones(model.n, bool)
        if p.scope.level == ScopeLevel.region:
            return f.region == p.scope.code
        return f.sldc == p.scope.code

    def dev_idx(device_id: str, p: Principal) -> int:
        i = f.idx.get(device_id)
        if i is None or not mask(p)[i]:
            raise HTTPException(404, detail="not_found")
        return i

    def row(i: int) -> dict[str, Any]:
        return {"device_id": f.ids[i], "class": str(f.cls[i]), "sldc_code": str(f.sldc[i]), "region": str(f.region[i]),
                "site_id": str(f.site[i]), "score": round(float(model.cur["score"][i]), 1), "rag": model.rag(i),
                "likelihood": round(float(model.cur["L"][i]), 4), "impact": round(float(model.cur["I"][i]), 4),
                "chokepoint": round(float(model.chokepoint[i]), 3), "kev": bool(f.kev[i]), "internet_exposed": bool(f.exposed[i])}

    # ---------- scores ----------
    @app.get("/risk/top")
    def top(limit: int = Q(25, le=500), cls: str | None = Q(None, alias="class"),
            sldc_code: str | None = None, region: str | None = None,
            p: Principal = Depends(require("risk:read"))) -> dict[str, Any]:
        m = mask(p)
        if cls:
            m = m & (f.cls == cls)
        if sldc_code:
            m = m & (f.sldc == sldc_code)
        if region:
            m = m & (f.region == region)
        idx = np.where(m)[0]
        order = idx[np.argsort(-model.cur["score"][idx])][:limit]
        return {"items": [row(int(i)) for i in order], "provenance": "simulated",
                "method": model.explain(int(order[0]))["method"] if len(order) else None,
                "chokepoints_computed_at": state["chokepoints_at"]}

    @app.get("/risk/summary")
    def summary(p: Principal = Depends(require("risk:read"))) -> dict[str, Any]:
        m = mask(p)
        s = model.cur["score"][m]
        rags = [model.rag(int(i)) for i in np.where(m)[0] if model.cur["score"][i] >= model.cfg["score"]["green_below"] or f.kev[i]]
        by_area: dict[str, float] = {}
        for i in np.where(m)[0]:
            a = str(f.sldc[i])
            by_area[a] = max(by_area.get(a, 0), float(model.cur["score"][i]))
        return {"devices": int(m.sum()), "mean": round(float(s.mean()), 2) if len(s) else 0,
                "p90": round(float(np.percentile(s, 90)), 1) if len(s) else 0,
                "red": rags.count("red"), "amber": rags.count("amber"),
                "max_by_area": dict(sorted(by_area.items(), key=lambda x: -x[1])[:40]),
                "kev_devices": int(f.kev[m].sum()), "exposed_devices": int(f.exposed[m].sum())}

    @app.get("/risk/models")
    def models_view(p: Principal = Depends(require("risk:read"))) -> dict[str, Any]:
        reg_p = ROOT / "ml" / "artefacts" / "registry.json"
        reg = json.loads(reg_p.read_text(encoding="utf-8")) if reg_p.exists() else {"models": {}}
        cards = {c.stem: str(c.relative_to(ROOT)) for c in (ROOT / "docs" / "model_cards").glob("*.md")} \
            if (ROOT / "docs" / "model_cards").exists() else {}
        out = []
        for name, e in reg.get("models", {}).items():
            out.append({"name": name, "title": e.get("title"), "status": e.get("status"), "version": e.get("version"),
                        "gate_pass": e.get("gate_pass"), "gates": e.get("gates", []), "provenance": e.get("provenance"),
                        "datasets": e.get("datasets"), "card": cards.get(name),
                        "loaded_in_risk_ml": models.get(name, (None, "not requested"))[1]})
        return {"models": out, "risk_method": model.explain(0)["method"] if model.n else None}

    @app.get("/risk/temporal")
    def temporal(p: Principal = Depends(require("risk:read"))) -> dict[str, Any]:
        reg = models_view(p)["models"]
        st = {m["name"]: m for m in reg}
        return {"M30": st.get("M30", {"status": "not trained"}), "M10": st.get("M10", {"status": "not trained"}),
                "note": "M30 (stealthy-drift LSTM) vs M10 (Isolation Forest) per device; both train on simulator stealthy-drift data"}

    @app.get("/risk/lateral")
    def lateral(device_id: str | None = None, limit: int = Q(20, le=200),
                p: Principal = Depends(require("risk:read"))) -> dict[str, Any]:
        m = mask(p)
        inh = model.cur["L"] - model.cur["L_own"]
        idx = np.where(m)[0]
        footholds = idx[np.argsort(-model.cur["L_own"][idx])][:limit]
        out: dict[str, Any] = {"method": "noisy-OR spread",
                               "footholds": [row(int(i)) for i in footholds],
                               "most_inherited": [row(int(i)) | {"inherited": round(float(inh[i]), 4)}
                                                  for i in idx[np.argsort(-inh[idx])][:limit]],
                               "M31": models_view(p)["models"] and next((x for x in models_view(p)["models"] if x["name"] == "M31"),
                                                                       {"status": "not trained"})}
        if device_id:
            i = dev_idx(device_id, p)
            G = graph()
            nxt = []
            for v in G.successors(f.ids[i]) if f.ids[i] in G else []:
                j = f.idx.get(v)
                if j is not None:
                    nxt.append(row(j) | {"p_edge": round(G[f.ids[i]][v]["p"], 3),
                                         "expected_harm": round(G[f.ids[i]][v]["p"] * float(model.cur["I"][j]) * 100, 2)})
            out["next_targets_noisy_or"] = sorted(nxt, key=lambda x: -x["expected_harm"])[:limit]
        return out

    @app.get("/risk/response")
    def response(device_id: str, budget: int = Q(5, ge=1, le=20), p: Principal = Depends(require("risk:read"))) -> dict[str, Any]:
        """Breach response comparison on the same graph: greedy risk-per-cost vs quarantine playbook vs no action
        (M32 RL joins when trained). Expected loss = sum of scores in scope after the breach spreads (L=1 at the breach)."""
        i = dev_idx(device_id, p)
        m = mask(p)
        with lock:
            saved = model.live_evidence[i]
            model.live_evidence[i] = 1.0
            base = model.compute()

            def loss(fixes: dict[int, set[str]]) -> float:
                return round(float(model.compute(fixes)["score"][m].sum()), 1)
            none = round(float(base["score"][m].sum()), 1)
            neigh = [f.idx[v] for v in graph().successors(f.ids[i])] if f.ids[i] in graph() else []
            quarantine = {i: {"isolate"}} | {j: {"segment"} for j in neigh[:budget - 1]}
            cand = [i, *neigh]
            greedy: dict[int, set[str]] = {}
            for _ in range(budget):
                best, bestv = None, 0.0
                cur_loss = loss(greedy)
                for j in cand[:12]:
                    for fx in ("isolate", "segment", "rotate_creds"):
                        trial = {**greedy, j: greedy.get(j, set()) | {fx}}
                        v = (cur_loss - loss(trial)) / model.cfg["fix_cost"][fx]
                        if v > bestv:
                            best, bestv = (j, fx), v
                if not best:
                    break
                greedy[best[0]] = greedy.get(best[0], set()) | {best[1]}
            res = {"no_action": none, "quarantine_playbook": loss(quarantine), "greedy_risk_per_cost": loss(greedy)}
            model.live_evidence[i] = saved
        reg = {x["name"]: x for x in models_view(p)["models"]}
        return {"breach": f.ids[i], "expected_loss": res,
                "plans": {"quarantine_playbook": [{"device_id": f.ids[j], "fixes": sorted(fx)} for j, fx in quarantine.items()],
                          "greedy_risk_per_cost": [{"device_id": f.ids[j], "fixes": sorted(fx)} for j, fx in greedy.items()]},
                "M32": reg.get("M32", {"status": "not trained"}),
                "recommended": min(res, key=res.get), "note": "all actions require operator approval (no automatic actuation)"}

    @app.get("/risk/{device_id}/explain")
    def explain(device_id: str, p: Principal = Depends(require("risk:read"))) -> dict[str, Any]:
        return model.explain(dev_idx(device_id, p))

    @app.get("/risk/{device_id}/recommendations")
    def recommendations(device_id: str, p: Principal = Depends(require("risk:read"))) -> dict[str, Any]:
        dev_idx(device_id, p)
        with lock:
            recs = model.recommendations(device_id)
        cves = meta.get("dev_cves", {}).get(device_id, [])[:20]
        rem = []
        if cves:
            rem = lake.sql_public("SELECT cve, category, details, url FROM cyber__csaf_remediation WHERE cve IN "
                                  f"({','.join('?' * len(cves))}) LIMIT 20", cves)
        return {"device_id": device_id, "fixes": recs, "vendor_remediations": rem,
                "basis": "what-if re-score of the whole graph per fix; value = risk removed / cost (config/risk.toml)"}

    @app.post("/risk/what-if")
    def what_if(body: WhatIf, p: Principal = Depends(require("risk:read"))) -> dict[str, Any]:
        for d in body.device_ids:
            dev_idx(d, p)
        try:
            with lock:
                return model.what_if(body.device_ids, body.fixes, mask(p))
        except ValueError as e:
            raise HTTPException(422, detail=str(e)) from None

    @app.post("/risk/{device_id}/apply")
    def apply(device_id: str, body: Apply, p: Principal = Depends(require("risk:apply"))) -> dict[str, Any]:
        dev_idx(device_id, p)
        if set(body.fixes) - set(FIXES):
            raise HTTPException(422, detail="unknown fix")
        with lock:
            r = model.what_if([device_id], body.fixes, mask(p))
            model.apply(device_id, body.fixes)
            state["G"] = None
        fid = f"FX-{uuid.uuid4().hex[:10]}"
        oltp.con().execute("INSERT INTO rk_applied_fix VALUES (?,?,?,?,?,?,?)",
                           (fid, device_id, json.dumps(body.fixes), p.username, time.time(), r["risk_removed_total"], body.note))
        audit.append(p.username, "RISK_FIX_APPLIED", target=device_id, detail={"fixes": body.fixes, "risk_removed": r["risk_removed_total"]})
        publish_changes()
        return {"fix_id": fid, **r}

    @app.get("/risk/{device_id}")
    def get_risk(device_id: str, p: Principal = Depends(require("risk:read"))) -> dict[str, Any]:
        i = dev_idx(device_id, p)
        return row(i) | {"explain": model.explain(i), "applied_fixes": sorted(model.overrides.get(device_id, set()))}

    # ---------- attack paths & blast radius ----------
    @app.get("/paths")
    def paths(target: str | None = None, k: int = Q(3, le=5), limit: int = Q(10, le=50),
              p: Principal = Depends(require("risk:read"))) -> dict[str, Any]:
        m = mask(p)
        G = graph()
        if target:
            targets = [f.ids[dev_idx(target, p)]]
        else:
            idx = [i for i in np.where(m & np.isin(f.cls, list(CROWN)))[0]]
            idx.sort(key=lambda i: -model.cur["score"][i])
            targets = [f.ids[i] for i in idx[:8]]
        srcs = ["INTERNET"] + [f.ids[i] for i in np.where(m & (f.cls == "vendor_vpn"))[0]][:3]
        pc = cfg["paths"]
        key = (p.scope.level.value, p.scope.code, tuple(targets), k)
        hit = state["paths_cache"].get(key)
        if hit and time.time() - hit[0] < pc["cache_s"]:
            ps = hit[1]
        else:
            with lock:
                ps = attack_paths_corridor(G, targets, srcs, k, pc["corridor_slack"], state["from_src"], state["rev"])
            state["paths_cache"][key] = (time.time(), ps)
        ps = [dict(x, nodes=list(x["nodes"])) for x in ps]
        for pth in ps:  # scope: hide nodes outside the caller's scope (show as "external")
            pth["nodes"] = [n if n == "INTERNET" or (n in f.idx and m[f.idx[n]]) else "external" for n in pth["nodes"]]
        return {"paths": ps[:limit], "method": "k-shortest paths, edge weight = -log p_exploit (config/risk.toml [edge])"}

    @app.get("/blast-radius/{node_id}")
    def blast(node_id: str, horizon_h: float = Q(48, le=168), p: Principal = Depends(require("risk:read"))) -> dict[str, Any]:
        sub = node_id
        if node_id in f.idx:
            i = dev_idx(node_id, p)
            sub = str(f.site[i])
        from karna_contracts import Scope
        sites = lake.scoped("grid__essential_sites", p.scope, __import__("karna_common.lake", fromlist=["Query"]).Query(
            columns=["id", "name", "sector", "kind", "backup_hours", "beds", "lon", "lat"], where="feeder_substation_id = ?",
            params=[sub], limit=5000))
        timeline = sorted(({"t_hours": float(s["backup_hours"] or 0), "site_id": s["id"], "name": s["name"], "sector": s["sector"],
                            "kind": s["kind"], "beds": s["beds"]} for s in sites if (s["backup_hours"] or 0) <= horizon_h),
                          key=lambda x: x["t_hours"])
        mw = meta.get("sub_mw", {}).get(sub)
        return {"node": node_id, "substation": sub, "mw_lost_estimated": mw, "essential_sites": len(sites),
                "timeline": timeline, "lost_immediately": sum(1 for x in timeline if x["t_hours"] == 0),
                "method": "supply edges (nearest feeding substation) + backup hours (config/backup_hours.toml); MW = voltage-class proxy"}

    # ---------- forecast & diversion ----------
    @app.get("/forecast")
    def forecast(horizon: str = Q("48h"), p: Principal = Depends(require("risk:read"))) -> dict[str, Any]:
        if horizon != "48h":
            raise HTTPException(422, detail="horizon must be 48h")
        return planning.forecast_48h(lake, m15=models.get("M15", (None,))[0])

    @app.post("/diversion")
    def diversion(body: DiversionReq, p: Principal = Depends(require("risk:read"))) -> dict[str, Any]:
        base = planning.state_baseline(lake)
        corr = planning.corridors(lake)
        res = planning.divert(base, corr, body.shocks_mw, body.reserve_pct or cfg["diversion"]["reserve_pct"])
        if res.get("status") == "optimal":
            res["shed_plan"] = planning.shed_plan(lake, res["unserved_by_state"], cfg["diversion"]["protected_sectors"])
        pid = f"DV-{uuid.uuid4().hex[:10]}"
        oltp.con().execute("INSERT INTO rk_diversion VALUES (?,?,?,?,?,?,?,?)",
                           (pid, time.time(), p.username, json.dumps(body.shocks_mw), json.dumps(res, default=str), "proposed", None, None))
        return {"plan_id": pid, "baseline_source": "POSOCO daily EnergyMet (real), last 7 days, MW average", **res}

    @app.post("/diversion/{plan_id}/approve")
    def approve(plan_id: str, p: Principal = Depends(require("diversion:approve"))) -> dict[str, Any]:
        r = oltp.con().execute("SELECT * FROM rk_diversion WHERE plan_id=?", (plan_id,)).fetchone()
        if not r or r["state"] != "proposed":
            raise HTTPException(404, detail="not_found")
        plan = json.loads(r["plan"])
        importers = sorted({fl["to"] for fl in plan.get("flows", [])})
        for st in importers:
            bus.publish("task.requested", {"request_id": f"TR-{uuid.uuid4().hex[:10]}", "kind": "diversion", "plan_id": plan_id,
                                           "title": f"Execute approved diversion {plan_id} (import)", "sldc_code": st,
                                           "priority": "high", "asset_id": f"SLDC:{st}"}, sldc_code=st)
        oltp.con().execute("UPDATE rk_diversion SET state='approved', approved_by=?, approved_at=? WHERE plan_id=?",
                           (p.username, time.time(), plan_id))
        audit.append(p.username, "DIVERSION_APPROVED", target=plan_id, detail={"importers": importers})
        return {"plan_id": plan_id, "state": "approved", "tasks_for": importers}

    @app.get("/diversion/history")
    def diversion_history(p: Principal = Depends(require("risk:read"))) -> list[dict[str, Any]]:
        return [dict(r) | {"plan": json.loads(r["plan"])} for r in
                oltp.con().execute("SELECT * FROM rk_diversion ORDER BY created_at DESC LIMIT 50")]

    # ---------- event memory (18) ----------
    def m34() -> Any:
        mod, st = models.get("M34", (None, "not requested"))
        if mod is None:
            raise HTTPException(503, detail=f"M34 {st}")
        return mod

    @app.get("/precedents")
    def precedents(text: str = Q(min_length=3, max_length=500), k: int = Q(5, le=20),
                   p: Principal = Depends(require("risk:read"))) -> dict[str, Any]:
        return {"provenance": "historical (8,321 real Grid-India GD/GI events)", **m34().match({"details": text, "elements_tripped": text}, k=k)}

    @app.post("/precedents/match")
    def precedents_match(body: MatchReq, p: Principal = Depends(require("risk:read"))) -> dict[str, Any]:
        return m34().match(body.trip, k=body.k)

    @app.get("/recurrence")
    def recurrence(horizon: str = Q("30d", pattern="^(7d|30d)$"), top_n: int = Q(50, le=200),
                   p: Principal = Depends(require("risk:read"))) -> dict[str, Any]:
        df = m34().recurrence_scores(horizon=horizon, top=top_n * 3)
        rows = json.loads(df.to_json(orient="records", date_format="iso"))
        if p.scope.level != ScopeLevel.national:
            key = "region" if p.scope.level == ScopeLevel.region else "sldc_code"
            rows = [r for r in rows if r.get(key) in (p.scope.code, None) or r.get("region") == p.scope.code]
        return {"horizon": horizon, "items": rows[:top_n], "model": "M34 recurrence head"}

    @app.get("/memory/recurrence")
    def memory_recurrence(horizon: str = Q("30d", pattern="^(7d|30d)$"), top_n: int = Q(15, le=50),
                          p: Principal = Depends(require("risk:read"))) -> dict[str, Any]:
        """The substations M34 ranks most likely to trip again, with their names (scoped) and real trip counts."""
        from karna_common.lake import Query
        df = m34().recurrence_scores(horizon=horizon, top=400)
        rows = json.loads(df.to_json(orient="records", date_format="iso"))
        ids = [r["substation_id"] for r in rows]
        names = {s["id"]: s for s in lake.scoped("grid__substations", p.scope, Query(
            columns=["id", "name", "sldc_code", "voltage_kv", "owner"], where=f"id IN ({','.join('?' * len(ids))})",
            params=ids, limit=len(ids)))} if ids else {}
        out = []
        for r in rows:
            s = names.get(r["substation_id"])
            if s is None:            # out of scope (or not on the map): not shown
                continue
            out.append(r | {"name": s["name"], "sldc_code": s["sldc_code"], "owner": s["owner"]})
            if len(out) >= top_n:
                break
        return {"horizon": horizon, "items": out, "model": "M34 recurrence head (LightGBM, substation x window panel)"}

    @app.get("/campaign-match")
    def campaign(techniques: str = Q(description="comma-separated ATT&CK ids"), p: Principal = Depends(require("risk:read"))) -> dict[str, Any]:
        mod, st = models.get("M35", (None, "not requested"))
        if mod is None:
            raise HTTPException(503, detail=f"M35 {st}")
        return {"matches": mod.match([t.strip() for t in techniques.split(",") if t.strip()]), "model": "M35"}

    from . import memory as memory_mod
    memory_mod.register(app, lake)
    return app
