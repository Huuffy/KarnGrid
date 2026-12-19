"""assets service (port 8002): hierarchy with RAG rollup, substations, frequency pulse/history.

Run: .venv/Scripts/python -m uvicorn assets.main:build_app --factory --host 127.0.0.1 --port 8002
Every read goes through the scoped LakeReader; out-of-scope objects are 404, never 403.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from functools import lru_cache
from typing import Any
from zoneinfo import ZoneInfo

import httpx
from fastapi import Depends, HTTPException, Query as Q, Request

from karna_common.app import create_app
from karna_common.auth import Principal, require
from karna_common.lake import LakeReader, Query
from karna_common.settings import load_toml
from karna_contracts import HierarchyNode, ScopeLevel

IST = ZoneInfo("Asia/Kolkata")


def build_app(lake: LakeReader | None = None, oltp: Any = None, alerts_url: str | None = None,
              sentinel_url: str | None = None, incidents_url: str | None = None) -> Any:
    lake = lake or LakeReader()
    alerts_url = alerts_url or "http://127.0.0.1:8004"
    app = create_app("assets", ready_checks={"lake": lambda: bool(lake.public("ref__nldc"))})
    band = load_toml("thresholds")["frequency"]

    @lru_cache(maxsize=1)
    def _ref() -> dict[str, Any]:
        nldc = lake.public("ref__nldc")[0]
        rldcs = lake.public("ref__rldc", Query(order_by="region"))
        sldcs = lake.public("ref__sldc", Query(order_by="code"))
        discoms = lake.public("ref__discom", Query(columns=["name", "sldc_code", "ownership"], order_by="name"))
        nat = HierarchyNode(id="NLDC", level="nldc", name=nldc["name"], code="IN", lat=nldc["lat"], lon=nldc["lon"])
        return {"nldc": nat, "rldcs": rldcs, "sldcs": sldcs, "discoms": discoms}

    def _counts(p: Principal) -> dict[str, dict[str, int]]:
        out: dict[str, dict[str, int]] = {}
        for view, key in (("grid__substations", "substations"), ("grid__essential_sites", "essential_sites"),
                          ("grid__plants", "plants")):
            for r in lake.sql_scoped(view, p.scope, "sldc_code, count(*) AS n", tail="GROUP BY sldc_code"):
                out.setdefault(r["sldc_code"], {})[key] = r["n"]
        return out

    @app.get("/hierarchy", response_model=HierarchyNode)
    def hierarchy(request: Request, p: Principal = Depends(require("hierarchy:read"))) -> HierarchyNode:
        """NLDC → RLDC → SLDC (→ DISCOM names), trimmed to the caller's scope. RAG comes from the alerts service
        rollup (called with the caller's own token, so it is scoped the same way); if alerts is unreachable,
        nodes are grey with the reason (no invented status)."""
        ref = _ref()
        counts = _counts(p)
        reason = "not evaluated: alerts service unavailable"
        roll: dict[str, Any] = {}
        try:
            r_ = httpx.get(f"{alerts_url}/rollup", headers={"Authorization": request.headers.get("authorization", "")},
                           timeout=6)
            if r_.status_code == 200:
                roll = r_.json()["nodes"]
        except httpx.HTTPError:
            pass

        def rag(node_id: str) -> dict[str, Any]:
            n = roll.get(node_id)
            if not n:
                return {"rag": "grey", "rag_reason": reason if not roll else "no live devices in this node"}
            return {"rag": n["rag"], "rag_reason": n["reason"]}

        def sldc_node(s: dict[str, Any]) -> HierarchyNode:
            kids = [HierarchyNode(id=f"DISCOM:{d['name']}", level="discom", name=d["name"],
                                  rag_reason="DISCOM-level rollup is shown in the AMI view (S24)")
                    for d in ref["discoms"] if d["sldc_code"] == s["code"]]
            return HierarchyNode(id=f"SLDC:{s['code']}", level="sldc", name=s["state_ut"], code=s["code"],
                                 lat=s["lat"], lon=s["lon"], counts=counts.get(s["code"], {}),
                                 children=kids, **rag(f"SLDC:{s['code']}"))

        def total(nodes: list[HierarchyNode]) -> dict[str, int]:
            t: dict[str, int] = {}
            for n in nodes:
                for k, v in n.counts.items():
                    t[k] = t.get(k, 0) + v
            return t

        children: list[HierarchyNode] = []
        for r in ref["rldcs"]:
            if not p.sees_region(r["region"]) and p.scope.region != r["region"]:
                continue
            ss = [sldc_node(s) for s in ref["sldcs"] if s["rldc"] == r["id"] and p.sees_area(s["code"], r["region"])]
            if not ss:
                continue
            children.append(HierarchyNode(id=f"RLDC:{r['region']}", level="rldc", name=r["name"], code=r["region"],
                                          lat=r["lat"], lon=r["lon"], counts=total(ss),
                                          children=ss, **rag(f"RLDC:{r['region']}")))
        # Island control areas (A&N, Lakshadweep) report to no RLDC: attach directly under NLDC.
        children += [sldc_node(s) for s in ref["sldcs"] if s["rldc"] is None and p.sees_area(s["code"], None)
                     and p.scope.level != ScopeLevel.region]
        root = ref["nldc"].model_copy(update={"children": children, "counts": total(children), **rag("NLDC"),
                                             "scope_root": {"national": "NLDC", "region": f"RLDC:{p.scope.code}",
                                                            "area": f"SLDC:{p.scope.code}"}[p.scope.level.value]})
        return root

    @app.get("/substations")
    def substations(bbox: str | None = Q(default=None, description="minLon,minLat,maxLon,maxLat"),
                    min_kv: float = Q(default=0, ge=0), limit: int = Q(default=2000, le=5000),
                    p: Principal = Depends(require("asset:read"))) -> dict[str, Any]:
        where, params = "coalesce(voltage_kv, 0) >= ?", [min_kv]
        if bbox:
            try:
                x0, y0, x1, y1 = (float(v) for v in bbox.split(","))
            except ValueError:
                raise HTTPException(422, detail="bbox") from None
            if x1 - x0 > 40 or y1 - y0 > 40:
                raise HTTPException(422, detail="bbox too large")
            where += " AND lon BETWEEN ? AND ? AND lat BETWEEN ? AND ?"
            params += [x0, x1, y0, y1]
        rows = lake.scoped("grid__substations", p.scope, Query(
            columns=["id", "name", "display_name", "lon", "lat", "voltage_kv", "voltage_band", "voltage_source", "owner", "owner_source", "sldc_code", "region"],
            where=where, params=params, order_by="voltage_kv DESC NULLS LAST, id", limit=limit))
        return {"type": "FeatureCollection", "provenance": "historical",
                "features": [{"type": "Feature", "id": r["id"], "geometry": {"type": "Point", "coordinates": [r["lon"], r["lat"]]},
                              "properties": {k: r[k] for k in r if k not in ("lon", "lat")} | {
                                  "voltage_inferred": r["voltage_source"] not in ("osm_tag", "cea_match")}} for r in rows]}

    @app.get("/substations/{sid}")
    def substation(sid: str, p: Principal = Depends(require("asset:read"))) -> dict[str, Any]:
        rows = lake.scoped("grid__substations", p.scope, Query(where="id = ?", params=[sid], limit=1))
        if not rows:
            raise HTTPException(404, detail="not_found")  # out of scope looks identical to missing
        return rows[0]

    @app.get("/frequency/pulse")
    def pulse(hours: float = Q(default=1, gt=0, le=6), p: Principal = Depends(require("telemetry:read"))) -> dict[str, Any]:
        """All-India 10 s frequency, replayed: the same IST time-of-day window from the latest recorded day,
        shifted onto today. Provenance is 'replayed' (never presented as live)."""
        latest = lake.sql_public("SELECT max(ts) AS m FROM ops__frequency_10s")[0]["m"].astimezone(IST)
        now = datetime.now(IST)
        src_end = latest.replace(hour=now.hour, minute=now.minute, second=now.second, microsecond=0)
        if src_end > latest:
            src_end -= timedelta(days=1)
        src_start = src_end - timedelta(hours=hours)
        rows = lake.sql_public("SELECT ts, hz FROM ops__frequency_10s WHERE ts > ? AND ts <= ? ORDER BY ts",
                               [src_start, src_end])
        shift = now.replace(microsecond=0) - src_end
        return {"provenance": "replayed", "source_day": src_end.date().isoformat(),
                "band": [band["iegc_low_hz"], band["iegc_high_hz"]],
                "points": [[(r["ts"].astimezone(IST) + shift).isoformat(), round(float(r["hz"]), 3)] for r in rows]}

    @app.get("/frequency/daily")
    def daily(days: int = Q(default=365, ge=1, le=2000), p: Principal = Depends(require("telemetry:read"))) -> dict[str, Any]:
        rows = lake.sql_public(
            "SELECT date, avg_hz, coalesce(pct_49p90_to_50p05, derived_pct_in_iegc_band) AS pct_in_band, fvi, "
            "sd_hz, max_inst_hz, min_inst_hz, hours_outside_49_9_50_05, source "
            "FROM ops__frequency_daily ORDER BY date DESC LIMIT ?", [days])
        return {"provenance": "historical", "source": "NLDC daily frequency profile PDFs", "rows": rows[::-1]}

    from karna_common.audit import AuditLog
    from karna_common.oltp import Oltp
    from karna_common.settings import get_settings
    from karna_security.fieldcrypto import FieldCrypto

    from .domains import register as register_domains
    from .more import register
    register(app, lake, AuditLog(oltp or Oltp(), "assets"), FieldCrypto.from_dir(get_settings().keys_dir))
    register_domains(app, lake, alerts_url, sentinel_url or "http://127.0.0.1:8017")
    from .register import register as register_register
    register_register(app, lake, AuditLog(oltp or Oltp(), "assets"), incidents_url)
    from .links import register as register_links
    register_links(app, lake)
    from .hier import register as register_hier
    register_hier(app, lake, alerts_url, _ref)
    from .hier import register_history
    register_history(app, lake)
    return app
