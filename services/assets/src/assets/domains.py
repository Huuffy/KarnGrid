"""Target domains: per-target asset register, real site layers and the 4-topic summary
(cyber attacks, vulnerabilities, system failures, issue resolution). Target maps come from config/domains.yaml."""
from __future__ import annotations

import time
from collections import defaultdict
from typing import Any

import httpx
from fastapi import Depends, FastAPI, HTTPException, Query as Q, Request

from karna_common.auth import Principal, require
from karna_common.lake import LakeReader, Query, domains_config

# Real failure history available per target (view, what it is). Targets without one show live failures only.
FAILURE_HISTORY = {
    "grid": ("ops__grid_events", "real Grid-India grid disturbances/incidents 2017-2026"),
    "water": ("water__battledim_leak_events", "BattLeDIM 2020 leak events (real benchmark network, replayed)"),
    "ami": ("meters__smart_meter_outages", "CEEW smart-meter outage runs (real Indian households)"),
}


def register(app: FastAPI, lake: LakeReader, alerts_url: str, sentinel_url: str) -> None:
    cfg = domains_config()
    cls_dom: dict[str, str] = cfg["device_class"]
    targets = list(cfg["targets"])
    cache: dict[Any, tuple[float, Any]] = {}

    def classes(domain: str) -> list[str]:
        if domain not in targets:
            raise HTTPException(422, detail=f"domain must be one of {targets}")
        return [c for c, d in cls_dom.items() if d == domain]

    @app.get("/domains")
    def domain_list(p: Principal = Depends(require("asset:read"))) -> dict[str, Any]:
        return cfg["targets"]

    @app.get("/domain-sites")
    def domain_sites(domain: str = Q(..., pattern="^(its|water|muni)$"), kind: str | None = None, bbox: str | None = None,
                     limit: int = Q(5000, le=20000), p: Principal = Depends(require("asset:read"))) -> dict[str, Any]:
        w, prm = "sector = ?", [domain]
        if kind:
            w += " AND kind = ?"
            prm.append(kind)
        if bbox:
            try:
                x0, y0, x1, y1 = (float(v) for v in bbox.split(","))
            except ValueError:
                raise HTTPException(422, detail="bbox") from None
            w += " AND lon BETWEEN ? AND ? AND lat BETWEEN ? AND ?"
            prm += [x0, x1, y0, y1]
        rows = lake.scoped("geo__domain_sites", p.scope, Query(columns=["site_id", "kind", "name", "display_name", "near_place", "lon", "lat", "sldc_code"],
                                                                where=w, params=prm, order_by="site_id", limit=limit))
        return {"type": "FeatureCollection", "provenance": "real (OpenStreetMap)", "domain": domain,
                "features": [{"type": "Feature", "id": r["site_id"], "geometry": {"type": "Point", "coordinates": [r["lon"], r["lat"]]},
                              "properties": {"kind": r["kind"], "name": r["name"], "display_name": r["display_name"],
                                             "near_place": r["near_place"], "sldc_code": r["sldc_code"]}} for r in rows]}

    def scope_key(p: Principal) -> tuple[str, str]:
        return (p.scope.level.value, p.scope.code)

    def static_summary(p: Principal) -> dict[str, Any]:
        """Lake-derived per-target figures (cached 10 min per scope)."""
        k = ("static", scope_key(p))
        hit = cache.get(k)
        if hit and time.time() - hit[0] < 600:
            return hit[1]
        out: dict[str, Any] = {t: {"sites": {}, "devices": {}, "live_devices": 0, "devices_with_cves": 0, "cve_links": 0,
                                   "kev_devices": 0, "internet_exposed": 0, "default_creds": 0, "failure_history": None} for t in targets}
        for r in lake.sql_scoped("geo__domain_sites", p.scope, "sector, kind, count(*) AS n", tail="GROUP BY ALL"):
            out[r["sector"]]["sites"][r["kind"]] = r["n"]
        out["grid"]["sites"]["substation"] = lake.sql_scoped("grid__substations", p.scope, "count(*) AS n")[0]["n"]
        out["ami"]["sites"]["feeder"] = lake.sql_scoped("fleet__feeder", p.scope, "count(*) AS n")[0]["n"]
        out["ami"]["sites"]["distribution_transformer"] = lake.sql_scoped("fleet__distribution_transformer", p.scope, "count(*) AS n")[0]["n"]
        for r in lake.sql_scoped("fleet__device", p.scope,
                                 "class, count(*) AS n, sum(live::INT) AS live, sum((cve_count > 0)::INT) AS vuln, sum(cve_count) AS cves, "
                                 "sum(internet_exposed::INT) AS exposed, sum((NOT default_creds_changed)::INT) AS dc", tail="GROUP BY class"):
            t = cls_dom.get(r["class"], "grid")
            o = out[t]
            o["devices"][r["class"]] = r["n"]
            o["live_devices"] += int(r["live"] or 0)
            o["devices_with_cves"] += int(r["vuln"] or 0)
            o["cve_links"] += int(r["cves"] or 0)
            o["internet_exposed"] += int(r["exposed"] or 0)
            o["default_creds"] += int(r["dc"] or 0)
        kev = {r["cve"] for r in lake.sql_public("SELECT cve FROM cyber__kev")}
        dev_cls = {r["device_id"]: r["class"] for r in lake.sql_scoped("fleet__device", p.scope, "device_id, class", tail="AND cve_count > 0")}
        kev_dev: dict[str, set[str]] = defaultdict(set)
        for r in lake.sql_scoped("fleet__device_vulnerability", p.scope, "device_id, cve"):
            if r["cve"] in kev and r["device_id"] in dev_cls:
                kev_dev[cls_dom.get(dev_cls[r["device_id"]], "grid")].add(r["device_id"])
        for t, s in kev_dev.items():
            out[t]["kev_devices"] = len(s)
        for t, (view, label) in FAILURE_HISTORY.items():
            try:
                n = lake.sql_public(f"SELECT count(*) AS n FROM {view}")[0]["n"]
                out[t]["failure_history"] = {"events": n, "source": label}
            except Exception:
                out[t]["failure_history"] = None
        cache[k] = (time.time(), out)
        return out

    def live(url: str, request: Request) -> dict[str, Any] | None:
        try:
            r = httpx.get(url, headers={"Authorization": request.headers.get("authorization", "")}, timeout=6)
            return r.json() if r.status_code == 200 else None
        except httpx.HTTPError:
            return None

    @app.get("/domains/summary")
    def summary(request: Request, p: Principal = Depends(require("asset:read"))) -> dict[str, Any]:
        """The 4 topics for each target domain. Live parts come from alerts and sentinel with the caller's token
        (same scope); a part that cannot be reached is null with a reason, never invented."""
        st = static_summary(p)
        ops = live(f"{alerts_url}/alerts/domains", request)
        cyb = live(f"{sentinel_url}/domains", request)
        out = {}
        for t in targets:
            s = st[t]
            out[t] = {
                "label": cfg["targets"][t]["label"],
                "assets": {"real_sites": s["sites"], "devices": s["devices"], "live_devices": s["live_devices"],
                           "provenance": "sites: real OSM/CEA; devices: simulated fleet on those sites"},
                "vulnerabilities": {k: s[k] for k in ("devices_with_cves", "cve_links", "kev_devices", "internet_exposed", "default_creds")},
                "cyber_attacks": (cyb or {}).get(t, {"open": {}, "shadow": 0, "resolved": 0, "mtta_s": None, "classes": {}})
                if cyb is not None else {"unavailable": "sentinel not reachable"},
                "system_failures": {"live": (ops or {}).get(t, {"open": {}, "resolved": 0, "mttr_s": None}) if ops is not None
                                    else {"unavailable": "alerts not reachable"}, "history": s["failure_history"]},
                "resolution": {"cyber_resolved": (cyb or {}).get(t, {}).get("resolved", 0) if cyb else None,
                               "ops_resolved": (ops or {}).get(t, {}).get("resolved", 0) if ops else None,
                               "ops_mttr_s": (ops or {}).get(t, {}).get("mttr_s") if ops else None,
                               "cyber_mtta_s": (cyb or {}).get(t, {}).get("mtta_s") if cyb else None},
            }
        return {"targets": out, "generated_at": time.time()}

    app.state.domain_classes = classes
