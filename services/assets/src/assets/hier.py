"""Hierarchy drill-down: NLDC → RLDC → SLDC → owner → org unit(s) → site → device.

Node ids:
  NLDC · RLDC:<region> · SLDC:<code> · OWN:<code>:<owner> · OU:<org_unit_id> · SITE:<code>:<site_id> · DEV:<device_id>

Below the state, ownership comes from the fleet itself: each device's responsible crew belongs to an org unit
(DISCOM circle → division → sub-division, or a STU / POWERGRID maintenance unit), and the unit names its owner.
Counts come from the scoped lake (cached per control area); RAG comes from the alerts service, called with the
caller's own token so it is scoped the same way. If alerts is unreachable the nodes are grey with that reason.
"""
from __future__ import annotations

import threading
import time
from collections import Counter, defaultdict
from typing import Any, Callable

import httpx
from fastapi import Depends, FastAPI, HTTPException, Request

from karna_common.auth import Principal, require
from karna_common.lake import LakeReader, Query, domains_config
from karna_common.settings import load_toml

AREA_TTL_S = 300
UNASSIGNED = "Unassigned"


def _bbox(pts: list[tuple[float, float]], min_pad: float = 0.02) -> list[float] | None:
    pts = [(x, y) for x, y in pts if x is not None and y is not None]
    if not pts:
        return None
    xs, ys = [p[0] for p in pts], [p[1] for p in pts]
    w, s, e, n = min(xs), min(ys), max(xs), max(ys)
    pad = max(min_pad, (e - w) * 0.05, (n - s) * 0.05)
    return [round(w - pad, 4), round(s - pad, 4), round(e + pad, 4), round(n + pad, 4)]


def register(app: FastAPI, lake: LakeReader, alerts_url: str, ref: Callable[[], dict[str, Any]]) -> None:
    cls_dom: dict[str, str] = domains_config()["device_class"]
    rules = load_toml("thresholds")["rollup"]
    cache: dict[str, tuple[float, dict[str, Any]]] = {}
    lock = threading.Lock()

    def rag_of(n: dict[str, int]) -> tuple[str, str]:
        """Same rule as the alerts rollup (config [rollup]): evaluated only if a live device reports."""
        if not n["reporting"]:
            return "grey", "no live devices reporting" if n["live"] else "no live devices"
        if n["critical_red"] or n["red"] / n["reporting"] * 100 > rules["red_pct"]:
            return "red", f"{n['red']} red ({n['critical_red']} critical-tier) of {n['reporting']} reporting"
        if n["amber"] or n["red"]:
            return "amber", f"{n['amber']} amber, {n['red']} red of {n['reporting']} reporting"
        return "green", f"{n['reporting']} reporting, no open alerts"

    # ------------------------------------------------------------------ per-area structure (static, cached)
    def area_model(p: Principal, area: str) -> dict[str, Any]:
        hit = cache.get(area)
        if hit and time.time() - hit[0] < AREA_TTL_S:
            return hit[1]
        with lock:
            hit = cache.get(area)
            if hit and time.time() - hit[0] < AREA_TTL_S:
                return hit[1]
            m = _build_area(p, area)
            cache[area] = (time.time(), m)
            return m

    def _build_area(p: Principal, area: str) -> dict[str, Any]:
        devs = lake.sql_scoped(
            "fleet__device", p.scope,
            "device_id, site_id, site_type, class, name, lon, lat, live, criticality, responsible_crew_id, vendor, model",
            tail="AND sldc_code = ?", params=[area])
        crews = {r["crew_id"]: r["org_unit_id"] for r in lake.sql_scoped(
            "fleet__crew", p.scope, "crew_id, org_unit_id", tail="AND sldc_code = ?", params=[area])}
        ous = {r["org_unit_id"]: r for r in lake.sql_scoped(
            "fleet__org_unit", p.scope, "org_unit_id, owner, owner_kind, level, parent_id, name, town, lon, lat",
            tail="AND sldc_code = ?", params=[area])}
        # a device's crew may sit in a neighbouring area: fetch those crews / units by id (still scoped)
        missing = {d["responsible_crew_id"] for d in devs if d["responsible_crew_id"] and d["responsible_crew_id"] not in crews}
        if missing:
            ids = sorted(missing)
            for r in lake.scoped("fleet__crew", p.scope, Query(columns=["crew_id", "org_unit_id"],
                                                                where=f"crew_id IN ({','.join('?' * len(ids))})", params=ids)):
                crews[r["crew_id"]] = r["org_unit_id"]
        need = {crews[c] for c in crews if crews[c] not in ous}
        while need:
            ids = sorted(need)
            rows = lake.scoped("fleet__org_unit", p.scope, Query(
                columns=["org_unit_id", "owner", "owner_kind", "level", "parent_id", "name", "town", "lon", "lat"],
                where=f"org_unit_id IN ({','.join('?' * len(ids))})", params=ids))
            for r in rows:
                ous[r["org_unit_id"]] = r
            need = {r["parent_id"] for r in rows if r["parent_id"] and r["parent_id"] not in ous}
        names: dict[str, str] = {}
        for r in lake.sql_scoped("grid__substations", p.scope, "id, display_name, voltage_kv", tail="AND sldc_code = ?", params=[area]):
            kv = f" {int(r['voltage_kv'])} kV" if r["voltage_kv"] else ""
            names[r["id"]] = f"{r['display_name'] or 'Substation'}{kv}"
        for r in lake.sql_scoped("grid__essential_sites", p.scope, "id, display_name, kind", tail="AND sldc_code = ?", params=[area]):
            names[str(r["id"])] = r["display_name"] or (r["kind"] or "site").replace("_", " ").capitalize()
        for r in lake.sql_scoped("fleet__smart_city", p.scope, "city_id, name", tail="AND sldc_code = ?", params=[area]):
            names[str(r["city_id"])] = f"{r['name']} smart city"
        sub_name = {k: v for k, v in names.items() if k.startswith("ss_")}   # "Substation, <place> 66 kV" or the real name
        for r in lake.sql_scoped("fleet__feeder", p.scope, "feeder_id, substation_id, voltage_kv", tail="AND sldc_code = ?", params=[area]):
            src = sub_name.get(r["substation_id"] or "", "").rsplit(" ", 2)[0] or "substation"
            kv = f"{r['voltage_kv']:g} kV " if r["voltage_kv"] else ""
            names[r["feeder_id"]] = f"{kv}feeder {r['feeder_id'][-6:]} from {src}"
        for r in lake.sql_scoped("fleet__distribution_transformer", p.scope, "dt_id, substation_id, kva",
                                 tail="AND sldc_code = ?", params=[area]):
            src = sub_name.get(r["substation_id"] or "", "").rsplit(" ", 2)[0] or "substation"
            kva = f"{r['kva']:g} kVA " if r["kva"] else ""
            names[r["dt_id"]] = f"{kva}transformer {r['dt_id'][-6:]} ({src} area)"

        def chain(ou_id: str | None) -> list[str]:
            out: list[str] = []
            while ou_id and ou_id in ous:
                out.append(ou_id)
                ou_id = ous[ou_id]["parent_id"]
            return out[::-1]  # top unit first

        nodes: dict[str, dict[str, Any]] = {}   # node id -> {name, level, parent, lon, lat}
        members: dict[str, list[int]] = defaultdict(list)
        children: dict[str, set[str]] = defaultdict(set)
        sldc = f"SLDC:{area}"
        site_owner: dict[str, Counter] = defaultdict(Counter)
        for i, d in enumerate(devs):
            ou_id = crews.get(d["responsible_crew_id"] or "")
            ch = chain(ou_id)
            owner = ous[ch[0]]["owner"] if ch else UNASSIGNED
            okind = ous[ch[0]]["owner_kind"] if ch else None
            own = f"OWN:{area}:{owner}"
            nodes.setdefault(own, {"name": owner, "level": "owner", "owner_kind": okind, "parent": sldc})
            children[sldc].add(own)
            parent = own
            for u in ch:
                ou = ous[u]
                if ou["level"] == "discom":   # the DISCOM root is the owner node itself
                    continue
                nid = f"OU:{u}"
                nodes.setdefault(nid, {"name": ou["name"], "level": ou["level"], "parent": parent, "lon": ou["lon"],
                                       "lat": ou["lat"], "town": ou["town"]})
                children[parent].add(nid)
                parent = nid
            sid = f"SITE:{area}:{d['site_id']}"
            site_owner[sid][parent] += 1
            children[parent].add(sid)
            # a site's devices may belong to several units; the site keeps the unit of most of its devices
            if sid not in nodes:
                nodes[sid] = {"name": names.get(str(d["site_id"]), f"{(d['site_type'] or 'site').replace('_', ' ').capitalize()} {str(d['site_id'])[-10:]}"),
                              "level": "site", "site_type": d["site_type"], "site_id": d["site_id"]}
            for nid in (sldc, own, *[f"OU:{u}" for u in ch if ous[u]["level"] != "discom"], sid):
                members[nid].append(i)
        for sid, c in site_owner.items():
            nodes[sid]["parent"] = c.most_common(1)[0][0]
        return {"area": area, "devices": devs, "nodes": nodes, "members": dict(members),
                "children": {k: sorted(v) for k, v in children.items()}, "built_at": time.time()}

    # ------------------------------------------------------------------ live RAG
    def states(request: Request, area: str) -> dict[str, Any] | None:
        try:
            r = httpx.get(f"{alerts_url}/alerts/device-states", params={"area": area},
                          headers={"Authorization": request.headers.get("authorization", "")}, timeout=6)
            if r.status_code == 200:
                return r.json()
        except httpx.HTTPError:
            pass
        return None

    def rollup(request: Request) -> dict[str, Any] | None:
        try:
            r = httpx.get(f"{alerts_url}/rollup", headers={"Authorization": request.headers.get("authorization", "")}, timeout=6)
            if r.status_code == 200:
                return r.json()["nodes"]
        except httpx.HTTPError:
            pass
        return None

    def agg(m: dict[str, Any], idx: list[int], st: dict[str, Any] | None) -> dict[str, Any]:
        devs = m["devices"]
        rag = st["rag"] if st else {}
        rep = set(st["reporting"]) if st else set()
        opn = st["open_alerts"] if st else {}
        n = {"devices": len(idx), "live": 0, "reporting": 0, "red": 0, "amber": 0, "critical_red": 0, "open_alerts": 0}
        pts = []
        for i in idx:
            d = devs[i]
            pts.append((d["lon"], d["lat"]))
            did = d["device_id"]
            n["open_alerts"] += opn.get(did, 0)
            if not d["live"]:
                continue
            n["live"] += 1
            r = rag.get(did)
            if did in rep or r:
                n["reporting"] += 1
            if r == "red":
                n["red"] += 1
                n["critical_red"] += int((d["criticality"] or 0) >= 4)
            elif r == "amber":
                n["amber"] += 1
        if st:
            n["rag"], n["rag_reason"] = rag_of(n)
        else:
            n["rag"], n["rag_reason"] = "grey", "not evaluated: alerts service unavailable"
        xs = [x for x, _ in pts if x is not None]
        ys = [y for _, y in pts if y is not None]
        n["lon"] = round(sum(xs) / len(xs), 5) if xs else None
        n["lat"] = round(sum(ys) / len(ys), 5) if ys else None
        n["_pts"] = pts
        return n

    def crumbs(m: dict[str, Any] | None, nid: str, p: Principal, rldc_of: dict[str, str]) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        cur: str | None = nid
        while m and cur and cur in m["nodes"]:
            nd = m["nodes"][cur]
            out.append({"id": cur, "name": nd["name"], "level": nd["level"]})
            cur = nd.get("parent")
        r = ref()
        if m:
            area = m["area"]
            s = next((x for x in r["sldcs"] if x["code"] == area), None)
            out.append({"id": f"SLDC:{area}", "name": s["state_ut"] if s else area, "level": "sldc"})
            reg = rldc_of.get(area)
            if reg and p.sees_region(reg):
                rl = next((x for x in r["rldcs"] if x["region"] == reg), None)
                out.append({"id": f"RLDC:{reg}", "name": rl["name"] if rl else reg, "level": "rldc"})
        elif nid.startswith("RLDC:"):
            rl = next((x for x in r["rldcs"] if x["region"] == nid[5:]), None)
            out.append({"id": nid, "name": rl["name"] if rl else nid, "level": "rldc"})
        if p.scope.level.value == "national":
            out.append({"id": "NLDC", "name": r["nldc"].name, "level": "nldc"})
        return out[::-1]

    def area_counts(p: Principal) -> dict[str, dict[str, int]]:
        return {r["sldc_code"]: r for r in lake.sql_scoped(
            "fleet__device", p.scope, "sldc_code, count(*) AS devices, count(*) FILTER (WHERE live) AS live",
            tail="GROUP BY sldc_code")}

    def strip(n: dict[str, Any]) -> dict[str, Any]:
        n = dict(n)
        n.pop("_pts", None)
        n.pop("critical_red", None)
        return n

    @app.get("/hier/{node_id:path}")
    def hier(node_id: str, request: Request, p: Principal = Depends(require("hierarchy:read"))) -> dict[str, Any]:
        """One node of the drill-down with its live RAG, breadcrumb, map bounds and children."""
        r = ref()
        rldc_of = {s["code"]: next((x["region"] for x in r["rldcs"] if x["id"] == s["rldc"]), None) for s in r["sldcs"]}
        now = time.time()

        # ---------- national and regional levels: control areas from ref, RAG from the alerts rollup
        if node_id == "NLDC" or node_id.startswith("RLDC:"):
            if node_id == "NLDC" and p.scope.level.value != "national":
                raise HTTPException(404, detail="not_found")
            reg = node_id[5:] if node_id.startswith("RLDC:") else None
            if reg and (not p.sees_region(reg) or not any(x["region"] == reg for x in r["rldcs"])):
                raise HTTPException(404, detail="not_found")
            roll = rollup(request)
            counts = area_counts(p)

            def rg(key: str) -> dict[str, Any]:
                if roll is None:
                    return {"rag": "grey", "rag_reason": "not evaluated: alerts service unavailable"}
                x = roll.get(key)
                if not x:
                    return {"rag": "grey", "rag_reason": "no live devices reporting", "reporting": 0, "red": 0, "amber": 0}
                return {"rag": x["rag"], "rag_reason": x["reason"], "reporting": x["reporting"], "red": x["red"], "amber": x["amber"]}

            def sldc_child(s: dict[str, Any]) -> dict[str, Any]:
                c = counts.get(s["code"], {})
                return {"id": f"SLDC:{s['code']}", "level": "sldc", "name": s["state_ut"], "code": s["code"],
                        "lon": s["lon"], "lat": s["lat"], "devices": c.get("devices", 0), "live": c.get("live", 0),
                        **rg(f"SLDC:{s['code']}")}

            if reg:
                rl = next(x for x in r["rldcs"] if x["region"] == reg)
                kids = [sldc_child(s) for s in r["sldcs"] if rldc_of.get(s["code"]) == reg and p.sees_area(s["code"], reg)]
                node = {"id": node_id, "level": "rldc", "name": rl["name"], "code": reg, "lon": rl["lon"], "lat": rl["lat"]}
            else:
                kids = []
                for rl in r["rldcs"]:
                    ss = [sldc_child(s) for s in r["sldcs"] if rldc_of.get(s["code"]) == rl["region"]]
                    kids.append({"id": f"RLDC:{rl['region']}", "level": "rldc", "name": rl["name"], "code": rl["region"],
                                 "lon": rl["lon"], "lat": rl["lat"], "devices": sum(x["devices"] for x in ss),
                                 "live": sum(x["live"] for x in ss), "states": [x["code"] for x in ss],
                                 **rg(f"RLDC:{rl['region']}")})
                kids += [sldc_child(s) for s in r["sldcs"] if rldc_of.get(s["code"]) is None]
                node = {"id": "NLDC", "level": "nldc", "name": r["nldc"].name, "code": "IN",
                        "lon": r["nldc"].lon, "lat": r["nldc"].lat}
            node |= {"devices": sum(k["devices"] for k in kids), "live": sum(k["live"] for k in kids),
                     **rg(node_id if reg else "NLDC")}
            # every state in view with its own RAG and red share, so the national map is a per-state picture
            areas = [sldc_child(s) for s in r["sldcs"] if p.sees_area(s["code"], rldc_of.get(s["code"]))
                     and (not reg or rldc_of.get(s["code"]) == reg)]
            return {"node": node, "breadcrumb": crumbs(None, node_id, p, rldc_of), "children": kids,
                    "areas": [{k: a.get(k) for k in ("code", "name", "rag", "red", "amber", "reporting", "devices", "live")} for a in areas],
                    "children_level": "rldc" if not reg else "sldc", "area": None, "region": reg,
                    "states": [k["code"] for k in kids if k["level"] == "sldc"] or None,
                    "rag_available": roll is not None, "evaluated_at": now}

        # ---------- state and below: the fleet's own ownership chain
        area: str | None = None
        if node_id.startswith("SLDC:"):
            area = node_id[5:]
        elif node_id.startswith(("OWN:", "SITE:")):
            area = node_id.split(":", 2)[1]
        elif node_id.startswith("OU:"):
            row = lake.scoped("fleet__org_unit", p.scope, Query(columns=["sldc_code"], where="org_unit_id = ?",
                                                                 params=[node_id[3:]], limit=1))
            area = row[0]["sldc_code"] if row else None
        elif node_id.startswith("DEV:"):
            row = lake.scoped("fleet__device", p.scope, Query(columns=["sldc_code"], where="device_id = ?",
                                                               params=[node_id[4:]], limit=1))
            area = row[0]["sldc_code"] if row else None
        if not area or area not in rldc_of or not p.sees_area(area, rldc_of[area]):
            raise HTTPException(404, detail="not_found")
        m = area_model(p, area)
        st = states(request, area)

        if node_id.startswith("DEV:"):
            did = node_id[4:]
            i = next((k for k, d in enumerate(m["devices"]) if d["device_id"] == did), None)
            if i is None:
                raise HTTPException(404, detail="not_found")
            d = m["devices"][i]
            site = f"SITE:{area}:{d['site_id']}"
            node = {"id": node_id, "level": "device", "name": d["name"] or did, "class": d["class"],
                    "domain": cls_dom.get(d["class"], "grid"), "criticality": d["criticality"], "vendor": d["vendor"],
                    "model": d["model"], "site_id": d["site_id"], "site_type": d["site_type"], "live": bool(d["live"]),
                    "lon": d["lon"], "lat": d["lat"],
                    "rag": (st["rag"].get(did) or ("green" if did in set(st["reporting"]) else "grey")) if st else "grey",
                    "open_alerts": st["open_alerts"].get(did, 0) if st else 0}
            bc = crumbs(m, site, p, rldc_of) + [{"id": node_id, "name": node["name"], "level": "device"}]
            return {"node": node, "breadcrumb": bc, "children": [], "children_level": None, "area": area,
                    "region": rldc_of[area], "bbox": _bbox([(d["lon"], d["lat"])], 0.12), "rag_available": st is not None,
                    "evaluated_at": now}

        if node_id not in m["members"]:
            raise HTTPException(404, detail="not_found")
        base = agg(m, m["members"][node_id], st)
        if node_id.startswith("SITE:"):
            rag = st["rag"] if st else {}
            rep = set(st["reporting"]) if st else set()
            kids = []
            for i in m["members"][node_id]:
                d = m["devices"][i]
                did = d["device_id"]
                kr = rag.get(did) or ("green" if did in rep else "grey")
                kids.append({"id": f"DEV:{did}", "level": "device", "name": d["name"] or did, "device_id": did,
                             "class": d["class"], "domain": cls_dom.get(d["class"], "grid"), "criticality": d["criticality"],
                             "vendor": d["vendor"], "model": d["model"], "live": bool(d["live"]), "lon": d["lon"], "lat": d["lat"],
                             "rag": kr if (st and d["live"]) else "grey", "open_alerts": st["open_alerts"].get(did, 0) if st else 0,
                             "devices": 1, "live_n": int(bool(d["live"]))})
            level = "device"
        else:
            kids = []
            for cid in m["children"].get(node_id, []):
                nd = m["nodes"][cid]
                # a site appears under every unit that has some of its devices; count only that unit's share
                idx = m["members"][cid]
                if cid.startswith("SITE:") and not node_id.startswith("SITE:"):
                    mine = set(m["members"][node_id])
                    idx = [i for i in idx if i in mine]
                a = agg(m, idx, st)
                kids.append(strip({"id": cid, "level": nd["level"], "name": nd["name"],
                                   **{k: nd[k] for k in ("owner_kind", "site_type", "town") if k in nd}, **a}))
            level = kids[0]["level"] if kids else None
        # the node's red / amber devices, worst first, for the map (bounded)
        hot = []
        if st:
            for i in m["members"][node_id]:
                d = m["devices"][i]
                r_ = st["rag"].get(d["device_id"])
                if r_ and d["lon"] is not None:
                    hot.append({"device_id": d["device_id"], "name": d["name"] or d["device_id"], "class": d["class"],
                                "rag": r_, "lon": d["lon"], "lat": d["lat"], "criticality": d["criticality"],
                                "open_alerts": st["open_alerts"].get(d["device_id"], 0)})
            hot.sort(key=lambda x: (x["rag"] != "red", -(x["criticality"] or 0), -x["open_alerts"]))
        meta = m["nodes"].get(node_id, {})
        if node_id.startswith("SLDC:"):
            s = next(x for x in r["sldcs"] if x["code"] == area)
            meta = {"name": s["state_ut"], "level": "sldc"}
        node = strip({"id": node_id, "level": meta.get("level"), "name": meta.get("name"),
                      **{k: meta[k] for k in ("owner_kind", "site_type", "town") if k in meta}, **base})
        node["children_count"] = len(kids)
        # crumbs() walks up the node chain and then appends SLDC / RLDC / NLDC; the state itself is not in the chain
        walk_from = node_id if not node_id.startswith("SLDC:") else ""
        return {"node": node, "breadcrumb": crumbs(m, walk_from, p, rldc_of),
                "children": kids, "children_level": level, "area": area, "region": rldc_of[area],
                "hot": hot[:600], "hot_total": len(hot),
                "bbox": _bbox(base["_pts"]), "rag_available": st is not None, "evaluated_at": now}

    @app.get("/hier-devices/{node_id:path}")
    def hier_devices(node_id: str, live_only: bool = False, ids: bool = True,
                     p: Principal = Depends(require("hierarchy:read"))) -> dict[str, Any]:
        """Device ids under a node below the state (owner, org unit, site), for the node's alerts / risk / crews tabs."""
        if not node_id.startswith(("SLDC:", "OWN:", "OU:", "SITE:")):
            raise HTTPException(404, detail="not_found")
        r = ref()
        rldc_of = {s["code"]: next((x["region"] for x in r["rldcs"] if x["id"] == s["rldc"]), None) for s in r["sldcs"]}
        if node_id.startswith("OU:"):
            row = lake.scoped("fleet__org_unit", p.scope, Query(columns=["sldc_code"], where="org_unit_id = ?",
                                                                 params=[node_id[3:]], limit=1))
            area = row[0]["sldc_code"] if row else None
        else:
            area = node_id.split(":", 2)[1]
        if not area or area not in rldc_of or not p.sees_area(area, rldc_of[area]):
            raise HTTPException(404, detail="not_found")
        m = area_model(p, area)
        if node_id not in m["members"]:
            raise HTTPException(404, detail="not_found")
        devs = m["devices"]
        idx = [i for i in m["members"][node_id] if devs[i]["live"] or not live_only]
        cc = Counter(devs[i]["responsible_crew_id"] for i in idx if devs[i]["responsible_crew_id"])
        return {"node_id": node_id, "area": area, "devices": len(idx),
                "device_ids": [devs[i]["device_id"] for i in idx] if ids else [],
                "crew_ids": sorted(cc), "crews": [{"crew_id": c, "devices": n} for c, n in cc.most_common()]}


HISTORY_WINDOWS = {"24h": ("live__telemetry_1m", 1), "7d": ("live__telemetry_15m", 7), "30d": ("live__telemetry_1h", 30)}


def register_history(app: FastAPI, lake: LakeReader) -> None:
    """Device telemetry history from the store's rollups (raw readings are kept only briefly; history lives here)."""
    from datetime import datetime, timedelta, timezone

    @app.get("/devices/{device_id}/history")
    def history(device_id: str, window: str = "24h", p: Principal = Depends(require("telemetry:read"))) -> dict[str, Any]:
        if window not in HISTORY_WINDOWS:
            raise HTTPException(422, detail=f"window must be one of {sorted(HISTORY_WINDOWS)}")
        if not lake.scoped("fleet__device", p.scope, Query(columns=["device_id"], where="device_id = ?", params=[device_id], limit=1)):
            raise HTTPException(404, detail="not_found")
        view, days = HISTORY_WINDOWS[window]
        since = datetime.now(timezone.utc) - timedelta(days=days)
        try:
            rows = lake.sql_scoped(view, p.scope, "ts, metric, avg, min, max, n", [device_id, since],
                                   tail="AND device_id = ? AND ts >= ? ORDER BY metric, ts")
        except Exception:   # rollup not built yet (no live data in this snapshot)
            rows = []
        series: dict[str, list[list[Any]]] = defaultdict(list)
        for r in rows:
            series[r["metric"]].append([r["ts"].isoformat() if hasattr(r["ts"], "isoformat") else str(r["ts"]),
                                        r["avg"], r["min"], r["max"], r["n"]])
        return {"device_id": device_id, "window": window, "source": view, "provenance": "simulated",
                "columns": ["ts", "avg", "min", "max", "n"], "series": dict(series)}
