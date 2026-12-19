"""Connection links for the map: how the grid and the four target domains are wired together (fleet topology).

Every segment is a real edge in `fleet__topology_edge`, drawn between real coordinates:
- electrical: substation to substation (OSM power lines between ≥66 kV substations)
- supply:     the substation that feeds a transport / water / municipal-cloud / hospital site (nearest feeding substation)
- control:    a site's controller to its control centre (SLDC SCADA, city ICCC, AMI head-end), plus SLDC-to-SLDC ICCP
- remote:     vendor remote-access paths into devices (an attack path, off by default)

Layers are listed by GET /links/layers and fetched one at a time by GET /links?layer=..., so the map only loads what is
switched on. Everything is scoped to the caller (edges and endpoints are scoped views) and cached per scope.
"""
from __future__ import annotations

import threading
import time
from collections import defaultdict
from typing import Any

from fastapi import Depends, FastAPI, HTTPException, Query as Q

from karna_common.auth import Principal, require
from karna_common.lake import LakeReader, Query, domains_config

TTL_S = 1800


def _r(v: float) -> float:
    return round(float(v), 4)


def register(app: FastAPI, lake: LakeReader) -> None:
    cfg = domains_config()
    cls_dom: dict[str, str] = cfg["device_class"]
    lcfg = cfg["links"]
    hubs = set(lcfg["control_hubs"])
    sector_to: dict[str, str] = lcfg["supply_sector"]
    groups = {**{k: v for k, v in cfg["targets"].items()}, **lcfg["extra_groups"]}
    dd: dict[str, int] = lcfg["dedupe_decimals"]
    cache: dict[tuple[str, str], tuple[float, dict[str, Any]]] = {}
    lock = threading.Lock()

    def build(p: Principal) -> dict[str, Any]:
        key = (p.scope.level.value, p.scope.code)
        with lock:
            hit = cache.get(key)
            if hit and time.time() - hit[0] < TTL_S:
                return hit[1]
            dev = {r["device_id"]: (r["class"], r["lon"], r["lat"]) for r in lake.sql_scoped(
                "fleet__device", p.scope, "device_id, class, lon, lat", tail="AND lon IS NOT NULL AND lat IS NOT NULL")}
            ss = {r["id"]: (r["lon"], r["lat"]) for r in lake.sql_scoped(
                "grid__substations", p.scope, "id, lon, lat", tail="AND lon IS NOT NULL")}
            es = {r["id"]: (r["sector"], r["lon"], r["lat"]) for r in lake.sql_scoped(
                "grid__essential_sites", p.scope, "id, sector, lon, lat", tail="AND lon IS NOT NULL")}
            seg: dict[str, list[float]] = defaultdict(list)
            seen: dict[str, set] = defaultdict(set)
            n_edges: dict[str, int] = defaultdict(int)
            hub_n: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))   # layer -> hub id -> links

            def add(layer: str, a: tuple[float, float], b: tuple[float, float], dedupe: int | None = None) -> None:
                n_edges[layer] += 1
                if dedupe is not None:   # many devices at one place to one hub: one line per ~1 km cell
                    k = (round(a[0], dedupe), round(a[1], dedupe), round(b[0], 3), round(b[1], 3))
                    if k in seen[layer]:
                        return
                    seen[layer].add(k)
                if a == b:
                    return
                seg[layer] += [_r(a[0]), _r(a[1]), _r(b[0]), _r(b[1])]

            for e in lake.sql_scoped("fleet__topology_edge", p.scope, "kind, src, dst, label",
                                     tail="AND kind IN ('electrical','supply','control','network','remote_access')"):
                k, s, d = e["kind"], e["src"], e["dst"]
                if k == "electrical":
                    if s in ss and d in ss:
                        add("grid_lines", ss[s], ss[d])
                elif k == "supply":
                    if s in ss and d in es:
                        grp = sector_to.get(es[d][0])
                        if grp:
                            add(f"supply_{grp}", ss[s], es[d][1:])
                            hub_n[f"supply_{grp}"][s] += 1
                elif k == "remote_access":
                    if s in dev and d in dev:
                        add("remote_access", dev[s][1:], dev[d][1:], dedupe=dd["default"])
                elif s in dev and d in dev:
                    cs, cd = dev[s][0], dev[d][0]
                    if cd in hubs and cs not in hubs:
                        grp = cls_dom.get(cs, "grid")
                        add(f"control_{grp}", dev[s][1:], dev[d][1:], dedupe=dd.get(grp, dd["default"]))
                        hub_n[f"control_{grp}"][d] += 1
                    elif cs in hubs and cd in hubs:
                        add("control_grid", dev[s][1:], dev[d][1:])
            layers = []
            for spec in lcfg["layers"]:
                for grp in spec.get("groups", [None]):
                    lk = f"{spec['key']}_{grp}" if grp else spec["key"]
                    g = groups.get(grp or spec.get("group", "grid"), {})
                    layers.append({"key": lk, "kind": spec["key"], "group": grp or spec.get("group", "grid"),
                                   "label": spec["label"].format(group=g.get("label", grp or "")),
                                   "hue": g.get("hue"), "default_on": bool(spec.get("default_on")) and grp not in spec.get("default_off_groups", []),
                                   "edges": n_edges.get(lk, 0), "segments": len(seg.get(lk, [])) // 4,
                                   "explain": spec["explain"]})
            # the points where lines meet: control centres (ICCC, SLDC SCADA, AMI head-end) and feeding substations
            hub_ids = sorted({h for m in hub_n.values() for h in m})
            names: dict[str, tuple[str, str]] = {}
            for i in range(0, len(hub_ids), 900):
                chunk = hub_ids[i:i + 900]
                ph = ",".join("?" * len(chunk))
                for r in lake.scoped("fleet__device", p.scope, Query(columns=["device_id", "name", "class"], where=f"device_id IN ({ph})", params=chunk)):
                    names[r["device_id"]] = (r["name"] or r["device_id"], r["class"])
                for r in lake.scoped("grid__substations", p.scope, Query(columns=["id", "display_name", "voltage_kv"], where=f"id IN ({ph})", params=chunk)):
                    kv = f" {int(r['voltage_kv'])} kV" if r["voltage_kv"] else ""
                    names[r["id"]] = (f"{r['display_name'] or 'Substation'}{kv}", "substation")
            hub_rows: dict[str, list[dict[str, Any]]] = {}
            for layer, m in hub_n.items():
                rows = []
                for h, n in sorted(m.items(), key=lambda x: -x[1])[:2000]:
                    pos = dev[h][1:] if h in dev else ss.get(h)
                    if pos:
                        nm, cl = names.get(h, (h, "substation" if h in ss else "device"))
                        rows.append({"id": h, "name": nm, "class": cl, "lon": _r(pos[0]), "lat": _r(pos[1]), "links": n})
                hub_rows[layer] = rows
            out = {"layers": layers, "segments": dict(seg), "hubs": hub_rows, "built_at": time.time()}
            cache[key] = (time.time(), out)
            return out

    @app.get("/links/layers")
    def link_layers(p: Principal = Depends(require("asset:read"))) -> dict[str, Any]:
        b = build(p)
        return {"provenance": "fleet topology over real OSM substations and sites", "layers": b["layers"]}

    @app.get("/links")
    def links(layer: str = Q(..., max_length=40), p: Principal = Depends(require("asset:read"))) -> dict[str, Any]:
        b = build(p)
        meta = next((x for x in b["layers"] if x["key"] == layer), None)
        if meta is None:
            raise HTTPException(404, detail="unknown layer")
        return {**meta, "coords": b["segments"].get(layer, []), "hubs": b.get("hubs", {}).get(layer, [])}
