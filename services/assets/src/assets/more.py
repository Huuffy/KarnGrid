"""assets (S2) routes beyond the hierarchy: lines, plants, essential sites, devices + passport, topology, supply
chain, team to contact, search, vector tiles. Everything goes through the scoped LakeReader."""
from __future__ import annotations

import math
from collections import deque
from typing import Any

from fastapi import Depends, FastAPI, HTTPException, Query as Q, Response

from karna_common.audit import AuditLog
from karna_common.auth import Principal, require
from karna_common.lake import LakeReader, Query
from karna_security.fieldcrypto import FieldCrypto

MERC = "ST_Point(lon*20037508.34/180, ln(tan((90+lat)*pi()/360))/(pi()/180)*20037508.34/180)"
TILE_LAYERS = {
    # layer: (view, min zoom, columns for properties, extra predicate)
    "substations": ("grid__substations", 4, ["id", "name", "voltage_kv", "voltage_source", "owner", "sldc_code"], "TRUE"),
    "essential": ("grid__essential_sites", 7, ["id", "name", "sector", "kind", "backup_hours", "sldc_code"], "TRUE"),
    "devices": ("fleet__device", 9, ["device_id", "class", "criticality", "live", "sldc_code"], "TRUE"),
    "plants": ("grid__plants", 4, ["id", "name", "fuel", "capacity_mw", "sldc_code"], "TRUE"),
    "lines": ("grid__lines", 5, ["id", "voltage_kv", "inter_state", "sldc_code"], "voltage_kv >= 220"),
}


def tile_bbox(z: int, x: int, y: int) -> tuple[float, float, float, float]:
    n = 2 ** z
    lon0, lon1 = x / n * 360 - 180, (x + 1) / n * 360 - 180
    lat = lambda t: math.degrees(math.atan(math.sinh(math.pi * (1 - 2 * t / n))))  # noqa: E731
    return lon0, lat(y + 1), lon1, lat(y)


def haversine_km(lon1: float, lat1: float, lon2: float, lat2: float) -> float:
    p = math.pi / 180
    a = 0.5 - math.cos((lat2 - lat1) * p) / 2 + math.cos(lat1 * p) * math.cos(lat2 * p) * (1 - math.cos((lon2 - lon1) * p)) / 2
    return 12742 * math.asin(math.sqrt(a))


def _bbox(bbox: str | None, max_deg: float = 40) -> tuple[str, list[float]]:
    if not bbox:
        return "TRUE", []
    try:
        x0, y0, x1, y1 = (float(v) for v in bbox.split(","))
    except ValueError:
        raise HTTPException(422, detail="bbox") from None
    if x1 - x0 > max_deg or y1 - y0 > max_deg:
        raise HTTPException(422, detail="bbox too large")
    return "lon BETWEEN ? AND ? AND lat BETWEEN ? AND ?", [x0, x1, y0, y1]


def register(app: FastAPI, lake: LakeReader, audit: AuditLog, crypto: FieldCrypto) -> None:

    from karna_common.settings import load_toml
    speed = load_toml("thresholds")["maintenance"]["est_speed_kmh"]

    def one(view: str, p: Principal, col: str, val: str) -> dict[str, Any]:
        rows = lake.scoped(view, p.scope, Query(where=f'"{col}" = ?', params=[val], limit=1))
        if not rows:
            raise HTTPException(404, detail="not_found")
        return rows[0]

    @app.get("/lines")
    def lines(bbox: str | None = None, min_kv: float = Q(220, ge=0), limit: int = Q(2000, le=10000),
              p: Principal = Depends(require("asset:read"))) -> dict[str, Any]:
        w, params = _bbox(bbox)
        rows = lake.scoped("grid__lines", p.scope, Query(
            columns=["id", "voltage_kv", "owner", "length_km", "inter_state", "from_substation_id", "to_substation_id",
                     "lon_from", "lat_from", "lon_to", "lat_to", "sldc_code", "region"],
            where=f"coalesce(voltage_kv,0) >= ? AND {w}", params=[min_kv, *params], order_by="voltage_kv DESC, id", limit=limit))
        return {"type": "FeatureCollection", "provenance": "historical", "features": [
            {"type": "Feature", "id": r["id"], "geometry": {"type": "LineString", "coordinates": [[r["lon_from"], r["lat_from"]], [r["lon_to"], r["lat_to"]]]},
             "properties": {k: r[k] for k in r if not k.startswith(("lon", "lat"))}} for r in rows if r["lon_from"] is not None]}

    @app.get("/plants")
    def plants(bbox: str | None = None, min_mw: float = 0, limit: int = Q(2000, le=5000),
               p: Principal = Depends(require("asset:read"))) -> list[dict[str, Any]]:
        w, params = _bbox(bbox)
        return lake.scoped("grid__plants", p.scope, Query(
            columns=["id", "name", "fuel", "capacity_mw", "capacity_source", "lon", "lat", "sldc_code", "region"],
            where=f"coalesce(capacity_mw,0) >= ? AND {w}", params=[min_mw, *params], order_by="capacity_mw DESC NULLS LAST", limit=limit))

    @app.get("/essential-sites")
    def essential(sector: str | None = None, bbox: str | None = None, limit: int = Q(2000, le=10000),
                  p: Principal = Depends(require("asset:read"))) -> list[dict[str, Any]]:
        w, params = _bbox(bbox)
        if sector:
            w += " AND sector = ?"
            params.append(sector)
        return lake.scoped("grid__essential_sites", p.scope, Query(
            columns=["id", "name", "sector", "kind", "lon", "lat", "feeder_substation_id", "feeder_distance_km",
                     "backup_hours", "backup_confidence", "beds", "sldc_code", "region"],
            where=w, params=params, order_by="id", limit=limit))

    @app.get("/essential-sites/summary")
    def essential_summary(p: Principal = Depends(require("asset:read"))) -> list[dict[str, Any]]:
        return lake.sql_scoped("grid__essential_sites", p.scope,
                               "sector, kind, count(*) AS n, median(backup_hours) AS median_backup_h",
                               tail="GROUP BY ALL ORDER BY n DESC")

    @app.get("/devices")
    def devices(site_id: str | None = None, cls: str | None = Q(None, alias="class"), live: bool | None = None,
                domain: str | None = Q(None, description="grid|its|water|ami|muni"),
                bbox: str | None = None, limit: int = Q(500, le=5000), offset: int = Q(0, ge=0),
                p: Principal = Depends(require("asset:read"))) -> dict[str, Any]:
        w, params = _bbox(bbox, 10)
        for col, val in (("site_id", site_id), ("class", cls)):
            if val is not None:
                w += f' AND "{col}" = ?'
                params.append(val)
        if live is not None:
            w += " AND live = ?"
            params.append(live)
        if domain:
            cl = app.state.domain_classes(domain)
            w += f" AND class IN ({','.join('?' * len(cl))})"
            params += cl
        rows = lake.scoped("fleet__device", p.scope, Query(
            columns=["device_id", "class", "name", "site_type", "site_id", "lon", "lat", "purdue_level", "network_zone",
                     "criticality", "vendor", "model", "cve_count", "internet_exposed", "live", "sldc_code", "region"],
            where=w, params=params, order_by="criticality DESC, device_id", limit=limit, offset=offset))
        return {"provenance": "simulated", "items": rows, "offset": offset}

    @app.get("/devices/summary")
    def device_summary(p: Principal = Depends(require("asset:read"))) -> list[dict[str, Any]]:
        return lake.sql_scoped("fleet__device", p.scope,
                               "class, count(*) AS n, sum(live::INT) AS live, sum(internet_exposed::INT) AS exposed, "
                               "sum(cve_count) AS cves, sum((NOT default_creds_changed)::INT) AS default_creds",
                               tail="GROUP BY class ORDER BY n DESC")

    @app.get("/devices/{device_id}")
    def device(device_id: str, p: Principal = Depends(require("asset:read"))) -> dict[str, Any]:
        d = one("fleet__device", p, "device_id", device_id)
        vulns = lake.scoped("fleet__device_vulnerability", p.scope, Query(
            columns=["cve", "advisory_id", "cvss_v3_base", "release_date", "vex_status"], where="device_id = ?",
            params=[device_id], order_by="cvss_v3_base DESC NULLS LAST", limit=200))
        return {"device": d, "vulnerabilities": vulns, "provenance": "simulated",
                "neighbours": _neighbours(p, device_id, 1)}

    def _neighbours(p: Principal, node: str, depth: int) -> dict[str, Any]:
        seen, edges, frontier = {node}, [], deque([(node, 0)])
        while frontier:
            n, d = frontier.popleft()
            if d >= depth:
                continue
            rows = lake.scoped("fleet__topology_edge", p.scope, Query(
                columns=["edge_id", "kind", "src", "dst", "label"], where="src = ? OR dst = ?", params=[n, n], limit=400))
            for e in rows:
                edges.append(e)
                for m in (e["src"], e["dst"]):
                    if m not in seen:
                        seen.add(m)
                        frontier.append((m, d + 1))
        uniq = {e["edge_id"]: e for e in edges}
        return {"nodes": sorted(seen), "edges": list(uniq.values())}

    @app.get("/topology/{node_id}")
    def topology(node_id: str, depth: int = Q(1, ge=1, le=3), p: Principal = Depends(require("asset:read"))) -> dict[str, Any]:
        t = _neighbours(p, node_id, depth)
        if len(t["nodes"]) == 1:
            raise HTTPException(404, detail="not_found")
        return t

    @app.get("/supply/{site_id}")
    def supply(site_id: str, p: Principal = Depends(require("asset:read"))) -> dict[str, Any]:
        s = one("grid__essential_sites", p, "id", site_id)
        chain: list[dict[str, Any]] = [{"level": "site", "id": s["id"], "name": s["name"], "sector": s["sector"],
                                         "backup_hours": s["backup_hours"]}]
        upstream: list[dict[str, Any]] = []
        if s["feeder_substation_id"]:
            sub = lake.scoped("grid__substations", p.scope, Query(
                columns=["id", "name", "voltage_kv", "owner", "lon", "lat"], where="id = ?", params=[s["feeder_substation_id"]], limit=1))
            if sub:
                chain.append({"level": "feeding_substation", **sub[0], "distance_km": s["feeder_distance_km"],
                              "link": "nearest substation (inferred)"})
                upstream = lake.scoped("grid__lines", p.scope, Query(
                    columns=["id", "voltage_kv", "from_substation_id", "to_substation_id"],
                    where="from_substation_id = ? OR to_substation_id = ?", params=[sub[0]["id"]] * 2, limit=50))
        return {"chain": chain, "upstream_lines": upstream, "backup_hours": s["backup_hours"],
                "backup_basis": "config/backup_hours.toml (documented assumptions)"}

    @app.get("/contacts/{asset_id}")
    def contacts(asset_id: str, p: Principal = Depends(require("asset:read"))) -> dict[str, Any]:
        """Team to contact: responsible crew (from the fleet) + nearest 3 crews; phones masked unless crew:pii:read."""
        dev = lake.scoped("fleet__device", p.scope, Query(columns=["device_id", "lon", "lat", "responsible_crew_id", "sldc_code"],
                                                         where="device_id = ? OR site_id = ?", params=[asset_id, asset_id], limit=1))
        if dev:
            lon, lat, crew_id = dev[0]["lon"], dev[0]["lat"], dev[0]["responsible_crew_id"]
        else:
            sub = one("grid__substations", p, "id", asset_id)
            lon, lat, crew_id = sub["lon"], sub["lat"], None
        crews = lake.scoped("fleet__crew", p.scope, Query(
            columns=["crew_id", "org_unit_id", "base_lon", "base_lat", "skills"],
            where="abs(base_lon - ?) < 3 AND abs(base_lat - ?) < 3", params=[lon, lat], limit=2000))
        for c in crews:
            c["distance_km"] = round(haversine_km(lon, lat, c["base_lon"], c["base_lat"]), 1)
            c["eta_min_estimated"] = round(c["distance_km"] / speed * 60)  # straight line; maintenance /route refines
        crews.sort(key=lambda c: (c["crew_id"] != crew_id, c["distance_km"]))
        crews = crews[:3]
        show_pii = p.can("crew:pii:read")
        for c in crews:
            ou = lake.scoped("fleet__org_unit", p.scope, Query(columns=["org_unit_id", "owner", "level", "name", "town"],
                                                               where="org_unit_id = ?", params=[c["org_unit_id"]], limit=1))
            c["org_unit"] = ou[0] if ou else None
            people = lake.scoped("fleet__roster", p.scope, Query(
                columns=["person_id", "person_name", "designation", "shift", "phone_masked", "phone_enc"],
                where="crew_id = ?", params=[c["crew_id"]], limit=10))
            for r in people:
                enc = r.pop("phone_enc")
                if show_pii:
                    r["phone"] = crypto.decrypt(enc, "roster.phone")
            if show_pii and people:
                audit.append(p.username, "PII_DECRYPT", target=c["crew_id"], detail={"asset": asset_id, "n": len(people)})
            c["people"] = people
            c["responsible"] = c["crew_id"] == crew_id
        return {"asset_id": asset_id, "crews": crews, "synthetic_people": True}

    @app.get("/search")
    def search(q: str = Q(min_length=2, max_length=80), limit: int = Q(20, le=50),
               p: Principal = Depends(require("asset:read"))) -> list[dict[str, Any]]:
        like = f"%{q}%"
        out: list[dict[str, Any]] = []
        for view, kind, idcol, nm in (("grid__substations", "substation", "id", "coalesce(display_name, name)"),
                                      ("grid__essential_sites", "essential_site", "id", "coalesce(display_name, name)"),
                                      ("fleet__device", "device", "device_id", "name"), ("grid__places", "place", "id", "name")):
            rows = lake.sql_scoped(
                view, p.scope,
                f'"{idcol}"::VARCHAR AS id, {nm} AS name, lon, lat, sldc_code, '
                f"jaro_winkler_similarity(lower(coalesce({nm}, '')), lower(?)) AS score",
                select_params=[q], params=[like, q],
                tail=f'AND ({nm} ILIKE ? OR "{idcol}"::VARCHAR = ?) ORDER BY score DESC LIMIT {int(limit)}')
            out += [r | {"kind": kind} for r in rows]
        out.sort(key=lambda r: -(r["score"] or 0))
        return out[:limit]

    @app.get("/tiles/{layer}/{z}/{x}/{y}.pbf")
    def tile(layer: str, z: int, x: int, y: int, p: Principal = Depends(require("asset:read"))) -> Response:
        if layer not in TILE_LAYERS or not (0 <= z <= 16):
            raise HTTPException(404, detail="not_found")
        view, minz, cols, pred = TILE_LAYERS[layer]
        if z < minz:
            return Response(b"", media_type="application/vnd.mapbox-vector-tile")
        lon0, lat0, lon1, lat1 = tile_bbox(z, x, y)
        pad = (lon1 - lon0) * 0.05
        props = ", ".join(f"'{c}': \"{c}\"" for c in cols)
        geom = (f"ST_Transform(ST_GeomFromWKB(geom_wkb), 'EPSG:4326', 'EPSG:3857', always_xy := true)" if layer == "lines" else MERC)
        rows = lake.sql_scoped(
            view, p.scope,
            f"ST_AsMVT({{'geom': ST_AsMVTGeom({geom}, ST_Extent(ST_TileEnvelope({z}, {x}, {y}))), {props}}}, '{layer}') AS mvt",
            tail=f"AND {pred} AND lon BETWEEN ? AND ? AND lat BETWEEN ? AND ?",
            params=[lon0 - pad, lon1 + pad, lat0 - pad, lat1 + pad])
        data = rows[0]["mvt"] if rows and rows[0]["mvt"] else b""
        return Response(bytes(data), media_type="application/vnd.mapbox-vector-tile",
                        headers={"Cache-Control": "private, max-age=300"})
