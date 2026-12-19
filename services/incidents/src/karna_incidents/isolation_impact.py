"""What isolating one device does, before anyone presses the button (GET /isolation/impact/{device_id}).

All from the real fleet topology and real sites, scoped to the caller:
- links:       every edge on the device (control, network, electrical, supply, vendor remote access, internet exposure)
- route:       the device's path up to its control centre (e.g. relay -> substation RTU -> SLDC SCADA)
- site:        the substation's feeders, distribution transformers and the essential sites it feeds (with backup hours),
               or, for a device at a site, the substation that feeds the site
- downstream:  devices below it that lose their path when it is cut (e.g. meters behind a head-end)
- substitutes: healthy same-class devices that can stand in (config: same site or nearby)
- cost:        per isolation level, per hour and one-off, from the planning rates in config/isolation.yaml
Isolation never disconnects load, so there is no energy-not-served cost: power keeps flowing; visibility, remote
control or a service is what is lost.
"""
from __future__ import annotations

import math
import time
from typing import Any

from karna_common.auth import Principal
from karna_common.lake import Query, domains_config

DEV_COLS = ["device_id", "class", "name", "site_id", "lon", "lat", "sldc_code", "criticality", "consumers_aggregated"]
EDGE_COLS = ["kind", "src", "dst", "label", "ref"]


def km(a: tuple[float, float], b: tuple[float, float]) -> float:
    (x1, y1), (x2, y2) = a, b
    p1, p2 = math.radians(y1), math.radians(y2)
    h = math.sin((p2 - p1) / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(math.radians(x2 - x1) / 2) ** 2
    return 6371.0 * 2 * math.asin(min(1.0, math.sqrt(h)))


class Impact:
    def __init__(self, svc: Any):
        self.svc, self.lake = svc, svc.lake
        dcfg = domains_config()
        self.cls_dom: dict[str, str] = dcfg["device_class"]
        self.hubs = set(dcfg["links"]["control_hubs"])
        self.sector_to: dict[str, str] = dcfg["links"]["supply_sector"]
        self.labels = {k: v["label"] for k, v in dcfg["targets"].items()}

    # ------------------------------------------------------------------ lake helpers (all scoped)
    def _edges(self, p: Principal, where: str, params: list[Any], limit: int) -> list[dict[str, Any]]:
        return self.lake.scoped("fleet__topology_edge", p.scope, Query(columns=EDGE_COLS, where=where, params=params, limit=limit))

    def _devices(self, p: Principal, ids: list[str]) -> dict[str, dict[str, Any]]:
        if not ids:
            return {}
        rows = self.lake.scoped("fleet__device", p.scope, Query(columns=DEV_COLS, where="list_contains(?, device_id)",
                                                                 params=[ids], limit=len(ids)))
        return {r["device_id"]: r for r in rows}

    def _nodes(self, p: Principal, ids: set[str]) -> dict[str, dict[str, Any]]:
        """Any topology node -> {id, name, type, target, lon, lat}: devices, substations, sites, feeders, DTs."""
        out: dict[str, dict[str, Any]] = {}
        dev = [i for i in ids if i.startswith("DEV-")]
        for i, r in self._devices(p, dev).items():
            out[i] = {"id": i, "name": r["name"], "type": r["class"], "target": self.cls_dom.get(r["class"], "grid"),
                      "lon": r["lon"], "lat": r["lat"], "site_id": r["site_id"]}
        for view, pref, cols, typ in (("grid__substations", "ss_", "id, name, lon, lat, voltage_kv", "substation"),
                                      ("grid__essential_sites", "es_", "id, name, lon, lat, sector, kind, backup_hours", "site"),
                                      ("fleet__feeder", "FDR", "feeder_id AS id, NULL AS name, lon, lat, voltage_kv", "feeder"),
                                      ("fleet__distribution_transformer", "DT-", "dt_id AS id, NULL AS name, lon, lat, kva", "dt")):
            want = [i for i in ids if i.startswith(pref)]
            if not want:
                continue
            key = cols.split(",")[0].split(" AS ")[0]
            for r in self.lake.sql_scoped(view, p.scope, cols, tail=f"AND list_contains(?, {key})", params=[want]):
                n = {"id": r["id"], "name": r.get("name"), "type": r.get("kind") or typ, "lon": r["lon"], "lat": r["lat"],
                     "target": self.sector_to.get(r.get("sector"), "grid") if typ == "site" else ("ami" if typ in ("feeder", "dt") else "grid")}
                for extra in ("voltage_kv", "sector", "backup_hours", "kva"):
                    if r.get(extra) is not None:
                        n[extra] = r[extra]
                out[r["id"]] = n
        if "INTERNET" in ids:
            out["INTERNET"] = {"id": "INTERNET", "name": "Internet", "type": "internet", "target": None, "lon": None, "lat": None}
        return out

    # ------------------------------------------------------------------ the impact
    def impact(self, p: Principal, device_id: str) -> dict[str, Any]:
        d = self.svc.device(p, device_id)
        cfg, ccfg = self.svc.cfg["impact"], self.svc.cfg["cost"]
        cls = d["class"]
        here = (d["lon"], d["lat"])

        # 1. direct links
        direct = self._edges(p, "(src = ? OR dst = ?)", [device_id, device_id], 400)
        links_total = self.lake.sql_scoped("fleet__topology_edge", p.scope, "count(*) AS n", tail="AND (src = ? OR dst = ?)",
                                           params=[device_id, device_id])[0]["n"]
        # 2. route to the control centre
        route_ids, cur = [device_id], device_id
        for _ in range(int(cfg["route_max_hops"])):
            ups = [e["dst"] for e in self._edges(p, "src = ? AND kind IN ('control','network') AND label <> 'iccp'", [cur], 20)
                   if e["dst"] not in route_ids]
            if not ups:
                break
            cls_up = self._devices(p, ups)
            nxt = next((u for u in ups if cls_up.get(u, {}).get("class") in self.hubs), ups[0])
            route_ids.append(nxt)
            if cls_up.get(nxt, {}).get("class") in self.hubs:
                break
            cur = nxt
        # 3. the device's site: what the substation feeds, or which substation feeds the site
        site_id = d.get("site_id") or ""
        site: dict[str, Any] = {"id": site_id}
        site_edges: list[dict[str, Any]] = []
        if site_id.startswith("ss_"):
            site_edges = self._edges(p, "src = ? AND kind = 'supply'", [site_id], 2000)
            site_edges += self._edges(p, "(src = ? OR dst = ?) AND kind = 'electrical' AND src LIKE 'ss_%' AND dst LIKE 'ss_%'",
                                      [site_id, site_id], 100)
            f = self.lake.sql_scoped("fleet__feeder", p.scope, "count(*) AS n", tail="AND substation_id = ?", params=[site_id])
            t = self.lake.sql_scoped("fleet__distribution_transformer", p.scope, "count(*) AS n, sum(kva) AS kva",
                                     tail="AND substation_id = ?", params=[site_id])
            site.update(kind="substation", feeders=f[0]["n"], dts=t[0]["n"], dt_kva=t[0]["kva"])
        elif site_id.startswith("es_"):
            site_edges = self._edges(p, "dst = ? AND kind = 'supply'", [site_id], 5)
            site.update(kind="essential_site")
        # 4. downstream: devices that lose their path through this device
        down: dict[str, dict[str, Any]] = {}
        frontier = [device_id]
        for _ in range(3):
            if not frontier or len(down) >= cfg["max_downstream"]:
                break
            ch = self._edges(p, "list_contains(?, dst) AND kind IN ('control','network') AND label <> 'iccp'",
                             [frontier], int(cfg["max_downstream"]))
            new = list({e["src"] for e in ch if e["src"].startswith("DEV-") and e["src"] != device_id and e["src"] not in down})
            got = self._devices(p, new[: int(cfg["max_downstream"]) - len(down)])
            down.update(got)
            frontier = [i for i in got if got[i]["class"] not in ("vendor_vpn", "jump_host")]
        by_class: dict[str, int] = {}
        for r in down.values():
            by_class[r["class"]] = by_class.get(r["class"], 0) + 1
        consumers = int(sum(r.get("consumers_aggregated") or 0 for r in down.values()) + (d.get("consumers_aggregated") or 0))

        nodes = self._nodes(p, {e["src"] for e in direct + site_edges} | {e["dst"] for e in direct + site_edges} | set(route_ids))
        me = nodes.get(device_id) or {"id": device_id, "name": d["name"], "type": cls, "lon": d["lon"], "lat": d["lat"]}

        def link(e: dict[str, Any], via: str) -> dict[str, Any] | None:
            other = e["dst"] if e["src"] in (device_id, site_id) else e["src"]
            o = nodes.get(other)
            if o is None:
                return None
            return {"kind": e["kind"], "label": e["label"], "via": via, "direction": "out" if e["src"] in (device_id, site_id) else "in",
                    "other": o}
        links = [x for x in (link(e, "device") for e in direct) if x]
        site_links = [x for x in (link(e, "site") for e in site_edges) if x]
        fed = [x["other"] for x in site_links if x["kind"] == "supply" and x["direction"] == "out"]
        fed_by_sector: dict[str, int] = {}
        for s in fed:
            fed_by_sector[s.get("sector") or s["type"]] = fed_by_sector.get(s.get("sector") or s["type"], 0) + 1
        if site_id.startswith("es_"):
            site["fed_by"] = next((x["other"] for x in site_links if x["kind"] == "supply"), None)

        # 5. substitutes
        mode = cfg["substitute"].get(cls, cfg["substitute"]["default"])
        isolated = self.svc.active_levels()
        subs: list[dict[str, Any]] = []
        if mode == "same_site" and site_id:
            rows = self.lake.scoped("fleet__device", p.scope, Query(columns=DEV_COLS, where="class = ? AND site_id = ? AND device_id <> ?",
                                                                     params=[cls, site_id, device_id], limit=20))
            subs = [{**r, "km": 0.0, "where": "same site"} for r in rows if r["device_id"] not in isolated]
        elif mode == "nearby" and d["lon"] is not None:
            rk = float(cfg["nearby_substitute_km"])
            dlat, dlon = rk / 111.0, rk / (111.0 * max(0.2, math.cos(math.radians(d["lat"]))))
            rows = self.lake.scoped("fleet__device", p.scope, Query(
                columns=DEV_COLS, where="class = ? AND device_id <> ? AND lon BETWEEN ? AND ? AND lat BETWEEN ? AND ?",
                params=[cls, device_id, d["lon"] - dlon, d["lon"] + dlon, d["lat"] - dlat, d["lat"] + dlat], limit=200))
            subs = sorted(({**r, "km": round(km(here, (r["lon"], r["lat"])), 1), "where": "nearby"} for r in rows
                           if r["device_id"] not in isolated), key=lambda r: r["km"])
            subs = [s for s in subs if s["km"] <= rk]
        subs = [{k: s[k] for k in ("device_id", "name", "class", "site_id", "lon", "lat", "km", "where")} for s in subs[:5]]

        # 6. throughput: readings per hour that stop when telemetry is blocked
        ri = cfg["report_interval_s"]
        readings = 3600 / ri.get(cls, ri["default"]) + sum(n * 3600 / ri.get(c, ri["default"]) for c, n in by_class.items())

        # 7. crew trip (for L4)
        crew = None
        if d["lon"] is not None:
            crews = self.lake.sql_scoped("fleet__crew", p.scope, "crew_id, base_lon, base_lat", tail="AND base_lon IS NOT NULL")
            if crews:
                c = min(crews, key=lambda r: km(here, (r["base_lon"], r["base_lat"])))
                road = km(here, (c["base_lon"], c["base_lat"])) * float(ccfg["road_factor"])
                crew = {"crew_id": c["crew_id"], "road_km": round(road, 1), "eta_min": round(road / float(ccfg["crew_speed_kmph"]) * 60)}

        # 8. cost per level
        rate = float(ccfg["staff_hour_inr"])
        staff = float(ccfg["manual_cover_staff"].get(cls, ccfg["manual_cover_staff"]["default"]))
        sl = ccfg["service_loss"].get(cls)
        levels: dict[str, Any] = {}
        for L, lv in self.svc.cfg["levels"].items():
            tel, cmd = lv.get("telemetry") == "blocked", lv.get("commands") == "blocked"
            hourly: list[dict[str, Any]] = []
            once: list[dict[str, Any]] = []
            if subs:
                once.append({"what": f"Switch to {subs[0]['device_id']} ({subs[0]['where']})",
                             "inr": round(float(ccfg["failover_staff_hours"]) * rate)})
            else:
                if cmd and staff:
                    hourly.append({"what": f"{staff:g} staff on site doing by hand what remote control did", "inr": round(staff * rate)})
                if sl and tel:
                    units = sum(by_class.values()) if sl.get("per_downstream") else float(sl["per_hour"])
                    hourly.append({"what": sl["what"], "units": units, "unit": sl["unit"], "inr": round(units * float(sl["inr_per_unit"]))})
            if lv.get("dispatch") and crew:
                trip_h = crew["road_km"] / float(ccfg["crew_speed_kmph"])
                once.append({"what": f"Crew {crew['crew_id']}: call-out + {crew['road_km'] * 2:.0f} km there and back",
                             "inr": round(float(ccfg["crew_callout_inr"]) + crew["road_km"] * 2 * float(ccfg["crew_km_inr"]))})
                once.append({"what": f"Crew time: {ccfg['crew_size']} people x {trip_h * 2:.1f} h travel",
                             "inr": round(float(ccfg["crew_size"]) * trip_h * 2 * rate)})
            levels[L] = {"name": lv["name"], "telemetry": lv.get("telemetry"), "commands": lv.get("commands"),
                         "readings_lost_per_hour": round(readings) if tel else 0,
                         "devices_losing_path": sum(by_class.values()) if tel else 0,
                         "devices_losing_control": sum(by_class.values()) if cmd else 0,
                         "per_hour": hourly, "per_hour_inr": sum(x["inr"] for x in hourly),
                         "one_off": once, "one_off_inr": sum(x["inr"] for x in once)}

        # 9. an isolation already in force: cost so far
        so_far = None
        row = self.svc.oltp.con().execute("SELECT id, level, ts_active FROM iso_action WHERE device_id=? AND state='active'",
                                          (device_id,)).fetchone()
        if row and row["ts_active"]:
            h = (time.time() - row["ts_active"]) / 3600
            lv = levels.get(row["level"], {})
            so_far = {"id": row["id"], "level": row["level"], "hours": round(h, 2),
                      "inr": round(lv.get("one_off_inr", 0) + lv.get("per_hour_inr", 0) * h)}

        sample = list(down.values())[: int(cfg["map_points"])]
        return {
            "device": {**me, "class": cls, "target": self.cls_dom.get(cls, "grid"), "criticality": d.get("criticality"),
                       "sldc_code": d.get("sldc_code")},
            "links": links, "links_total": links_total, "is_control_point": cls in self.hubs,
            "route": [nodes[i] for i in route_ids if i in nodes],
            "site": {**site, "links": site_links[:200], "fed_by_sector": fed_by_sector,
                     "fed_lowest_backup": sorted((s for s in fed if s.get("backup_hours") is not None),
                                                 key=lambda s: s["backup_hours"])[:8]},
            "downstream": {"total": len(down), "by_class": by_class, "consumers": consumers,
                           "capped": len(down) >= cfg["max_downstream"],
                           "sample": [{"id": r["device_id"], "type": r["class"], "lon": r["lon"], "lat": r["lat"],
                                       "target": self.cls_dom.get(r["class"], "grid")} for r in sample]},
            "substitutes": subs, "substitute_rule": mode,
            "crew": crew, "levels": levels, "cost_so_far": so_far,
            "cost_basis": ccfg["basis"], "currency": ccfg["currency"],
            "power": "No isolation level disconnects load: supply continues; visibility, remote control or a service is what is lost.",
        }
