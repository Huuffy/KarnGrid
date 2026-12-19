"""S31 Asset register: every piece of hardware on all four targets plus the grid, one
filterable list with per-field provenance, CVE/KEV status, isolation state and an audited CSV export.

Sites (locations) are real where the fleet places a device on a real OSM/CEA site; device attributes (make/model
from real CSAF products, firmware, ports, credentials) are simulated. The register says so on every row.
"""
from __future__ import annotations

import csv
import io
import time
from typing import Any

import httpx
from fastapi import Depends, FastAPI, HTTPException, Query as Q
from fastapi.responses import Response

from karna_common.audit import AuditLog
from karna_common.auth import Principal, require
from karna_common.lake import LakeReader, Query, domains_config
from karna_common.service_auth import service_headers
from karna_common.settings import SERVICE_PORTS

LIST_COLS = ["device_id", "class", "name", "site_type", "site_id", "region", "sldc_code", "lon", "lat", "criticality",
             "purdue_level", "network_zone", "vendor", "model", "firmware_version", "firmware_signed", "patch_lag_days",
             "eol", "protocols", "insecure_protocol_count", "internet_exposed", "default_creds_changed",
             "vendor_remote_access", "country_of_origin", "prior_reference_country", "iec62443_certified",
             "sbom_available", "cve_count", "responsible_crew_id", "live"]
FLAGS = {
    "exposed": "internet_exposed",
    "default_creds": "NOT default_creds_changed",
    "prior_ref": "prior_reference_country",
    "eol": "eol",
    "unsigned_fw": "NOT firmware_signed",
    "vendor_remote": "vendor_remote_access",
    "has_cves": "cve_count > 0",
    "live": "live",
}
SORTS = {"criticality": "criticality DESC, cve_count DESC, device_id", "cves": "cve_count DESC, criticality DESC, device_id",
         "patch_lag": "patch_lag_days DESC NULLS LAST, device_id", "id": "device_id"}
PROVENANCE = {
    "location": "real site (OpenStreetMap / CEA / Grid-India) the simulated device is placed on",
    "make_model": "real vendor/product from CSAF advisories",
    "cves": "real CVE links via CSAF product match; KEV from the CISA catalogue",
    "attributes": "simulated (firmware, ports, credentials, certificates, dates) from config/fleet_spec.yaml",
}


def register(app: FastAPI, lake: LakeReader, audit: AuditLog, incidents_url: str | None = None) -> None:
    cfg = domains_config()
    cls_dom: dict[str, str] = cfg["device_class"]
    targets = list(cfg["targets"])
    inc = incidents_url or f"http://127.0.0.1:{SERVICE_PORTS['incidents']}"
    cache: dict[Any, tuple[float, Any]] = {}

    def cached(key: Any, ttl: float, fn: Any) -> Any:
        hit = cache.get(key)
        if hit and time.time() - hit[0] < ttl:
            return hit[1]
        v = fn()
        cache[key] = (time.time(), v)
        return v

    def kev_cves() -> list[str]:
        return cached("kev", 3600, lambda: sorted(r["cve"] for r in lake.sql_public("SELECT cve FROM cyber__kev")))

    def kev_devices(p: Principal) -> set[str]:
        def f() -> set[str]:
            kev = kev_cves()
            out: set[str] = set()
            for i in range(0, len(kev), 500):
                chunk = kev[i:i + 500]
                out |= {r["device_id"] for r in lake.sql_scoped(
                    "fleet__device_vulnerability", p.scope, "DISTINCT device_id",
                    tail=f"AND cve IN ({','.join('?' * len(chunk))})", params=chunk)}
            return out
        return cached(("kevdev", p.scope.level, p.scope.code), 600, f)

    def isolation() -> dict[str, str] | None:
        def f() -> dict[str, str] | None:
            try:
                r = httpx.get(f"{inc}/internal/isolation/active", headers=service_headers("assets", "incidents"), timeout=3)
                return r.json()["devices"] if r.status_code == 200 else None
            except Exception:
                return None
        return cached("iso", 5, f)

    def where(p: Principal, domain: str | None, cls: str | None, sldc: str | None, q: str | None,
              flags: list[str], cf: dict[str, Any] | None = None) -> tuple[str, list[Any]]:
        w, params = "TRUE", []
        cf = cf or {}
        for col, key in (("region", "region"), ("vendor", "vendor"), ("site_type", "site_type")):
            if cf.get(key):
                w += f" AND {col} = ?"
                params.append(cf[key])
        if cf.get("model"):
            w += " AND model ILIKE ?"
            params.append(f"%{cf['model']}%")
        if cf.get("min_cves") is not None:
            w += " AND cve_count >= ?"
            params.append(int(cf["min_cves"]))
        if cf.get("max_cves") is not None:
            w += " AND cve_count <= ?"
            params.append(int(cf["max_cves"]))
        if cf.get("crit") is not None:
            w += " AND criticality = ?"
            params.append(int(cf["crit"]))
        if cf.get("isolated"):
            ids = sorted((isolation() or {}).keys())
            if not ids:
                return "FALSE", []
            w += f" AND device_id IN ({','.join('?' * len(ids))})"
            params += ids
        if domain:
            if domain not in targets:
                raise HTTPException(422, detail=f"domain must be one of {targets}")
            cl = [c for c, d in cls_dom.items() if d == domain]
            w += f" AND class IN ({','.join('?' * len(cl))})"
            params += cl
        if cls:
            w += " AND class = ?"
            params.append(cls)
        if sldc:
            w += " AND sldc_code = ?"
            params.append(sldc)
        if q:
            w += " AND (device_id ILIKE ? OR name ILIKE ? OR vendor ILIKE ? OR model ILIKE ? OR site_id ILIKE ?)"
            params += [f"%{q}%"] * 5
        for f in flags:
            if f == "kev":
                ids = sorted(kev_devices(p))
                if not ids:
                    return "FALSE", []
                w += f" AND device_id IN ({','.join('?' * len(ids))})"
                params += ids
            elif f in FLAGS:
                w += f" AND ({FLAGS[f]})"
            else:
                raise HTTPException(422, detail=f"unknown flag {f}; use {sorted([*FLAGS, 'kev'])}")
        return w, params

    def decorate(rows: list[dict[str, Any]], p: Principal) -> None:
        iso = isolation()
        kev = kev_devices(p)
        for r in rows:
            r["domain"] = cls_dom.get(r["class"], "grid")
            r["kev"] = r["device_id"] in kev
            r["isolation"] = (iso or {}).get(r["device_id"]) if iso is not None else "unavailable"

    @app.get("/register")
    def register_list(domain: str | None = None, cls: str | None = Q(None, alias="class"), sldc: str | None = None,
                      q: str | None = Q(None, max_length=80), flag: list[str] = Q(default=[]),
                      region: str | None = None, vendor: str | None = Q(None, max_length=120), model: str | None = Q(None, max_length=80),
                      site_type: str | None = None, min_cves: int | None = Q(None, ge=0), max_cves: int | None = Q(None, ge=0),
                      crit: int | None = Q(None, ge=1, le=5), isolated: bool = False,
                      sort: str = Q("criticality", pattern="^(criticality|cves|patch_lag|id)$"),
                      limit: int = Q(100, ge=1, le=1000), offset: int = Q(0, ge=0),
                      p: Principal = Depends(require("asset:read"))) -> dict[str, Any]:
        cf = dict(region=region, vendor=vendor, model=model, site_type=site_type, min_cves=min_cves, max_cves=max_cves,
                  crit=crit, isolated=isolated)
        w, params = where(p, domain, cls, sldc, q, flag, cf)
        total = lake.sql_scoped("fleet__device", p.scope, "count(*) AS n", tail=f"AND {w}", params=params)[0]["n"]
        rows = lake.scoped("fleet__device", p.scope, Query(columns=LIST_COLS, where=w, params=params,
                                                             order_by=SORTS[sort], limit=limit, offset=offset))
        decorate(rows, p)
        return {"total": total, "offset": offset, "items": rows, "provenance": PROVENANCE}

    @app.get("/register/options")
    def options(domain: str | None = None, p: Principal = Depends(require("asset:read"))) -> dict[str, Any]:
        """Values for the register's column filters, counted in the caller's scope (and target, if given)."""
        def f() -> dict[str, Any]:
            w, params = where(p, domain, None, None, None, [])
            q = lambda sel, grp, lim=500: lake.sql_scoped("fleet__device", p.scope, sel, params=params,  # noqa: E731
                                                          tail=f"AND {w} GROUP BY {grp} ORDER BY n DESC LIMIT {lim}")
            return {"classes": [{"value": r["class"], "n": r["n"]} for r in q("class, count(*) AS n", "class")],
                    "areas": [{"value": r["sldc_code"], "region": r["region"], "n": r["n"]}
                              for r in q("sldc_code, region, count(*) AS n", "sldc_code, region") if r["sldc_code"]],
                    "regions": [{"value": r["region"], "n": r["n"]} for r in q("region, count(*) AS n", "region") if r["region"]],
                    "vendors": [{"value": r["vendor"], "n": r["n"]} for r in q("vendor, count(*) AS n", "vendor", 300) if r["vendor"]],
                    "site_types": [{"value": r["site_type"], "n": r["n"]} for r in q("site_type, count(*) AS n", "site_type") if r["site_type"]],
                    "criticality": [{"value": r["criticality"], "n": r["n"]} for r in q("criticality, count(*) AS n", "criticality")]}
        return cached(f"opts:{p.scope.level.value}:{p.scope.code}:{domain}", 600, f)

    @app.get("/register/facets")
    def facets(domain: str | None = None, p: Principal = Depends(require("asset:read"))) -> dict[str, Any]:
        w, params = where(p, domain, None, None, None, [])
        sel = ("class, count(*) AS n, sum(live::INT) AS live, sum((cve_count > 0)::INT) AS with_cves, "
               "sum(internet_exposed::INT) AS exposed, sum((NOT default_creds_changed)::INT) AS default_creds, "
               "sum(prior_reference_country::INT) AS prior_ref, sum(eol::INT) AS eol, "
               "sum((NOT firmware_signed)::INT) AS unsigned_fw")
        rows = lake.sql_scoped("fleet__device", p.scope, sel, tail=f"AND {w} GROUP BY class ORDER BY n DESC", params=params)
        by_dom: dict[str, dict[str, int]] = {}
        for r in rows:
            d = by_dom.setdefault(cls_dom.get(r["class"], "grid"), {})
            for k, v in r.items():
                if k != "class":
                    d[k] = d.get(k, 0) + int(v or 0)
        kev = kev_devices(p)
        return {"classes": rows, "domains": by_dom, "kev_devices": len(kev), "labels": {k: v["label"] for k, v in cfg["targets"].items()},
                "isolated": len(isolation() or {}), "provenance": PROVENANCE}

    @app.get("/register/export.csv")
    def export(domain: str | None = None, cls: str | None = Q(None, alias="class"), sldc: str | None = None,
               q: str | None = Q(None, max_length=80), flag: list[str] = Q(default=[]),
               region: str | None = None, vendor: str | None = Q(None, max_length=120), model: str | None = Q(None, max_length=80),
               site_type: str | None = None, min_cves: int | None = Q(None, ge=0), max_cves: int | None = Q(None, ge=0),
               crit: int | None = Q(None, ge=1, le=5), isolated: bool = False,
               p: Principal = Depends(require("asset:read"))) -> Response:
        cf = dict(region=region, vendor=vendor, model=model, site_type=site_type, min_cves=min_cves, max_cves=max_cves,
                  crit=crit, isolated=isolated)
        w, params = where(p, domain, cls, sldc, q, flag, cf)
        rows = lake.scoped("fleet__device", p.scope, Query(columns=LIST_COLS, where=w, params=params,
                                                             order_by=SORTS["id"], limit=50000))
        decorate(rows, p)
        buf = io.StringIO()
        cols = ["domain", *LIST_COLS, "kev", "isolation"]
        wr = csv.DictWriter(buf, fieldnames=cols, extrasaction="ignore")
        wr.writeheader()
        wr.writerows(rows)
        audit.append(p.username, "register.export", detail={"rows": len(rows), "domain": domain, "class": cls,
                                                            "sldc": sldc, "flags": flag})
        return Response(buf.getvalue(), media_type="text/csv",
                        headers={"Content-Disposition": 'attachment; filename="karna_asset_register.csv"'})

    @app.get("/exposure/new-kev")
    def new_kev(days: int | None = Q(None, ge=1, le=3650, description="only KEV added in the last N days; omit for all"),
                p: Principal = Depends(require("asset:read"))) -> dict[str, Any]:
        """Known-exploited CVEs (CISA KEV) added in the last `days` of the catalogue that hit devices in scope, by
        target: what to patch first this week. Window is relative to the catalogue's latest entry (data as-of)."""
        cols = ("SELECT cve, vendor_project, product, vulnerability_name, date_added, due_date, "
                "known_ransomware_campaign_use FROM cyber__kev")
        kev = lake.sql_public(cols + " WHERE date_added >= (SELECT max(date_added) FROM cyber__kev) - (? * INTERVAL 1 DAY)",
                              [days]) if days else lake.sql_public(cols)
        as_of = lake.sql_public("SELECT max(date_added) AS d FROM cyber__kev")[0]["d"]
        out = []
        if kev:
            cves = [k["cve"] for k in kev]
            hits = lake.sql_scoped("fleet__device_vulnerability", p.scope, "cve, device_id",
                                   tail=f"AND cve IN ({','.join('?' * len(cves))})", params=cves)
            by_cve: dict[str, set[str]] = {}
            for h in hits:
                by_cve.setdefault(h["cve"], set()).add(h["device_id"])
            ids = sorted({d for s in by_cve.values() for d in s})
            cls = {}
            for i in range(0, len(ids), 500):
                chunk = ids[i:i + 500]
                for r in lake.sql_scoped("fleet__device", p.scope, "device_id, class",
                                         tail=f"AND device_id IN ({','.join('?' * len(chunk))})", params=chunk):
                    cls[r["device_id"]] = r["class"]
            for k in kev:
                devs = by_cve.get(k["cve"], set())
                if not devs:
                    continue
                dom: dict[str, int] = {}
                for d in devs:
                    x = cls_dom.get(cls.get(d, ""), "grid")
                    dom[x] = dom.get(x, 0) + 1
                out.append(k | {"devices": len(devs), "by_domain": dom, "sample_devices": sorted(devs)[:10]})
        out.sort(key=lambda x: -x["devices"])
        return {"as_of": str(as_of), "days": days, "kev_in_window": len(kev), "items": out[:50]}

    @app.post("/devices/locate")
    def locate(body: dict[str, Any], p: Principal = Depends(require("asset:read"))) -> dict[str, Any]:
        """Coordinates for a batch of device ids (map of active campaigns / failure clusters). Out-of-scope ids are
        simply absent."""
        ids = [str(x) for x in (body.get("ids") or [])][:2000]
        if not ids:
            return {"devices": []}
        rows = lake.sql_scoped("fleet__device", p.scope, "device_id, class, lon, lat, sldc_code, name",
                               tail=f"AND device_id IN ({','.join('?' * len(ids))})", params=ids)
        for r in rows:
            r["domain"] = cls_dom.get(r["class"], "grid")
        return {"devices": rows}

    @app.get("/attacks/library")
    def attack_library(domain: str | None = None, p: Principal = Depends(require("asset:read"))) -> dict[str, Any]:
        """Real attacks on the four targets and the grid (config/real_attacks.yaml) with, for each, the live count of
        our own devices that share the weakness it used, and ATT&CK technique names (revoked ids mapped to current)."""
        import yaml
        from karna_common.settings import ROOT
        raw = yaml.safe_load((ROOT / "config" / "real_attacks.yaml").read_text(encoding="utf-8"))
        lib, live_demo = raw["attacks"], raw.get("live_demo", [])
        if domain:
            lib = [a for a in lib if a["target"] == domain]
        narr = yaml.safe_load((ROOT / "config" / "scenario_narration.yaml").read_text(encoding="utf-8")) or {}
        for a in lib:
            sc = (a.get("replay") or {}).get("scenario")
            if sc in narr:
                a["replay"]["narration"] = narr[sc]
        tech = {r["technique_id"]: r["name"] for r in lake.sql_public("SELECT technique_id, name FROM cyber__attack_ics_technique")}
        moved = {r["old_id"]: r["new_id"] for r in lake.sql_public(
            "SELECT old_id, new_id FROM cyber__attack_ics_revoked_map WHERE change = 'revoked' AND new_id IS NOT NULL")}
        for a in lib:
            for s in a["steps"]:
                t = s.get("technique")
                if t:
                    s["technique_name"] = tech.get(t)
                    s["technique_current"] = moved.get(t, t)
            ex = a.get("exposure") or {}
            classes = [c for c in ex.get("classes", []) if c in cls_dom]
            base, prm = where(p, ex.get("domain"), None, None, None, [])
            if classes:
                base += f" AND class IN ({','.join('?' * len(classes))})"
                prm += classes
            total = lake.sql_scoped("fleet__device", p.scope, "count(*) AS n", tail=f"AND {base}", params=prm)[0]["n"]
            wf, pf = where(p, ex.get("domain"), None, None, None, ex.get("flags", []))
            if classes:
                wf += f" AND class IN ({','.join('?' * len(classes))})"
                pf += classes
            weak = lake.sql_scoped("fleet__device", p.scope, "count(*) AS n", tail=f"AND {wf}", params=pf)[0]["n"]
            a["exposure_live"] = {"devices": int(total), "with_weakness": int(weak), "flags": ex.get("flags", []),
                                  "classes": classes}
        for c in live_demo:
            c["narration"] = narr.get(c["scenario"])
        return {"attacks": lib, "live_demo": live_demo,
                "provenance": "real public incidents (sources listed); exposure counted live from the asset register"}

    @app.get("/register/{device_id}")
    def one(device_id: str, p: Principal = Depends(require("asset:read"))) -> dict[str, Any]:
        rows = lake.scoped("fleet__device", p.scope, Query(where="device_id = ?", params=[device_id], limit=1))
        if not rows:
            raise HTTPException(404, detail="not_found")
        d = rows[0]
        decorate([d], p)
        kev = set(kev_cves())
        cves = lake.scoped("fleet__device_vulnerability", p.scope, Query(
            columns=["cve", "advisory_id", "cvss_v3_base", "release_date", "via", "vex_status"],
            where="device_id = ?", params=[device_id], order_by="cvss_v3_base DESC NULLS LAST", limit=200))
        for c in cves:
            c["kev"] = c["cve"] in kev
        crew = None
        if d.get("responsible_crew_id"):
            cr = lake.scoped("fleet__crew", p.scope, Query(columns=["crew_id", "org_unit_id", "skills", "base_lon", "base_lat"],
                                                            where="crew_id = ?", params=[d["responsible_crew_id"]], limit=1))
            crew = cr[0] if cr else None
        return {"device": d, "cves": cves, "crew": crew, "provenance": PROVENANCE}
