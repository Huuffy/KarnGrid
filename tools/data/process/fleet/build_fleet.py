"""WP-D3: deterministic synthetic IoT/OT fleet on the REAL asset base.

Anchors (real): 17,125 OSM substations (voltage/owner inferred), 47,985 lines, 461k towers >= 400 kV, 86,123
essential sites with feeding substation + backup hours, 201k places, 37 SLDCs / 72 DISCOMs / 11 PGCIL regions,
29,413 CSAF products (real vendors, models, CPEs) + 15,482 CSAF vulnerabilities with release dates.
Synthetic (labelled provenance=synthetic): which devices exist where, firmware versions, patch lag, exposure,
credentials, network topology inside sites, feeders/DTs, org units, crews and rosters (synthetic people only).

Outputs: data/processed/fleet/<table>/part-0.parquet (+ _schema/_manifest/_validation.json), sorted, ZSTD.
Usage: .venv/Scripts/python -I tools/data/process/fleet/build_fleet.py [--seed 2026]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import time
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

import duckdb
import numpy as np
import pandas as pd
import pyarrow as pa
import pyarrow.parquet as pq
import yaml

ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(ROOT / "libs" / "security" / "src"))
from karna_security.fieldcrypto import FieldCrypto, mask_phone  # noqa: E402

OUT = ROOT / "data" / "processed" / "fleet"
DB = ROOT / "store" / "karna.duckdb"
TODAY = date(2026, 10, 31)
VERSION = "fleet-1.0"

SPEC = yaml.safe_load((ROOT / "config" / "fleet_spec.yaml").read_text(encoding="utf-8"))
CLASSES = {k: (v["purdue"], v["zone"], v["protocols"], v["csaf_product_regex"], v["base_criticality"]) for k, v in SPEC["classes"].items()}
SECURE_VARIANT = SPEC["secure_variant"]
PORTS = SPEC["protocol_ports"]
OT_VENDORS = SPEC["ot_vendor_dirichlet"]
CLASS_VENDOR_POOL = SPEC["class_vendor_pool"]
COUNTRY = SPEC["vendor_country"]
PRIOR_REFERENCE_COUNTRIES = set(SPEC["prior_reference_countries"])
FIRST, LAST = SPEC["synthetic_names"]["first"], SPEC["synthetic_names"]["last"]
D, GR, ES, SC, OG = SPEC["device"], SPEC["grid"], SPEC["essential"], SPEC["smart_city"], SPEC["org"]


def h(*parts) -> str:
    return hashlib.sha256("|".join(map(str, parts)).encode()).hexdigest()


def write(name: str, df: pd.DataFrame, sort: list[str], desc: dict[str, str], sources: list[str], prov: str = "synthetic") -> None:
    d = OUT / name
    d.mkdir(parents=True, exist_ok=True)
    for f in d.glob("*.parquet"):
        f.unlink()
    df = df.sort_values(sort, kind="stable").reset_index(drop=True)
    pq.write_table(pa.Table.from_pandas(df, preserve_index=False), d / "part-0.parquet", compression="zstd",
                   compression_level=9, row_group_size=128_000)
    (d / "_schema.json").write_text(json.dumps({"columns": {c: {"type": str(df[c].dtype), "description": desc.get(c, "")}
                                                            for c in df.columns}, "sort": sort}, indent=1), encoding="utf-8")
    (d / "_manifest.json").write_text(json.dumps({"dataset": f"fleet/{name}", "provenance": prov, "generator": "tools/data/process/fleet/build_fleet.py",
                                                  "transform_version": VERSION, "seed": SEED, "real_anchors": sources,
                                                  "rows": len(df), "created_at": datetime.now(timezone.utc).isoformat(),
                                                  "licence": "derived (synthetic) — anchors keep their own licences"}, indent=1), encoding="utf-8")
    checks = {"rows_gt_0": len(df) > 0, "no_null_ids": bool(df[sort[0]].notna().all())}
    if {"lon", "lat"} <= set(df.columns):
        ok = df["lon"].between(67, 98.5) & df["lat"].between(5.5, 37.5)
        checks["india_bbox"] = bool(ok.mean() > 0.999)
    (d / "_validation.json").write_text(json.dumps({"pass": all(checks.values()), "checks": checks, "rows": len(df)}, indent=1), encoding="utf-8")
    print(f"  fleet/{name}: {len(df):,} rows  {'PASS' if all(checks.values()) else 'FAIL'}", flush=True)


def main() -> int:
    global SEED
    ap = argparse.ArgumentParser()
    ap.add_argument("--seed", type=int, default=2026)
    a = ap.parse_args()
    SEED = a.seed
    rng = np.random.default_rng(SEED)
    con = duckdb.connect(str(DB), read_only=True, config={"memory_limit": "2GB", "threads": 4})
    q = lambda s: con.execute(s).df()  # noqa: E731
    t0 = time.time()

    subs = q("SELECT id, name, lon, lat, region, sldc_code, state_code, voltage_kv, owner, owner_entity FROM grid__substations "
             "WHERE region IS NOT NULL OR sldc_code IS NOT NULL")
    sites = q("SELECT id, sector, kind, name, lon, lat, region, sldc_code, feeder_substation_id, backup_hours, beds "
              "FROM grid__essential_sites")
    lines = q("SELECT id, from_substation_id, to_substation_id, voltage_kv, length_km, region, sldc_code, inter_state "
              "FROM grid__lines WHERE from_substation_id IS NOT NULL AND to_substation_id IS NOT NULL")
    towers = q("SELECT id, lon, lat, region, sldc_code, line_voltage_kv FROM grid__towers_ge400kv")
    places = q("SELECT id, name, place, population, lon, lat, region, sldc_code, state_code FROM grid__places "
               "WHERE place IN ('city','town')")
    sldc = q("SELECT code, state_ut, rldc, lat, lon FROM ref__sldc")
    rldc = q("SELECT id, region, name, lat, lon FROM ref__rldc")
    nldc = q("SELECT id, name, lat, lon FROM ref__nldc")
    discom = q("SELECT name, sldc_code FROM ref__discom WHERE sldc_code IS NOT NULL")
    pgr = q("SELECT region, hq_city, grid_region FROM ref__powergrid_region")
    prod = q("SELECT p.advisory_id, p.product_id, p.vendor, p.product, p.full_name, p.cpe, a.published "
             "FROM cyber__csaf_product p JOIN cyber__csaf_advisory a USING (advisory_id) WHERE p.vendor IS NOT NULL AND p.product IS NOT NULL")
    vulns = q("SELECT advisory_id, cve, cvss_v3_base, release_date, known_affected FROM cyber__csaf_vulnerability WHERE cve IS NOT NULL")
    print(f"loaded anchors in {time.time()-t0:.1f}s: {len(subs):,} substations, {len(sites):,} sites, {len(prod):,} CSAF products", flush=True)

    subs["voltage_kv"] = subs["voltage_kv"].fillna(33.0)
    subs["name"] = subs["name"].fillna("")
    sites["name"] = sites["name"].fillna("")
    sites["beds"] = sites["beds"].fillna(0)
    places = places.dropna(subset=["name"])
    subs["region"] = subs["region"].fillna(subs["sldc_code"].map(sldc.set_index("code")["rldc"]).str.replace("LDC", ""))

    # ---------------- product candidates per (class, vendor) ----------------
    prod["published"] = pd.to_datetime(prod["published"], utc=True, errors="coerce").dt.date
    cand: dict[tuple[str, str], pd.DataFrame] = {}

    def products_for(cls: str, vendor: str) -> pd.DataFrame:
        k = (cls, vendor)
        if k not in cand:
            pv = prod[prod["vendor"] == vendor]
            m = pv[pv["product"].str.contains(CLASSES[cls][3], regex=True, na=False)]
            cand[k] = (m if len(m) else pv).drop_duplicates("product").head(SPEC["csaf_candidates_per_vendor_class"])
        return cand[k]

    devices: list[dict] = []

    def add(cls: str, site_type: str, site_id: str, name: str, lon: float, lat: float, region, sldc_code, crit: int,
            live: bool, vendor: str | None = None, extra: dict | None = None) -> str:
        purdue, zone, protos, _, base_crit = CLASSES[cls]
        if vendor is None:
            pool = CLASS_VENDOR_POOL.get(cls)
            if pool:
                vendor = pool[int(rng.integers(len(pool)))]
            else:
                names = list(OT_VENDORS)
                p = rng.dirichlet(np.array(list(OT_VENDORS.values()), dtype=float))
                vendor = names[int(rng.choice(len(names), p=p))]
        did = f"DEV-{cls[:4].upper()}-{h(SEED, cls, site_id, len(devices))[:10]}"
        cands = products_for(cls, vendor) if not vendor.endswith("(IN)") and "no CSAF" not in vendor else pd.DataFrame()
        if len(cands):
            pr = cands.iloc[int(rng.integers(len(cands)))]
            model, product_key, cpe = pr["product"], pr["full_name"], pr["cpe"]
        else:
            model, product_key, cpe = f"{vendor.split(' (')[0]} {cls.replace('_', ' ')} gen-{int(rng.integers(*D["fallback_model_gen_range"]))}", None, None
        patch_lag = int(min(rng.lognormal(np.log(D["patch_lag_lognormal_median_days"]), D["patch_lag_sigma"]), D["patch_lag_cap_days"]))
        eol = bool(rng.random() < D["eol_p"])
        fw_date = TODAY - timedelta(days=patch_lag + (int(rng.integers(*D["eol_extra_age_days"])) if eol else 0))
        secured = {p: bool(rng.random() < (D["secured_p_iec104_dnp3"] if p in D["secure_legacy_protocols"] else D["secured_p_other"])) for p in protos}
        exposed_p = D["exposed_p"]["edge"] if zone in D["edge_zones"] else D["exposed_p"]["dmz_cloud"] if zone in D["dmz_zones"] else D["exposed_p"]["other"]
        country = COUNTRY.get(vendor, "IN" if vendor.endswith("(IN)") else "US")
        dev = {
            "device_id": did, "class": cls, "site_type": site_type, "site_id": site_id, "name": name,
            "lon": float(lon), "lat": float(lat), "region": region, "sldc_code": sldc_code,
            "purdue_level": float(purdue), "network_zone": zone, "criticality": int(np.clip(crit or base_crit, 1, 5)),
            "vendor": vendor, "model": model, "csaf_product": product_key, "cpe": cpe,
            "firmware_version": ".".join(str(int(rng.integers(*r))) for r in D["firmware_version_ranges"]),
            "firmware_date": fw_date, "firmware_sha256": h("fw", vendor, model, fw_date),
            "firmware_signed": bool(rng.random() < D["firmware_signed_p"]), "patch_lag_days": patch_lag, "eol": eol,
            "protocols": ",".join(protos), "protocols_secured": ",".join(f"{p}:{int(s)}" for p, s in secured.items()),
            "insecure_protocol_count": int(sum(not s for s in secured.values())),
            "open_ports": ",".join(str(PORTS[p]) for p in protos if PORTS.get(p)) + ("" if rng.random() > D["telnet_open_p"] else f",{PORTS.get('telnet', 23)}"),
            "default_creds_changed": bool(rng.random() < D["default_creds_changed_p"]), "internet_exposed": bool(rng.random() < exposed_p),
            "vendor_remote_access": bool(rng.random() < (D["vendor_remote_access_p"]["le_purdue3"] if purdue <= 3 else D["vendor_remote_access_p"]["above"])),
            "logging_capable": bool(rng.random() < (D["logging_capable_p"]["ge_purdue2"] if purdue >= 2 else D["logging_capable_p"]["below"])),
            "ntp_source": str(rng.choice(list(D["ntp_sources"]), p=list(D["ntp_sources"].values()))),
            "country_of_origin": country, "prior_reference_country": country in PRIOR_REFERENCE_COUNTRIES,
            "trusted_source": bool(country not in PRIOR_REFERENCE_COUNTRIES or rng.random() < D["trusted_if_prior_reference_p"]),
            "lab_certificate": str(rng.choice(list(D["lab_certificates"]), p=list(D["lab_certificates"].values()))),
            "iec62443_certified": bool(rng.random() < (D["iec62443_p"]["le_purdue2"] if purdue <= 2 else D["iec62443_p"]["above"])),
            "sbom_available": bool(rng.random() < D["sbom_p"]), "hbom_available": bool(rng.random() < D["hbom_p"]),
            "live": bool(live), "provenance": "synthetic",
        }
        if extra:
            dev.update(extra)
        devices.append(dev)
        return did

    # ---------------- grid substations ----------------
    print("generating grid devices ...", flush=True)
    s = subs.reset_index(drop=True)
    pmu_sites = set(s[s.voltage_kv >= GR["pmu_min_kv"]].sample(n=min(GR["pmu_sites"], int((s.voltage_kv >= GR["pmu_min_kv"]).sum())), random_state=SEED)["id"])
    for r in s.itertuples(index=False):
        kv = r.voltage_kv
        crit = 5 if kv >= 400 else 4 if kv >= 220 else 3 if kv >= 132 else 2
        site = ("substation", r.id, r.region, r.sldc_code)
        if kv >= GR["rtu_min_kv"]:
            for i in range(GR["rtu_count"]["lt220"] if kv < 220 else GR["rtu_count"]["ge220"]):
                add("rtu", *site[:2], f"{r.name or r.id} RTU-{i+1}", r.lon, r.lat, r.region, r.sldc_code, crit, live=kv >= GR["rtu_live_kv"] or rng.random() < GR["rtu_live_p_below"])
        if kv >= GR["ied_min_kv"]:
            for i in range(int(rng.integers(*(GR["ied_range"]["ge400"] if kv >= 400 else GR["ied_range"]["lt400"])))):
                add("ied", *site[:2], f"{r.name or r.id} IED bay {i+1}", r.lon, r.lat, r.region, r.sldc_code, crit, live=i < GR["ied_live_per_site"])
            add("hmi", *site[:2], f"{r.name or r.id} station HMI", r.lon, r.lat, r.region, r.sldc_code, crit, live=False)
        if r.id in pmu_sites:
            for i in range(int(rng.integers(*GR["pmu_per_site"]))):
                add("pmu", *site[:2], f"{r.name or r.id} PMU-{i+1}", r.lon, r.lat, r.region, r.sldc_code, 5, live=True)
        if kv >= GR["transformer_monitor_min_kv"]:
            for i in range(int(rng.integers(*GR["transformer_monitor_range"]))):
                add("transformer_monitor", *site[:2], f"{r.name or r.id} ICT-{i+1} monitor", r.lon, r.lat, r.region,
                    r.sldc_code, crit, live=kv >= GR["transformer_live_kv"] or rng.random() < GR["transformer_live_p_below"])

    # ---------------- feeders, DTs, DT meters (distribution substations <= 132 kV) ----------------
    dist = s[s.voltage_kv <= GR["distribution_max_kv"]].reset_index(drop=True)
    feeders, dts = [], []
    for r in dist.itertuples(index=False):
        for f in range(int(rng.integers(*GR["feeders_per_substation"]))):
            fid = f"FDR-{h(r.id, f)[:10]}"
            feeders.append({"feeder_id": fid, "substation_id": r.id, "voltage_kv": GR["feeder_kv"]["le66"] if r.voltage_kv <= 66 else GR["feeder_kv"]["above"],
                            "region": r.region, "sldc_code": r.sldc_code, "lon": r.lon, "lat": r.lat, "provenance": "synthetic"})
            add("feeder_meter_agg", "feeder", fid, f"{r.name or r.id} feeder {f+1} meters (aggregate)", r.lon, r.lat,
                r.region, r.sldc_code, 2, live=rng.random() < GR["feeder_meter_live_p"],
                extra={"consumers_aggregated": int(rng.integers(*GR["consumers_per_feeder"]))})
            for d in range(int(rng.integers(*GR["dts_per_feeder"]))):
                dtid = f"DT-{h(fid, d)[:10]}"
                lon = r.lon + rng.normal(0, GR["dt_jitter_deg"])
                lat = r.lat + rng.normal(0, GR["dt_jitter_deg"])
                dts.append({"dt_id": dtid, "feeder_id": fid, "substation_id": r.id, "kva": int(rng.choice(GR["dt_kva"])),
                            "install_year": int(rng.integers(*GR["dt_install_year"])), "lon": lon, "lat": lat, "region": r.region,
                            "sldc_code": r.sldc_code, "provenance": "synthetic"})
                add("dt_meter", "dt", dtid, f"DT {dtid[-6:]} meter", lon, lat, r.region, r.sldc_code, 2, live=rng.random() < GR["dt_meter_live_p"])

    # ---------------- towers >= 400 kV: ~2k with IoT ----------------
    tw = towers.sample(n=min(GR["tower_iot_count"], len(towers)), random_state=SEED)
    for r in tw.itertuples(index=False):
        add("tower_iot", "tower", str(r.id), f"Tower {str(r.id)[-8:]} sensor", r.lon, r.lat, r.region, r.sldc_code, 3, live=True)

    # ---------------- control centres ----------------
    cc_rows = []
    for r in nldc.itertuples(index=False):
        cc_rows.append(("NLDC", "national", None, None, r.lon, r.lat, "NLDC"))
    for r in rldc.itertuples(index=False):
        cc_rows.append((f"RLDC:{r.region}", "region", r.region, None, r.lon, r.lat, r.id))
    for r in sldc.itertuples(index=False):
        reg = r.rldc.replace("LDC", "") if isinstance(r.rldc, str) else None
        cc_rows.append((f"SLDC:{r.code}", "area", reg, r.code, r.lon, r.lat, f"{r.state_ut.split(' (')[0]} SLDC"))
    cc_ids = {}
    for cid, lvl, reg, area, lon, lat, nm in cc_rows:
        ems = add("ems_scada", "control_centre", cid, f"{nm} EMS/SCADA", lon, lat, reg, area, 5, live=True)
        add("historian", "control_centre", cid, f"{nm} historian", lon, lat, reg, area, 4, live=True)
        add("hmi", "control_centre", cid, f"{nm} operator HMI", lon, lat, reg, area, 4, live=False)
        jh = add("jump_host", "control_centre", cid, f"{nm} DMZ jump host", lon, lat, reg, area, 4, live=True)
        vpn = add("vendor_vpn", "control_centre", cid, f"{nm} vendor VPN", lon, lat, reg, area, 4, live=False)
        cc_ids[cid] = {"ems": ems, "jump": jh, "vpn": vpn}

    # ---------------- DISCOM AMI head-ends ----------------
    sl = sldc.set_index("code")
    hes_by_area: dict[str, list[str]] = {}
    for r in discom.itertuples(index=False):
        if r.sldc_code not in sl.index:
            continue
        c = sl.loc[r.sldc_code]
        reg = c["rldc"].replace("LDC", "") if isinstance(c["rldc"], str) else None
        hid = add("ami_hes", "discom", f"DISCOM:{r.name}", f"{r.name} AMI head-end / MDM", c["lon"], c["lat"], reg, r.sldc_code, 5, live=True)
        hes_by_area.setdefault(r.sldc_code, []).append(hid)

    # ---------------- essential services ----------------
    print("generating essential-service devices ...", flush=True)
    for r in sites.itertuples(index=False):
        reg, area = r.region, r.sldc_code
        if r.sector == "water":
            if r.kind in ES["water_plc_kinds"]:
                for i in range(int(rng.integers(*ES["water_plc_range"]))):
                    add("water_plc", "essential_site", r.id, f"{r.name or r.kind} PLC-{i+1}", r.lon, r.lat, reg, area, 4, live=rng.random() < ES["water_plc_live_p"])
            elif rng.random() < ES["water_rtu_p"]:
                add("water_rtu", "essential_site", r.id, f"{r.name or 'Water tower'} level RTU", r.lon, r.lat, reg, area, 3, live=rng.random() < ES["water_rtu_live_p"])
        elif r.sector == "health":
            big = (r.beds or 0) >= ES["hospital_big_beds"] or bool(re.search(ES["hospital_big_name_regex"], r.name or ""))
            if big or rng.random() < ES["hospital_small_iomt_p"]:
                add("iomt_gateway", "essential_site", r.id, f"{r.name or 'Hospital'} IoMT gateway", r.lon, r.lat, reg, area, 4 if big else 3, live=big)
        elif r.sector == "telecom":
            add("telecom_controller", "essential_site", r.id, f"{r.name or r.kind} site controller", r.lon, r.lat, reg, area, 3, live=rng.random() < ES["telecom_live_p"])
        elif r.sector == "transport" and r.kind in ES["transport_kinds"] or (r.sector == "transport" and rng.random() < ES["transport_other_p"]):
            add("transport_scada", "essential_site", r.id, f"{r.name or r.kind} SCADA", r.lon, r.lat, reg, area, 4, live=r.kind in ES["transport_live_kinds"])
        elif r.sector == "cloud":
            for i in range(ES["cloud_workloads_per_dc"]):
                add("cloud_workload", "essential_site", r.id, f"{r.name or 'Data centre'} workload {i+1}", r.lon, r.lat, reg, area, 4, live=True)

    # ---------------- smart cities: top-100 cities by population (proxy for the SCM list; disclosed) + demo cities ----------------
    cities = places[places.place == "city"].sort_values("population", ascending=False, na_position="last").head(SC["top_n_cities"])
    for demo in SC["demo_cities"]:
        if demo not in set(cities.name):
            cities = pd.concat([cities, places[places.name == demo].head(1)])
    smart_cities = []
    for r in cities.itertuples(index=False):
        demo = r.name in SC["demo_cities"]
        cid = f"CITY:{r.id}"
        smart_cities.append({"city_id": cid, "name": r.name, "state_code": r.state_code, "region": r.region,
                             "sldc_code": r.sldc_code, "lon": r.lon, "lat": r.lat, "population": r.population,
                             "demo_city": demo, "list_basis": SC["list_basis"]})
        add("iccc_server", "smart_city", cid, f"{r.name} ICCC platform", r.lon, r.lat, r.region, r.sldc_code, 5, live=True)
        add("cloud_workload", "smart_city", cid, f"{r.name} municipal citizen portal", r.lon, r.lat, r.region, r.sldc_code, 4, live=demo)
        for i in range(SC["cameras"]["demo"] if demo else SC["cameras"]["other"]):
            add("cctv_nvr", "smart_city", cid, f"{r.name} camera/NVR {i+1}", r.lon + rng.normal(0, SC["jitter_deg"]), r.lat + rng.normal(0, SC["jitter_deg"]),
                r.region, r.sldc_code, 2, live=demo or i < SC["camera_live_other"])
        for i in range(SC["streetlights"]["demo"] if demo else SC["streetlights"]["other"]):
            add("streetlight_ccms", "smart_city", cid, f"{r.name} streetlight CCMS {i+1}", r.lon + rng.normal(0, SC["jitter_deg"]),
                r.lat + rng.normal(0, SC["jitter_deg"]), r.region, r.sldc_code, 2, live=demo)

    dev = pd.DataFrame(devices)
    dev["firmware_date"] = pd.to_datetime(dev["firmware_date"])
    print(f"devices: {len(dev):,} (live {int(dev.live.sum()):,}) in {time.time()-t0:.0f}s", flush=True)

    # ---------------- vulnerabilities: device's CSAF product -> advisory CVEs released after its firmware date ----------------
    print("correlating firmware -> CSAF -> CVE ...", flush=True)
    pmap = prod.drop_duplicates("full_name").set_index("full_name")["advisory_id"]
    pids = prod.groupby(["advisory_id", "full_name"])["product_id"].first()
    v = vulns.copy()
    v["release_date"] = pd.to_datetime(v["release_date"], utc=True, errors="coerce").dt.tz_localize(None)
    dv = dev[dev.csaf_product.notna()][["device_id", "csaf_product", "firmware_date", "eol"]].copy()
    dv["advisory_id"] = dv["csaf_product"].map(pmap)
    dv["product_id"] = [pids.get((a, p)) for a, p in zip(dv.advisory_id, dv.csaf_product)]
    j = dv.merge(v, on="advisory_id")
    aff = [pid in (ka if ka is not None else []) or ka is None or len(ka) == 0 for pid, ka in zip(j.product_id, j.known_affected)]
    j = j[np.array(aff, dtype=bool)]
    j = j[(j.release_date.isna()) | (j.release_date > j.firmware_date) | j.eol]
    dvul = j[["device_id", "cve", "advisory_id", "cvss_v3_base", "release_date"]].drop_duplicates(["device_id", "cve"]).copy()
    dvul["via"] = "csaf_product_tree"
    dvul["vex_status"] = "affected"
    dvul["first_seen"] = dvul["release_date"]
    dvul["provenance"] = "inferred"
    dvul = dvul.merge(dev[["device_id", "region", "sldc_code"]], on="device_id", how="left")
    dev["cve_count"] = dev.device_id.map(dvul.groupby("device_id").size()).fillna(0).astype(int)

    # ---------------- topology ----------------
    print("building topology ...", flush=True)
    edges = []
    for r in lines.itertuples(index=False):
        edges.append(("electrical", r.from_substation_id, r.to_substation_id, f"{r.voltage_kv or ''}kV", r.id, r.region, r.sldc_code))
    for r in sites[sites.feeder_substation_id.notna()].itertuples(index=False):
        edges.append(("supply", r.feeder_substation_id, r.id, r.sector, f"backup_h={r.backup_hours}", r.region, r.sldc_code))
    fdf = pd.DataFrame(feeders)
    dtdf = pd.DataFrame(dts)
    for r in fdf.itertuples(index=False):
        edges.append(("electrical", r.substation_id, r.feeder_id, f"{r.voltage_kv}kV feeder", None, r.region, r.sldc_code))
    for r in dtdf.itertuples(index=False):
        edges.append(("electrical", r.feeder_id, r.dt_id, "LT", None, r.region, r.sldc_code))
    # network: each device -> its site gateway (rtu / iccc / ems) -> SLDC EMS -> RLDC EMS -> NLDC EMS
    gw = dev[dev["class"].isin(["rtu", "iccc_server"])].drop_duplicates("site_id").set_index("site_id")["device_id"]
    # control hub by target: grid -> SLDC EMS; traffic / water -> nearest city ICCC in the state (fleet_spec control_hub)
    import yaml as _yaml
    hub_rule = SPEC.get("control_hub", {})
    cls_dom = _yaml.safe_load((ROOT / "config" / "domains.yaml").read_text(encoding="utf-8"))["device_class"]
    icc = dev[dev["class"] == "iccc_server"][["device_id", "lon", "lat", "sldc_code"]].reset_index(drop=True)
    icc_lon, icc_lat = icc.lon.to_numpy(), icc.lat.to_numpy()

    def nearest_iccc(lon: float, lat: float, area: str) -> str | None:
        if not len(icc):
            return None
        same = (icc.sldc_code == area).to_numpy()
        pool = same if same.any() else np.ones(len(icc), bool)
        d = (icc_lon - lon) ** 2 * np.cos(np.radians(lat)) ** 2 + (icc_lat - lat) ** 2
        d = np.where(pool, d, np.inf)
        return icc.device_id.iat[int(np.argmin(d))]
    for r in dev.itertuples(index=False):
        cls = r[1]
        if cls in ("ems_scada", "historian", "jump_host", "vendor_vpn", "hmi") and r.site_type == "control_centre":
            ems = cc_ids[r.site_id]["ems"]
            if r.device_id != ems:
                edges.append(("network", r.device_id, ems, "control_centre_lan", None, r.region, r.sldc_code))
            continue
        if cls in ("dt_meter", "feeder_meter_agg"):
            for hid in hes_by_area.get(r.sldc_code, [])[:1]:
                edges.append(("network", r.device_id, hid, "dlms_cellular", None, r.region, r.sldc_code))
            continue
        up = gw.get(r.site_id)
        if up and up != r.device_id:
            edges.append(("network", r.device_id, up, "site_lan", None, r.region, r.sldc_code))
        elif cls in ("rtu", "transport_scada", "water_plc", "water_rtu", "telecom_controller", "tower_iot", "pmu", "transformer_monitor", "iomt_gateway"):
            hub = hub_rule.get(cls_dom.get(cls, "grid"), "sldc_ems")
            ic = nearest_iccc(r.lon, r.lat, r.sldc_code) if hub == "city_iccc" else None
            if ic:
                label = "ntcip/wan" if cls_dom.get(cls) == "its" else "modbus/wan"
                edges.append(("control", r.device_id, ic, label, None, r.region, r.sldc_code))
            else:
                tgt = cc_ids.get(f"SLDC:{r.sldc_code}") or cc_ids.get(f"RLDC:{r.region}") or cc_ids["NLDC"]
                edges.append(("control", r.device_id, tgt["ems"], "iec104/wan", None, r.region, r.sldc_code))
        if r.vendor_remote_access:
            tgt = cc_ids.get(f"SLDC:{r.sldc_code}") or cc_ids["NLDC"]
            edges.append(("remote_access", tgt["vpn"], r.device_id, "vendor_vpn", None, r.region, r.sldc_code))
        if r.internet_exposed:
            edges.append(("exposure", "INTERNET", r.device_id, "internet", None, r.region, r.sldc_code))
    for code in sldc.code:
        a = cc_ids.get(f"SLDC:{code}")
        reg = sl.loc[code, "rldc"]
        b = cc_ids.get(f"RLDC:{reg.replace('LDC', '')}") if isinstance(reg, str) else cc_ids["NLDC"]
        if a and b:
            edges.append(("control", a["ems"], b["ems"], "iccp", None, None, code))
        if a:
            edges.append(("network", a["jump"], a["ems"], "dmz", None, None, code))
            edges.append(("exposure", "INTERNET", a["jump"], "corporate_wan", None, None, code))
    for reg in rldc.region:
        edges.append(("control", cc_ids[f"RLDC:{reg}"]["ems"], cc_ids["NLDC"]["ems"], "iccp", None, reg, None))
    topo = pd.DataFrame(edges, columns=["kind", "src", "dst", "label", "ref", "region", "sldc_code"])
    topo["edge_id"] = [f"E-{h(*x)[:12]}" for x in zip(topo.kind, topo.src, topo.dst, topo.label)]
    topo = topo.drop_duplicates("edge_id")

    # ---------------- org units, crews, rosters (synthetic people) ----------------
    print("org units, crews, rosters ...", flush=True)
    towns = places.dropna(subset=["sldc_code"])
    org, crews, roster = [], [], []
    crypto = FieldCrypto.from_dir(ROOT / "store" / "keys")

    def person(unit_id: str, k: int, role: str) -> None:
        nm = f"{FIRST[int(rng.integers(len(FIRST)))]} {LAST[int(rng.integers(len(LAST)))]}"
        phone = OG["phone_prefix"] + "".join(str(int(x)) for x in rng.integers(0, 10, 9))
        roster.append({"person_id": f"P-{h(unit_id, k)[:10]}", "crew_id": unit_id, "person_name": nm, "designation": role,
                       "phone_enc": crypto.encrypt(phone, "roster.phone"), "phone_bidx": crypto.blind_index(phone, "roster.phone"),
                       "phone_masked": mask_phone(phone), "shift": OG["shifts"][k % len(OG["shifts"])], "synthetic": True})

    for dname, area in discom.itertuples(index=False):
        tw_ = towns[towns.sldc_code == area].sort_values("population", ascending=False, na_position="last")
        if tw_.empty:
            continue
        n_sub = int((dist.sldc_code == area).sum())
        n_circ = int(np.clip(n_sub / max(1, (discom.sldc_code == area).sum()) / OG["substations_per_circle_per_discom"], *OG["circles_range"]))
        hq = tw_.iloc[0]
        did = f"OU-{h(dname)[:8]}"
        org.append({"org_unit_id": did, "owner": dname, "owner_kind": "discom", "level": "discom", "parent_id": None, "name": dname,
                    "town": hq["name"], "lon": hq.lon, "lat": hq.lat, "region": hq.region, "sldc_code": area})
        pick = tw_.head(max(n_circ * OG["towns_per_circle"], OG["towns_per_circle"]))
        for ci in range(n_circ):
            t_ = pick.iloc[ci % len(pick)]
            cid = f"{did}-C{ci}"
            org.append({"org_unit_id": cid, "owner": dname, "owner_kind": "discom", "level": "circle", "parent_id": did,
                        "name": f"{t_['name']} circle", "town": t_["name"], "lon": t_.lon, "lat": t_.lat, "region": t_.region, "sldc_code": area})
            for di in range(OG["divisions_per_circle"]):
                t2 = pick.iloc[(ci * 3 + di) % len(pick)]
                dvid = f"{cid}-D{di}"
                org.append({"org_unit_id": dvid, "owner": dname, "owner_kind": "discom", "level": "division", "parent_id": cid,
                            "name": f"{t2['name']} division", "town": t2["name"], "lon": t2.lon, "lat": t2.lat, "region": t2.region, "sldc_code": area})
                for si in range(OG["subdivisions_per_division"]):
                    sid = f"{dvid}-S{si}"
                    lon, lat = t2.lon + rng.normal(0, OG["subdivision_jitter_deg"]), t2.lat + rng.normal(0, OG["subdivision_jitter_deg"])
                    org.append({"org_unit_id": sid, "owner": dname, "owner_kind": "discom", "level": "subdivision", "parent_id": dvid,
                                "name": f"{t2['name']} sub-division {si+1}", "town": t2["name"], "lon": lon, "lat": lat,
                                "region": t2.region, "sldc_code": area})
                    crews.append({"crew_id": f"CR-{h(sid)[:10]}", "org_unit_id": sid, "base_lon": lon, "base_lat": lat,
                                  "skills": OG["skills"]["discom"], "region": t2.region, "sldc_code": area})
    # STU units at 220 kV+ substations (one per ~8), PGCIL units at 765 kV + sampled 400 kV
    for kind, sel, per, skills in (("stu", s[(s.voltage_kv >= OG["stu_min_kv"]) & (s.owner != "PGCIL")], OG["stu_every_nth"], OG["skills"]["stu"]),
                                   ("pgcil", s[(s.voltage_kv >= OG["pgcil_min_kv"]) & (s.owner == "PGCIL")], OG["pgcil_every_nth"], OG["skills"]["pgcil"])):
        for i, r in enumerate(sel.sample(frac=1, random_state=SEED).iloc[::per].itertuples(index=False)):
            uid = f"OU-{kind.upper()}-{h(r.id)[:8]}"
            owner = "POWERGRID" if kind == "pgcil" else f"STU {r.state_code}"
            org.append({"org_unit_id": uid, "owner": owner, "owner_kind": kind, "level": "maintenance_unit", "parent_id": None,
                        "name": f"{r.name or r.id} {'RTAMC' if kind == 'pgcil' else 'EHV'} maintenance", "town": None,
                        "lon": r.lon, "lat": r.lat, "region": r.region, "sldc_code": r.sldc_code})
            crews.append({"crew_id": f"CR-{h(uid)[:10]}", "org_unit_id": uid, "base_lon": r.lon, "base_lat": r.lat,
                          "skills": skills, "region": r.region, "sldc_code": r.sldc_code})
    crew_df = pd.DataFrame(crews)
    for r in crew_df.itertuples(index=False):
        for k in range(int(rng.integers(*OG["crew_size"]))):
            person(r.crew_id, k, OG["designations"][k % len(OG["designations"])])

    # responsible crew per device: nearest crew in the same SLDC (EHV skills for >= 220 kV sites)
    from scipy.spatial import cKDTree
    dev["responsible_crew_id"] = None
    for area, grp in dev.groupby("sldc_code"):
        cs = crew_df[crew_df.sldc_code == area]
        if cs.empty:
            continue
        tree = cKDTree(cs[["base_lon", "base_lat"]].to_numpy())
        _, idx = tree.query(grp[["lon", "lat"]].to_numpy())
        dev.loc[grp.index, "responsible_crew_id"] = cs.crew_id.to_numpy()[idx]

    # ---------------- write ----------------
    print("writing ...", flush=True)
    anchors = ["grid/substations", "grid/lines", "grid/towers_ge400kv", "grid/essential_sites", "grid/places", "ref/*",
               "cyber/csaf_product", "cyber/csaf_vulnerability", "cyber/csaf_advisory"]
    write("device", dev, ["device_id"], {"live": "streams telemetry in the simulator", "csaf_product": "real CSAF product name (vendor product tree)",
                                         "cpe": "real CPE where the CSAF tree has one"}, anchors)
    write("device_vulnerability", dvul, ["device_id", "cve"], {"via": "firmware product in CSAF tree, advisory released after firmware date (or EOL)"},
          ["cyber/csaf_*"], prov="inferred")
    write("topology_edge", topo, ["kind", "src", "dst"], {"kind": "electrical|supply|network|control|remote_access|exposure"}, anchors)
    write("feeder", fdf, ["feeder_id"], {}, ["grid/substations"])
    write("distribution_transformer", dtdf, ["dt_id"], {}, ["grid/substations"])
    write("org_unit", pd.DataFrame(org), ["org_unit_id"], {"town": "real OSM town"}, ["grid/places", "ref/discom"])
    write("crew", crew_df, ["crew_id"], {}, ["grid/places"])
    ros = pd.DataFrame(roster).merge(crew_df[["crew_id", "region", "sldc_code"]], on="crew_id", how="left")
    write("roster", ros, ["person_id"], {"person_name": "SYNTHETIC person", "phone_enc": "AES-GCM (store/keys/field.key)"}, [])
    write("smart_city", pd.DataFrame(smart_cities), ["city_id"], {"list_basis": "proxy list, disclosed"}, ["grid/places"], prov="inferred")
    print(f"done in {time.time()-t0:.0f}s", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
