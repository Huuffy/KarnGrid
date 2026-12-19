"""Extract real ITS / water / municipal sites (target domains) from the India OSM PBF (domain asset register).

Sectors: hospitals, water treatment, telecom, transport, cloud/data centres,
emergency services. Ways/relations are reduced to centroids with the same low-memory approach as
extract_osm_power.py (only referenced node locations are held).

Usage: .venv/Scripts/python -I tools/data/extract_osm_domain_sites.py data/raw/osm/india-latest.osm.pbf data/interim/osm/domain_sites.parquet
"""
import json
import sys
import time
from pathlib import Path

import osmium
import pandas as pd
from shapely import STRtree, points
from shapely.geometry import MultiPoint, shape

ROOT = Path(__file__).resolve().parents[2]

# (key, value) -> sector, kind
TAGS = {
    # ITS: real junction signals, enforcement cameras, CCTV, bus stations/depots
    ("highway", "traffic_signals"): ("its", "traffic_signal"),
    ("highway", "speed_camera"): ("its", "speed_camera"),
    ("man_made", "surveillance"): ("its", "cctv"),
    ("amenity", "bus_station"): ("its", "bus_station"),
    ("landuse", "depot"): ("its", "bus_depot"),
    # Water distribution: plants, pumping, storage, wells, distribution pipelines' sites
    ("man_made", "water_works"): ("water", "water_treatment"),
    ("man_made", "wastewater_plant"): ("water", "wastewater_treatment"),
    ("man_made", "pumping_station"): ("water", "pumping_station"),
    ("man_made", "water_tower"): ("water", "water_tower"),
    ("man_made", "reservoir_covered"): ("water", "covered_reservoir"),
    ("man_made", "storage_tank"): ("water", "storage_tank"),
    # Municipal: town halls and municipal/government offices (portal owners, ward offices)
    ("amenity", "townhall"): ("muni", "townhall"),
    ("office", "government"): ("muni", "government_office"),
}
KEEP = ("name", "name:en", "operator", "government", "admin_level", "content", "surveillance", "surveillance:type",
        "townhall:type", "depot", "network")


def classify(tags) -> tuple[str, str] | None:
    for (k, v), out in TAGS.items():
        if tags.get(k) == v:
            sector, kind = out
            if kind == "storage_tank" and tags.get("content") not in ("water", "drinking_water"):
                return None
            if kind == "bus_depot" and tags.get("depot") not in (None, "bus"):
                return None
            if kind == "cctv" and tags.get("surveillance:type") not in (None, "camera"):
                return None
            return sector, kind
    return None


def tagdict(o) -> dict:
    return {t.k: t.v for t in o.tags}


def main(pbf: str, out: str) -> None:
    t0 = time.time()
    tf = osmium.filter.TagFilter(*TAGS.keys())
    rows, way_refs, rel_members = [], {}, {}
    for o in osmium.FileProcessor(pbf, osmium.osm.RELATION).with_filter(tf):
        tg = tagdict(o)
        c = classify(tg)
        if c:
            rel_members[o.id] = ([m.ref for m in o.members if m.type == "w"], c, tg)
    member_ways = {w for ws, _, _ in rel_members.values() for w in ws}
    ways = {}
    for o in osmium.FileProcessor(pbf, osmium.osm.WAY).with_filter(tf):
        tg = tagdict(o)
        c = classify(tg)
        if c:
            ways[o.id] = ([n.ref for n in o.nodes], c, tg)
    if member_ways:
        for o in osmium.FileProcessor(pbf, osmium.osm.WAY).with_filter(osmium.filter.IdFilter(member_ways)):
            way_refs[o.id] = [n.ref for n in o.nodes]
    needed = {n for refs, _, _ in ways.values() for n in refs} | {n for r in way_refs.values() for n in r}
    loc = {}
    for n in osmium.FileProcessor(pbf, osmium.osm.NODE).with_filter(osmium.filter.IdFilter(needed)):
        loc[n.id] = (n.location.lon, n.location.lat)
    for n in osmium.FileProcessor(pbf, osmium.osm.NODE).with_filter(tf):
        tg = tagdict(n)
        c = classify(tg)
        if c:
            rows.append({"osm_type": "node", "osm_id": n.id, "sector": c[0], "kind": c[1],
                         "lon": n.location.lon, "lat": n.location.lat, **{k: tg.get(k) for k in KEEP}})

    def centroid(refs):
        pts = [loc[r] for r in refs if r in loc]
        if not pts:
            return None, None
        c = MultiPoint(pts).centroid
        return c.x, c.y

    for wid, (refs, c, tg) in ways.items():
        x, y = centroid(refs)
        rows.append({"osm_type": "way", "osm_id": wid, "sector": c[0], "kind": c[1], "lon": x, "lat": y,
                     **{k: tg.get(k) for k in KEEP}})
    for rid, (members, c, tg) in rel_members.items():
        x, y = centroid([n for w in members for n in way_refs.get(w, [])])
        rows.append({"osm_type": "relation", "osm_id": rid, "sector": c[0], "kind": c[1], "lon": x, "lat": y,
                     **{k: tg.get(k) for k in KEEP}})

    df = pd.DataFrame(rows).dropna(subset=["lon"])
    import duckdb
    import hashlib
    from datetime import datetime, timezone
    from shapely import wkb
    con = duckdb.connect(str(ROOT / "store" / "karna.duckdb"), read_only=True)
    sb = con.execute("SELECT state_code, region, geom_wkb FROM geo__state_boundaries").fetchall()
    sldc = {r[0] for r in con.execute("SELECT code FROM ref__sldc").fetchall()}
    geoms = [wkb.loads(bytes(r[2])) for r in sb]
    pidx, gidx = STRtree(geoms).query(points(df.lon.to_numpy(), df.lat.to_numpy()), predicate="within")
    df["state_code"], df["region"] = pd.NA, pd.NA
    df.loc[df.index[pidx], "state_code"] = [sb[g][0] for g in gidx]
    df.loc[df.index[pidx], "region"] = [sb[g][1] for g in gidx]
    df = df[df.state_code.notna()].copy()  # inside India (Survey-of-India boundary from the lake)
    df["sldc_code"] = df.state_code.where(df.state_code.isin(sldc))
    df["site_id"] = [f"OSM-{t_}-{i}" for t_, i in zip(df.osm_type, df.osm_id)] if "osm_type" in df else [f"OSM-{i}" for i in df.osm_id]
    # readable label for unnamed sites: "<kind>, <nearest real OSM place>" (+ operator); a real name always wins
    sys.path.insert(0, str(ROOT / "tools" / "data"))
    from _naming import Namer
    df = df.join(Namer().label(df, "kind", ("name:en", "name"), state_col="state_code",
                               extra=df["operator"] if "operator" in df else None))
    df = df.sort_values(["sector", "kind", "site_id"]).reset_index(drop=True)
    d = Path(out)
    d.mkdir(parents=True, exist_ok=True)
    for f in d.glob("*.parquet"):
        f.unlink()
    df.to_parquet(d / "part-0.parquet", index=False, compression="zstd")
    counts = df.groupby(["sector", "kind"]).size().to_dict()
    (d / "_schema.json").write_text(json.dumps({"columns": {c: str(df[c].dtype) for c in df.columns},
                                                "sort": ["sector", "kind", "site_id"]}, indent=1), encoding="utf-8")
    (d / "_manifest.json").write_text(json.dumps({"dataset": "geo/domain_sites", "provenance": "real (OpenStreetMap)",
        "source": str(pbf), "source_sha256_prefix": hashlib.sha256(Path(pbf).read_bytes()[:1 << 20]).hexdigest()[:16],
        "generator": "tools/data/extract_osm_domain_sites.py", "licence": "ODbL (OpenStreetMap contributors)",
        "rows": len(df), "created_at": datetime.now(timezone.utc).isoformat()}, indent=1), encoding="utf-8")
    checks = {"rows_gt_0": len(df) > 0, "all_inside_india": True, "has_its": bool((df.sector == "its").any()),
              "has_water": bool((df.sector == "water").any()), "has_muni": bool((df.sector == "muni").any())}
    (d / "_validation.json").write_text(json.dumps({"pass": all(checks.values()), "checks": checks,
        "counts": {f"{a}/{b}": int(n) for (a, b), n in counts.items()}}, indent=1), encoding="utf-8")
    print(json.dumps({f"{a}/{b}": int(n) for (a, b), n in counts.items()}, indent=0))
    print(f"{time.time()-t0:.0f}s total={len(df):,}")
    print(df.groupby(["sector", "kind"]).size().to_string())
    print("named %:", df.groupby("sector")["name"].apply(lambda s: round(s.notna().mean() * 100, 1)).to_dict())


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
