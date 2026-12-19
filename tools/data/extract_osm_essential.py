"""Extract real locations of grid-dependent essential services from the India OSM PBF.

Sectors: hospitals, water treatment, telecom, transport, cloud/data centres,
emergency services. Ways/relations are reduced to centroids with the same low-memory approach as
extract_osm_power.py (only referenced node locations are held).

Usage: .venv/Scripts/python -I tools/data/extract_osm_essential.py data/raw/osm/india-latest.osm.pbf data/interim/osm/essential_services.parquet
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
    ("amenity", "hospital"): ("health", "hospital"),
    ("healthcare", "hospital"): ("health", "hospital"),
    ("man_made", "water_works"): ("water", "water_treatment"),
    ("man_made", "wastewater_plant"): ("water", "wastewater_treatment"),
    ("man_made", "pumping_station"): ("water", "pumping_station"),
    ("man_made", "water_tower"): ("water", "water_tower"),
    ("telecom", "exchange"): ("telecom", "exchange"),
    ("telecom", "data_center"): ("cloud", "data_centre"),
    ("man_made", "data_center"): ("cloud", "data_centre"),
    ("man_made", "mast"): ("telecom", "mast"),
    ("man_made", "tower"): ("telecom", "tower"),
    ("railway", "station"): ("transport", "rail_station"),
    ("aeroway", "aerodrome"): ("transport", "airport"),
    ("amenity", "police"): ("emergency", "police"),
    ("amenity", "fire_station"): ("emergency", "fire_station"),
}
KEEP = ("name", "name:en", "operator", "beds", "station", "iata", "icao", "tower:type", "communication:mobile_phone",
        "emergency", "healthcare:speciality", "operator:type", "aerodrome:type")


def classify(tags) -> tuple[str, str] | None:
    for (k, v), out in TAGS.items():
        if tags.get(k) == v:
            sector, kind = out
            if kind in ("mast", "tower"):
                # Only communication masts/towers count as telecom sites.
                if tags.get("tower:type") != "communication" and not tags.get("communication:mobile_phone"):
                    return None
            if kind == "rail_station" and tags.get("station") == "subway":
                kind = "metro_station"
            if kind == "airport" and not (tags.get("iata") or tags.get("icao")):
                kind = "airstrip"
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
    df["beds"] = pd.to_numeric(df["beds"], errors="coerce")
    gj = json.loads((ROOT / "data/raw/boundaries/india_states_datameet_admin2.geojson").read_text(encoding="utf-8"))
    geoms = [shape(f["geometry"]) for f in gj["features"]]
    names = [f["properties"]["ST_NM"] for f in gj["features"]]
    pidx, gidx = STRtree(geoms).query(points(df.lon.to_numpy(), df.lat.to_numpy()), predicate="within")
    df["state"] = pd.NA
    df.loc[df.index[pidx], "state"] = [names[g] for g in gidx]
    df = df[df.state.notna()]  # keep features inside India (SoI boundary)
    Path(out).parent.mkdir(parents=True, exist_ok=True)
    df.to_parquet(out, index=False)
    print(f"{time.time()-t0:.0f}s total={len(df):,}")
    print(df.groupby(["sector", "kind"]).size().to_string())
    print("named %:", df.groupby("sector")["name"].apply(lambda s: round(s.notna().mean() * 100, 1)).to_dict())


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
