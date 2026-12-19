"""Extract India power infrastructure from the Geofabrik PBF into parquet files.

Three filtered passes (relations -> ways -> nodes) keep memory low: only node
locations referenced by power ways are held, never a full location index.

Usage: .venv/Scripts/python tools/data/extract_osm_power.py data/raw/osm/india-latest.osm.pbf data/interim/osm
Outputs: substations, plants, lines, towers, transformers (.parquet) + summary.json
"""
import json
import sys
import time
from collections import Counter
from pathlib import Path

import osmium
import pandas as pd
from shapely.geometry import LineString, MultiPoint, Polygon

AREA_KINDS = {"substation", "plant"}
LINE_KINDS = {"line", "minor_line", "cable"}
POINT_KINDS = {"substation", "plant", "tower", "transformer"}
KEEP_TAGS = ("name", "operator", "voltage", "frequency", "circuits", "cables", "substation",
             "plant:source", "plant:output:electricity", "generator:source", "ref", "line", "location")


def tags_of(obj) -> dict:
    return {k: obj.tags.get(k) for k in KEEP_TAGS if obj.tags.get(k) is not None}


def max_voltage_kv(raw: str | None) -> float | None:
    """'400000;220000' -> 400.0; ignores junk values."""
    if not isinstance(raw, str) or not raw:
        return None
    best = None
    for part in raw.replace(",", ";").split(";"):
        try:
            v = float(part.strip())
        except ValueError:
            continue
        kv = v / 1000 if v >= 1000 else v
        best = kv if best is None else max(best, kv)
    return best


def main(pbf: str, out_dir: str) -> None:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    t0 = time.time()

    # Pass A: power relations (multipolygon substations / plants) -> outer member way ids.
    rel_members: dict[int, list[int]] = {}
    rel_meta: dict[int, dict] = {}
    fp = osmium.FileProcessor(pbf, osmium.osm.RELATION).with_filter(
        osmium.filter.TagFilter(("power", "substation"), ("power", "plant")))
    for r in fp:
        rel_members[r.id] = [m.ref for m in r.members if m.type == "w" and m.role in ("outer", "")]
        rel_meta[r.id] = {"power": r.tags.get("power"), **tags_of(r)}
    member_way_ids = {w for ws in rel_members.values() for w in ws}
    print(f"pass A relations={len(rel_members):,} member_ways={len(member_way_ids):,} {time.time()-t0:.0f}s")

    # Pass B: power ways + relation member ways -> node refs.
    ways: dict[int, dict] = {}
    member_refs: dict[int, list[int]] = {}
    fp = osmium.FileProcessor(pbf, osmium.osm.WAY).with_filter(
        osmium.filter.TagFilter(*[("power", k) for k in AREA_KINDS | LINE_KINDS]))
    for w in fp:
        ways[w.id] = {"power": w.tags.get("power"), "refs": [n.ref for n in w.nodes], **tags_of(w)}
    if member_way_ids:
        fp = osmium.FileProcessor(pbf, osmium.osm.WAY).with_filter(osmium.filter.IdFilter(member_way_ids))
        for w in fp:
            member_refs[w.id] = [n.ref for n in w.nodes]
    needed = {n for w in ways.values() for n in w["refs"]} | {n for rs in member_refs.values() for n in rs}
    print(f"pass B ways={len(ways):,} needed_nodes={len(needed):,} {time.time()-t0:.0f}s")

    # Pass C1: locations for referenced nodes. Pass C2: tagged power point features.
    loc: dict[int, tuple[float, float]] = {}
    fp = osmium.FileProcessor(pbf, osmium.osm.NODE).with_filter(osmium.filter.IdFilter(needed))
    for n in fp:
        loc[n.id] = (n.location.lon, n.location.lat)
    points: list[dict] = []
    fp = osmium.FileProcessor(pbf, osmium.osm.NODE).with_filter(
        osmium.filter.TagFilter(*[("power", k) for k in POINT_KINDS]))
    for n in fp:
        points.append({"osm_type": "node", "osm_id": n.id, "power": n.tags.get("power"),
                       "lon": n.location.lon, "lat": n.location.lat, **tags_of(n)})
    print(f"pass C located={len(loc):,} power_points={len(points):,} {time.time()-t0:.0f}s")

    def centroid(refs: list[int]):
        pts = [loc[r] for r in refs if r in loc]
        if len(pts) >= 4 and pts[0] == pts[-1]:
            try:
                c = Polygon(pts).centroid
                return c.x, c.y, len(pts) < len(refs)
            except Exception:
                pass
        if pts:
            c = MultiPoint(pts).centroid
            return c.x, c.y, len(pts) < len(refs)
        return None, None, True

    areas, lines = [], []
    for wid, w in ways.items():
        kind = w.pop("power")
        refs = w.pop("refs")
        if kind in AREA_KINDS:
            x, y, partial = centroid(refs)
            areas.append({"osm_type": "way", "osm_id": wid, "power": kind, "lon": x, "lat": y,
                          "geom_partial": partial, **w})
        else:
            coords = [loc[r] for r in refs if r in loc]
            length_km = None
            if len(coords) >= 2:
                # Rough metric length: degrees -> km at mid latitude.
                ls = LineString(coords)
                import math
                lat0 = math.radians(ls.centroid.y)
                length_km = sum(
                    math.hypot((b[0] - a[0]) * 111.32 * math.cos(lat0), (b[1] - a[1]) * 110.57)
                    for a, b in zip(coords, coords[1:]))
            lines.append({"osm_id": wid, "power": kind, "node_count": len(refs),
                          "coords_missing": len(refs) - len(coords), "length_km": length_km,
                          "wkt": LineString(coords).wkt if len(coords) >= 2 else None,
                          "node_refs": refs, **w})
    for rid, meta in rel_meta.items():
        refs = [n for wid in rel_members[rid] for n in member_refs.get(wid, [])]
        x, y, partial = centroid(refs)
        kind = meta.pop("power")
        areas.append({"osm_type": "relation", "osm_id": rid, "power": kind, "lon": x, "lat": y,
                      "geom_partial": partial, **meta})

    pts = pd.DataFrame(points)
    ars = pd.DataFrame(areas)
    lns = pd.DataFrame(lines)
    for df in (pts, ars, lns):
        if "voltage" in df:
            df["voltage_kv"] = df["voltage"].map(max_voltage_kv)

    subs = pd.concat([pts[pts.power == "substation"], ars[ars.power == "substation"]], ignore_index=True)
    plants = pd.concat([pts[pts.power == "plant"], ars[ars.power == "plant"]], ignore_index=True)
    towers = pts[pts.power == "tower"].reset_index(drop=True)
    trafos = pts[pts.power == "transformer"].reset_index(drop=True)

    # Tag each tower with the max voltage of any line that references it.
    tower_kv: dict[int, float] = {}
    for _, row in lns[lns.power == "line"].iterrows():
        kv = row.get("voltage_kv")
        if pd.notna(kv):
            for ref in row["node_refs"]:
                if kv > tower_kv.get(ref, 0):
                    tower_kv[ref] = kv
    towers["line_voltage_kv"] = towers["osm_id"].map(tower_kv)

    subs.to_parquet(out / "substations.parquet", index=False)
    plants.to_parquet(out / "plants.parquet", index=False)
    towers.to_parquet(out / "towers.parquet", index=False)
    trafos.to_parquet(out / "transformers.parquet", index=False)
    lns.to_parquet(out / "lines.parquet", index=False)

    summary = {
        "source": pbf, "seconds": round(time.time() - t0),
        "substations": len(subs), "plants": len(plants), "towers": len(towers),
        "transformers": len(trafos), "line_ways": int((lns.power == "line").sum()),
        "minor_line_ways": int((lns.power == "minor_line").sum()), "cable_ways": int((lns.power == "cable").sum()),
        "substation_kinds": Counter(subs["osm_type"]).most_common(),
    }
    (out / "summary.json").write_text(json.dumps(summary, indent=2, default=str), encoding="utf-8")
    print(json.dumps(summary, indent=2, default=str))


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
