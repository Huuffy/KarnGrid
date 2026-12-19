"""Export the Survey-of-India-compliant state boundaries for the frontend map.

Reads the DuckDB view ``geo__state_boundaries`` (read-only) from ``store/karna.duckdb``
and writes simplified GeoJSON (coordinates in ``[lon, lat]`` order):

- ``frontend/assets/geo/india_states.geojson``  one feature per state / UT
- ``frontend/assets/geo/india_outline.geojson`` the national outline (union of states)
- ``frontend/assets/geo/india_regions.geojson`` one feature per RLDC region (union of its states)

This is the boundary layer drawn on top of the basemap and the offline fallback when
tiles fail. Never substitute Natural Earth or basemap admin borders.

Run only through the project venv:
    .venv\\Scripts\\python -I tools/frontend/export_state_boundaries.py
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

import duckdb
from shapely import wkb
from shapely.geometry import mapping
from shapely.ops import unary_union

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_DB = ROOT / "store" / "karna.duckdb"
DEFAULT_OUT = ROOT / "frontend" / "assets" / "geo"
PRECISION = 4  # ~11 m; well below the 0.01 deg simplification tolerance


def _round_coords(obj):
    if isinstance(obj, (list, tuple)):
        if obj and isinstance(obj[0], (int, float)):
            return [round(float(v), PRECISION) for v in obj]
        return [_round_coords(v) for v in obj]
    return obj


def _feature(geom, props: dict) -> dict:
    gj = mapping(geom)
    return {
        "type": "Feature",
        "properties": props,
        "geometry": {"type": gj["type"], "coordinates": _round_coords(gj["coordinates"])},
    }


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--db", type=Path, default=DEFAULT_DB)
    ap.add_argument("--out-dir", type=Path, default=DEFAULT_OUT)
    ap.add_argument("--tolerance", type=float, default=0.01, help="simplify tolerance in degrees")
    args = ap.parse_args()

    con = duckdb.connect(str(args.db), read_only=True)
    rows = con.execute(
        "SELECT name, state_code, rldc, region, geom_wkb "
        "FROM geo__state_boundaries ORDER BY state_code"
    ).fetchall()
    con.close()
    if not rows:
        raise SystemExit("geo__state_boundaries is empty")

    features, geoms, by_region = [], [], {}
    for name, code, rldc, region, blob in rows:
        geom = wkb.loads(bytes(blob))
        if not geom.is_valid:
            geom = geom.buffer(0)
        geoms.append(geom)
        if region:
            by_region.setdefault((region, rldc), []).append(geom)
        simple = geom.simplify(args.tolerance, preserve_topology=True)
        if simple.is_empty:  # tiny UTs (Chandigarh, Lakshadweep islets) keep their shape
            simple = geom
        features.append(
            _feature(simple, {"state_code": code, "name": name, "region": region, "rldc": rldc})
        )

    args.out_dir.mkdir(parents=True, exist_ok=True)
    states_path = args.out_dir / "india_states.geojson"
    states_path.write_text(
        json.dumps({"type": "FeatureCollection", "features": features}, separators=(",", ":")),
        encoding="utf-8",
    )

    outline = unary_union(geoms).simplify(args.tolerance, preserve_topology=True)
    outline_path = args.out_dir / "india_outline.geojson"
    outline_path.write_text(
        json.dumps(
            {"type": "FeatureCollection", "features": [_feature(outline, {"name": "India"})]},
            separators=(",", ":"),
        ),
        encoding="utf-8",
    )
    regions = [
        _feature(
            unary_union(parts).simplify(args.tolerance, preserve_topology=True),
            {"region": region, "rldc": rldc},
        )
        for (region, rldc), parts in sorted(by_region.items())
    ]
    regions_path = args.out_dir / "india_regions.geojson"
    regions_path.write_text(
        json.dumps({"type": "FeatureCollection", "features": regions}, separators=(",", ":")),
        encoding="utf-8",
    )
    print(f"{len(regions)} regions -> {regions_path} ({regions_path.stat().st_size // 1024} KiB)")
    print(f"{len(features)} states -> {states_path} ({states_path.stat().st_size // 1024} KiB)")
    print(f"outline -> {outline_path} ({outline_path.stat().st_size // 1024} KiB)")


if __name__ == "__main__":
    main()
