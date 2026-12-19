"""Extract OSM place nodes (city/town/village) as real candidate crew-base / office locations.

Usage: .venv/Scripts/python -I tools/data/extract_osm_places.py data/raw/osm/india-latest.osm.pbf data/interim/osm/places.parquet
Assigns each place to a state via the SoI-compliant DataMeet boundaries.
"""
import json
import sys
from pathlib import Path

import osmium
import pandas as pd
from shapely import STRtree, points
from shapely.geometry import shape

ROOT = Path(__file__).resolve().parents[2]
KINDS = ("city", "town", "village")


def main(pbf: str, out: str) -> None:
    rows = []
    fp = osmium.FileProcessor(pbf, osmium.osm.NODE).with_filter(
        osmium.filter.TagFilter(*[("place", k) for k in KINDS]))
    for n in fp:
        rows.append({"osm_id": n.id, "place": n.tags.get("place"), "name": n.tags.get("name"),
                     "name_en": n.tags.get("name:en"), "population": n.tags.get("population"),
                     "lon": n.location.lon, "lat": n.location.lat})
    df = pd.DataFrame(rows)
    df["population"] = pd.to_numeric(df["population"], errors="coerce")
    gj = json.loads((ROOT / "data/raw/boundaries/india_states_datameet_admin2.geojson").read_text(encoding="utf-8"))
    geoms = [shape(f["geometry"]) for f in gj["features"]]
    names = [f["properties"]["ST_NM"] for f in gj["features"]]
    pidx, gidx = STRtree(geoms).query(points(df.lon.to_numpy(), df.lat.to_numpy()), predicate="within")
    df["state"] = pd.NA
    df.loc[df.index[pidx], "state"] = [names[g] for g in gidx]
    Path(out).parent.mkdir(parents=True, exist_ok=True)
    df.to_parquet(out, index=False)
    print("places:", df.place.value_counts().to_dict(), "| unassigned:", int(df.state.isna().sum()))
    print("towns+cities per state (top):", df[df.place != "village"].state.value_counts().head(10).to_dict())


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
