"""Profile extracted OSM power assets: tag coverage, voltage bands, state assignment, owner normalisation.

Usage: .venv/Scripts/python -I tools/data/validate_osm.py
Writes data/interim/osm/validation.json and data/interim/osm/substations_assigned.parquet
"""
import json
import re
from pathlib import Path

import pandas as pd
import shapely
from shapely import STRtree, points
from shapely.geometry import shape

ROOT = Path(__file__).resolve().parents[2]
OSM = ROOT / "data" / "interim" / "osm"
BOUNDARIES = ROOT / "data" / "raw" / "boundaries" / "india_states_datameet_admin2.geojson"
SLDCS = ROOT / "data" / "seed" / "sldcs.csv"
DISCOMS = ROOT / "data" / "seed" / "discoms_pfc14.csv"

# Operator normalisation. Order matters: first match wins.
OWNER_PATTERNS = [
    (r"power\s*grid|pgcil|powergrid", "PGCIL", "central_transmission"),
    (r"\bdvc\b|damodar", "DVC", "central_utility"),
    (r"ntpc|nhpc|npcil|neepco|sjvn|thdc", "CPSU_GEN", "central_generation"),
    (r"adani|sterlite|tata power|torrent|kalpataru|reliance|jsw|cesc|bses|tpddl|resonance|apraava|indigrid",
     "PRIVATE", "private"),
    (r"getco|msetcl|mahatransco|\bdtl\b|delhi transco|kptcl|aegcl|tantransco|tnpcl|kseb|aptransco|tgtransco|tstransco|"
     r"optcl|bsptcl|jusnl|wbsetcl|rvpn|rrvpnl|uppcl|upptcl|ptcul|hvpn|pstcl|hpsebl|hptcl|jkptcl|mpptcl|cspdcl|csptcl|"
     r"meptcl|tsecl|mspcl|transco|transmission", "STU", "state_transmission"),
    (r"discom|vitaran|vidyut|distribution|dhbvn|uhbvn|pvvnl|dvvnl|mvvnl|puvvnl|kesco|msedcl|mahavitaran|bescom|"
     r"hescom|gescom|mescom|cescom|tangedco|tneb|apspdcl|apepdcl|tgspdcl|tgnpdcl|tsspdcl|tsnpdcl|pspcl|jvvnl|avvnl|"
     r"jdvvnl|wbsedcl|nbpdcl|sbpdcl|jbvnl|tpcodl|tpsodl|tpwodl|tpnodl|apdcl|bses|tpddl|ndmc|electricity board|"
     r"\beb\b|electricity department|power department", "DISCOM", "distribution"),
]


def normalise_owner(op) -> tuple[str | None, str | None]:
    if not isinstance(op, str) or not op.strip():
        return None, None
    low = op.lower()
    for pat, owner, kind in OWNER_PATTERNS:
        if re.search(pat, low):
            return owner, kind
    return "OTHER", "unmatched"


def band(kv) -> str:
    if pd.isna(kv):
        return "unknown"
    for lo, name in ((700, "765kV+"), (380, "400kV"), (200, "220kV"), (100, "132kV"), (60, "66kV"), (30, "33kV")):
        if kv >= lo:
            return name
    return "<33kV"


def coverage(df: pd.DataFrame, cols) -> dict:
    return {c: round(float(df[c].notna().mean() * 100), 1) if c in df else 0.0 for c in cols}


def main() -> None:
    subs = pd.read_parquet(OSM / "substations.parquet")
    lines = pd.read_parquet(OSM / "lines.parquet", columns=["osm_id", "power", "voltage_kv", "operator", "name",
                                                             "length_km", "coords_missing", "node_refs"])
    towers = pd.read_parquet(OSM / "towers.parquet", columns=["osm_id", "lon", "lat", "line_voltage_kv"])
    plants = pd.read_parquet(OSM / "plants.parquet")
    report: dict = {}

    # Infer substation voltage from the highest-voltage line touching its centroid area is costly;
    # cheaper proxy: lines whose endpoint node is a substation node is rare in OSM. Report raw coverage instead.
    subs["band"] = subs["voltage_kv"].map(band)
    lines_hv = lines[lines.power == "line"].copy()
    lines_hv["band"] = lines_hv["voltage_kv"].map(band)

    report["substations"] = {
        "total": len(subs), "tag_coverage_pct": coverage(subs, ["voltage", "name", "operator"]),
        "by_band": subs["band"].value_counts().to_dict(),
        "ge_66kv": int((subs.voltage_kv >= 60).sum()),
        "geom_partial": int(subs.get("geom_partial", pd.Series(dtype=bool)).fillna(False).sum()),
        "missing_coords": int(subs.lon.isna().sum()),
    }
    report["lines"] = {
        "line_ways": len(lines_hv), "by_band": lines_hv["band"].value_counts().to_dict(),
        "ge_132kv_ways": int((lines_hv.voltage_kv >= 100).sum()),
        "km_by_band": lines_hv.groupby("band")["length_km"].sum().round(0).to_dict(),
        "ways_with_missing_coords": int((lines_hv.coords_missing > 0).sum()),
        "tag_coverage_pct": coverage(lines_hv, ["voltage_kv", "name", "operator"]),
    }
    report["towers"] = {
        "total": len(towers), "on_tagged_line": int(towers.line_voltage_kv.notna().sum()),
        "by_line_band": towers["line_voltage_kv"].map(band).value_counts().to_dict(),
    }
    report["plants"] = {"total": len(plants), "tag_coverage_pct": coverage(plants, ["name", "operator", "plant:source",
                                                                                     "plant:output:electricity"]),
                        "by_source": plants.get("plant:source", pd.Series(dtype=str)).value_counts().head(12).to_dict()}

    # State assignment (point-in-polygon on centroids).
    gj = json.loads(BOUNDARIES.read_text(encoding="utf-8"))
    geoms = [shape(f["geometry"]) for f in gj["features"]]
    names = [f["properties"]["ST_NM"] for f in gj["features"]]
    tree = STRtree(geoms)

    def assign(df: pd.DataFrame) -> pd.Series:
        ok = df.lon.notna()
        pts = points(df.loc[ok, "lon"].to_numpy(), df.loc[ok, "lat"].to_numpy())
        pidx, gidx = tree.query(pts, predicate="within")
        out = pd.Series(pd.NA, index=df.index, dtype="object")
        out.iloc[ok.to_numpy().nonzero()[0][pidx]] = [names[g] for g in gidx]
        return out

    subs["state"] = assign(subs)
    plants["state"] = assign(plants)
    sl = pd.read_csv(SLDCS)
    st_to_rldc = dict(zip(sl.state_ut.str.lower(), sl.rldc))
    boundary_names = sorted(set(names))
    unmatched_names = [n for n in boundary_names if n.lower() not in st_to_rldc]
    subs["rldc"] = subs["state"].map(lambda s: st_to_rldc.get(str(s).lower()) if isinstance(s, str) else None)
    report["state_assignment"] = {
        "boundary_features": len(names),
        "substations_unassigned": int(subs.state.isna().sum()),
        "plants_unassigned": int(plants.state.isna().sum()),
        "substations_by_state_top": subs.state.value_counts().head(40).to_dict(),
        "boundary_names_not_in_sldcs_csv": unmatched_names,
        "substations_by_rldc": subs.rldc.value_counts(dropna=False).to_dict(),
    }

    # Owner normalisation.
    for df in (subs, lines_hv):
        res = df["operator"].map(normalise_owner)
        df["owner"] = res.map(lambda t: t[0])
        df["owner_kind"] = res.map(lambda t: t[1])
    report["owners"] = {
        "substations": subs.owner.value_counts(dropna=False).to_dict(),
        "lines": lines_hv.owner.value_counts(dropna=False).to_dict(),
        "unmatched_operator_samples": subs.loc[subs.owner == "OTHER", "operator"].value_counts().head(25).to_dict(),
    }

    # Proposed load set.
    proposed = {
        "substations_ge66kv": int((subs.voltage_kv >= 60).sum()),
        "substations_unknown_voltage": int(subs.voltage_kv.isna().sum()),
        "lines_ge132kv": int((lines_hv.voltage_kv >= 100).sum()),
        "plants": len(plants),
        "towers_on_ge765kv": int((towers.line_voltage_kv >= 700).sum()),
        "towers_on_ge400kv": int((towers.line_voltage_kv >= 380).sum()),
    }
    report["proposed_load_set"] = proposed

    subs.drop(columns=[c for c in ("node_refs",) if c in subs]).to_parquet(OSM / "substations_assigned.parquet", index=False)
    (OSM / "validation.json").write_text(json.dumps(report, indent=2, default=str), encoding="utf-8")
    print(json.dumps(report, indent=1, default=str))


if __name__ == "__main__":
    shapely  # noqa: B018 - imported for STRtree/points
    main()
