"""Enrich OSM grid assets into the lake.

Inputs : data/interim/osm/*.parquet (from tools/data/extract_osm_*.py), data/raw/boundaries/*.geojson,
         data/seed/sldcs.csv, data/interim/cea_substations.parquet, data/raw/plants/gppd_india.csv,
         config/backup_hours.toml
Outputs: data/processed/grid/{substations,lines,towers,plants,essential_sites,places}/
         data/processed/geo/{state_boundaries, states_simplified_*.geojson}

Usage  : .venv/Scripts/python -I tools/data/process/grid/osm_assets.py
Idempotent: every dataset folder is rebuilt.
"""
from __future__ import annotations

import json
import re
import sys
import time
import tomllib
from pathlib import Path

import numpy as np
import pandas as pd
import shapely
from rapidfuzz import fuzz, process
from shapely import STRtree
from shapely.geometry import mapping, shape

sys.path.insert(0, str(Path(__file__).resolve().parent))
import _lake as L  # noqa: E402

VERSION = "1.0.0"
SCRIPT = "tools/data/process/grid/osm_assets.py"
OSM = L.INTERIM / "osm"
BOUNDARIES = L.RAW / "boundaries" / "india_states_datameet_admin2.geojson"
SLDCS = L.SEED / "sldcs.csv"
CEA = L.INTERIM / "cea_substations.parquet"
GPPD = L.RAW / "plants" / "gppd_india.csv"
BACKUP = L.ROOT / "config" / "backup_hours.toml"
OSM_PBF = L.RAW / "osm" / "india-latest.osm.pbf"

VOLTAGE_RADIUS_KM = 0.3
SNAP_RADIUS_KM = 0.5
STATE_FALLBACK_DEG = 0.1          # ~10 km: coastal / border points just outside a polygon
GPPD_RADIUS_KM = 2.0
CEA_STATE_CUTOFF = 88             # token_set_ratio within the same state
CEA_NATIONAL_CUTOFF = 95          # stricter when the CEA row has no state (central/private/unknown agency)
CEA_SORT_GUARD = 60               # token_sort_ratio guard against subset matches ("delhi" vs "new delhi north")

# Boundary name -> sldcs.csv state_ut (the two names that differ).
BOUNDARY_ALIASES = {
    "andaman & nicobar": "andaman & nicobar islands",
    "dadra and nagar haveli and daman and diu": "dadra & nagar haveli and daman & diu",
}
RLDC_REGION = {"NRLDC": "NR", "WRLDC": "WR", "SRLDC": "SR", "ERLDC": "ER", "NERLDC": "NER"}

# Owner normalisation (validate_osm.py OWNER_PATTERNS, extended with RAILWAY, CAPTIVE, STATE_GEN). First match wins.
OWNER_PATTERNS = [
    (r"power\s*grid|pgcil|powergrid|interstate line", "PGCIL"),
    (r"\bdvc\b|damodar", "DVC"),
    (r"ntpc|nhpc|npcil|neepco|sjvn|thdc|nlcil|\bnlc\b|neyveli", "CPSU_GEN"),
    (r"railway|\bir\b|\bsr\b|\bswr\b|\bscr\b|\bser\b|\bncr\b|\bner\b|\bnr\b|\bwr\b|\bwcr\b|\becr\b|\bnfr\b|\bcr\b|"
     r"rail\s*vikas|\brvnl\b|dfccil|metro|\bdmrc\b|\bbmrcl\b|\bcmrl\b|\bmmrda\b|\bkmrl\b", "RAILWAY"),
    (r"adani|sterlite|tata power|torrent|kalpataru|reliance|jsw|cesc|bses|tpddl|resonance|apraava|indigrid|"
     r"\bnpcl\b|noida power|\bcesu\b|essar", "PRIVATE"),
    (r"kpcl|mahagenco|apgenco|tsgenco|gsecl|rrvunl|uprvunl|\bopgc\b|wbpdcl|tnpgcl|\bhpgcl\b|\bpspcl gen|genco", "STATE_GEN"),
    (r"getco|msetcl|msetxl|mahatransco|\bmseb\b|\bdtl\b|delhi transco|kptcl|kptc\b|aegcl|tantransco|tnpcl|kseb|kerala state electricity|"
     r"aptransco|tgtransco|tstransco|optcl|bsptcl|jusnl|wbsetcl|rvpn|rrvpnl|upptcl|ptcul|hvpn|pstcl|hpsebl|hptcl|"
     r"jkptcl|mpptcl|csptcl|meptcl|tsecl|mspcl|transco|transmission|state electricity board|\bpseb\b|\bbseb\b", "STU"),
    (r"discom|vitaran|vidyut|distribution|dhbvn|uhbvn|pvvnl|dvvnl|mvvnl|puvvnl|kesco|msedcl|mahavitaran|bescom|"
     r"hescom|gescom|mescom|cescom|tangedco|tneb|apspdcl|apepdcl|tgspdcl|tgnpdcl|tsspdcl|tsnpdcl|pspcl|jvvnl|avvnl|"
     r"jdvvnl|wbsedcl|nbpdcl|sbpdcl|jbvnl|tpcodl|tpsodl|tpwodl|tpnodl|apdcl|ndmc|new delhi municipal|electricity board|"
     r"\beb\b|electricity department|power department|\bped\b|\bupcl\b|uppcl|uttar pradesh power|mpmkvvcl|mpkvvcl|"
     r"cspdcl|\bpdd\b|power development", "DISCOM"),
    (r"universit|institute|\biit\b|\bnit\b|\baiims\b|college|campus|hospital|airport|refiner|steel|cement|\bsail\b|"
     r"\bbhel\b|\bisro\b|\bdrdo\b|\barmy\b|military|\bmes\b|\bongc\b|\biocl?\b|\bbpcl\b|\bhpcl\b|nalco|hindalco|vedanta|"
     r"jindal|ultratech|\bcpwd\b|\bhll\b|\bnsut\b|industr|\bmill|factory|private limited|pvt", "CAPTIVE"),
]
OWNER_RE = [(re.compile(p, re.I), o) for p, o in OWNER_PATTERNS]

# CEA executing agency -> (owner class, state code or None).
CEA_AGENCY = {
    "UPPTCL": ("STU", "UP"), "GETCO": ("STU", "GJ"), "MSETCL": ("STU", "MH"), "TANTRANSCO": ("STU", "TN"),
    "HVPNL": ("STU", "HR"), "MPPTCL": ("STU", "MP"), "PSTCL": ("STU", "PB"), "KPTCL": ("STU", "KA"),
    "TSTRANSCO": ("STU", "TG"), "APTRANSCO": ("STU", "AP"), "RVPNL": ("STU", "RJ"), "OPTCL": ("STU", "OD"),
    "WBSETCL": ("STU", "WB"), "BSPTCL": ("STU", "BR"), "CSPTCL": ("STU", "CG"), "DTL": ("STU", "DL"),
    "HPPTCL": ("STU", "HP"), "JKPDD": ("STU", "JK"), "KSEB": ("STU", "KL"), "JUSNL": ("STU", "JH"),
    "PTCUL": ("STU", "UK"), "AEGCL": ("STU", "AS"), "GOA": ("STU", "GA"),
    "WUPPTCL": ("PRIVATE", "UP"), "SEUPPTCL": ("PRIVATE", "UP"), "PATRANTCL": ("PRIVATE", "PB"),
    "PGCIL": ("PGCIL", None), "PGCONSULTANCY": ("PGCIL", None), "DVC": ("DVC", None),
}
CEA_SECTOR_OWNER = {"CENTRAL": "PGCIL", "STATE": "STU", "PRIVATE": "PRIVATE"}
NAME_NOISE = re.compile(
    r"\b(\d+(\.\d+)?\s*(kv|mva)?|kv|mva|s/?s|sub[\s-]*station|substation|switching|station|gis|ais|extn|ext|aug|"
    r"augmentation|addl|additional|new|t/?f|ict|bay|bays|pole|hvdc|terminal|capacity|addition|pooling|"
    r"power|grid|electrical|electric|the|and|of|at|grid\s*ss|ss|i{1,3}|iv|v|pgcil|upptcl|getco|msetcl|"
    r"tantransco|hvpnl|mpptcl|pstcl|kptcl|tstransco|aptransco|rvpnl|optcl|wbsetcl|bsptcl|csptcl|dtl|kseb)\b", re.I)


def clean_name(s) -> str:
    if not isinstance(s, str):
        return ""
    s = re.sub(r"[()\[\],.&/_\-–:]+", " ", s.lower())
    s = NAME_NOISE.sub(" ", s)
    return re.sub(r"\s+", " ", s).strip()


def normalise_owner(op) -> str | None:
    if not isinstance(op, str) or not op.strip():
        return None
    for rx, owner in OWNER_RE:
        if rx.search(op):
            return owner
    return None


def km_xy(lon, lat) -> np.ndarray:
    """Local equirectangular km coordinates; fine for neighbour searches <= a few km."""
    lon = np.asarray(lon, float)
    lat = np.asarray(lat, float)
    return np.column_stack([lon * 111.320 * np.cos(np.radians(lat)), lat * 110.574])


def pts(lon, lat):
    return shapely.points(km_xy(lon, lat))


# ----------------------------------------------------------------------------------------------- hierarchy / state
class Geo:
    def __init__(self):
        gj = json.loads(BOUNDARIES.read_text(encoding="utf-8"))
        self.features = gj["features"]
        self.geoms = [shape(f["geometry"]) for f in self.features]
        self.names = [f["properties"]["ST_NM"] for f in self.features]
        self.tree = STRtree(self.geoms)
        sl = pd.read_csv(SLDCS)
        sl = sl[sl.code != "DVC"]
        by_name = {r.state_ut.lower(): r for r in sl.itertuples()}
        self.code_of, self.rldc_of, self.state_of = {}, {}, {}
        for n in set(self.names):
            r = by_name.get(BOUNDARY_ALIASES.get(n.lower(), n.lower()))
            assert r is not None, f"boundary name {n!r} not in sldcs.csv and not aliased"
            self.code_of[n] = r.code
            self.state_of[n] = r.state_ut
            self.rldc_of[n] = r.rldc if isinstance(r.rldc, str) else None
        sl_all = pd.read_csv(SLDCS)
        self.stu = dict(zip(sl_all.code, sl_all.stu))
        self.discom_default = {r.code: (str(r.discoms).split(";")[0].strip() if isinstance(r.discoms, str) else None)
                               for r in sl_all.itertuples()}

    def assign(self, df: pd.DataFrame, lon="lon", lat="lat", operator_col: str | None = None) -> pd.DataFrame:
        n = len(df)
        lonv, latv = df[lon].to_numpy(float), df[lat].to_numpy(float)
        ok = ~(np.isnan(lonv) | np.isnan(latv))
        idx = np.full(n, -1)
        src = np.array([None] * n, dtype=object)
        p = shapely.points(lonv[ok], latv[ok])
        okpos = ok.nonzero()[0]
        pi, gi = self.tree.query(p, predicate="within")
        idx[okpos[pi]] = gi
        src[okpos[pi]] = "pip"
        miss = okpos[idx[okpos] < 0]
        if len(miss):
            pi2, gi2 = self.tree.query_nearest(shapely.points(lonv[miss], latv[miss]), max_distance=STATE_FALLBACK_DEG, all_matches=False)
            idx[miss[pi2]] = gi2
            src[miss[pi2]] = "nearest_10km"
        names = np.array(self.names + [None], dtype=object)[idx]
        out = pd.DataFrame(index=df.index)
        out["state"] = [self.state_of.get(x) if x else None for x in names]
        out["state_code"] = [self.code_of.get(x) if x else None for x in names]
        out["rldc"] = [self.rldc_of.get(x) if x else None for x in names]
        out["region"] = out["rldc"].map(RLDC_REGION)
        out["sldc_code"] = out["state_code"]
        if operator_col is not None:
            dvc = df[operator_col].fillna("").str.contains(r"\bdvc\b|damodar", case=False, regex=True)
            out.loc[dvc & out.state_code.isin(["WB", "JH"]), "sldc_code"] = "DVC"
        out["state_source"] = src
        return out


def sort_cols(df: pd.DataFrame, first: list[str]) -> pd.DataFrame:
    return df[first + [c for c in df.columns if c not in first]]


def write_df(con, df: pd.DataFrame, domain: str, name: str, order_by: str) -> tuple[Path, int]:
    d = L.dataset_dir(domain, name)
    con.register("df_out", df)
    n = L.write_sorted(con, "SELECT * FROM df_out", d, order_by)
    con.unregister("df_out")
    return d, n


SCOPE_COLS = ["region", "rldc", "state", "state_code", "sldc_code", "state_source"]
SCOPE_META = {
    "region": (None, "Grid region NR/WR/SR/ER/NER (null for A&N, Lakshadweep: not synchronised to an RLDC)"),
    "rldc": (None, "RLDC id from data/seed/sldcs.csv"),
    "state": (None, "State/UT (sldcs.csv spelling) by point-in-polygon on DataMeet SoI boundaries"),
    "state_code": (None, "State/UT code (sldcs.csv)"),
    "sldc_code": (None, "SLDC control area; DVC where operator matches DVC/Damodar in WB/JH"),
    "state_source": (None, "pip = inside polygon; nearest_10km = coastal/border fallback; null = unassigned"),
    "lon": ("deg", "WGS84 longitude (GeoJSON order lon, lat)"), "lat": ("deg", "WGS84 latitude"),
    "osm_id": (None, "OSM element id"), "osm_type": (None, "node/way/relation"),
}


def scope_checks(con, d: Path, checks: L.Checks, max_unassigned_pct=0.5) -> dict:
    tot, un = con.execute(f"SELECT count(*), count(*) FILTER (WHERE state IS NULL) FROM read_parquet('{d.as_posix()}/*.parquet')").fetchall()[0]
    pct = 100 * un / max(tot, 1)
    checks.add("unassigned_state_le_0.5pct", pct <= max_unassigned_pct, unassigned=un, pct=round(pct, 3))
    return {"by_region": dict(con.execute(f"SELECT coalesce(region,'(none)'), count(*) FROM read_parquet('{d.as_posix()}/*.parquet') GROUP BY 1 ORDER BY 1").fetchall())}


# ----------------------------------------------------------------------------------------------- main
def _namer():
    import sys as _s
    _s.path.insert(0, str(Path(__file__).resolve().parents[2]))
    from _naming import Namer
    return Namer(OSM / "places.parquet")


NAMER = None


def main() -> None:
    global NAMER
    NAMER = _namer()
    t0 = time.time()
    con = L.connect()
    geo = Geo()
    osm_src = L.source_entry(OSM_PBF)            # raw origin of every OSM interim table
    bnd_src = L.source_entry(BOUNDARIES)
    sld_src = L.source_entry(SLDCS)
    report = {}

    # ---------------- lines (needed first for voltage inference)
    lines = con.execute(f"SELECT osm_id, power, voltage, voltage_kv, operator, name, ref, circuits, cables, line, location, "
                        f"frequency, length_km, node_count, coords_missing, wkt FROM read_parquet('{(OSM / 'lines.parquet').as_posix()}')").df()
    lg = shapely.from_wkt(lines.wkt.to_numpy())
    p0, p1 = shapely.get_point(lg, 0), shapely.get_point(lg, -1)
    mid = shapely.line_interpolate_point(lg, 0.5, normalized=True)
    lines["lon_from"], lines["lat_from"] = shapely.get_x(p0), shapely.get_y(p0)
    lines["lon_to"], lines["lat_to"] = shapely.get_x(p1), shapely.get_y(p1)
    lines["lon"], lines["lat"] = shapely.get_x(mid), shapely.get_y(mid)
    lines["geom_wkb"] = shapely.to_wkb(lg)
    lines = lines.drop(columns=["wkt"])
    del lg

    # ---------------- substations
    subs = con.execute(f"SELECT * EXCLUDE (\"plant:source\", \"plant:output:electricity\", \"generator:source\") "
                       f"FROM read_parquet('{(OSM / 'substations.parquet').as_posix()}')").df()
    subs = pd.concat([subs, geo.assign(subs, operator_col="operator")], axis=1)
    subs["id"] = "ss_" + subs.osm_type.str[0] + subs.osm_id.astype(str)

    # voltage inference: highest voltage_kv of any line endpoint within 300 m of the substation point
    sub_ok = subs.lon.notna().to_numpy()
    sub_pts = pts(subs.lon.fillna(0), subs.lat.fillna(0))
    sub_tree = STRtree(sub_pts)
    lv = lines[lines.voltage_kv.notna() & (lines.voltage_kv > 0)]
    ep = pd.DataFrame({"v": np.concatenate([lv.voltage_kv.to_numpy()] * 2),
                       "lon": np.concatenate([lv.lon_from.to_numpy(), lv.lon_to.to_numpy()]),
                       "lat": np.concatenate([lv.lat_from.to_numpy(), lv.lat_to.to_numpy()])}).dropna()
    ei, si = sub_tree.query(pts(ep.lon, ep.lat), predicate="dwithin", distance=VOLTAGE_RADIUS_KM)
    keep = sub_ok[si]
    near_v = pd.Series(ep.v.to_numpy()[ei[keep]]).groupby(si[keep]).max()
    subs["voltage_kv_line"] = near_v.reindex(range(len(subs))).to_numpy()
    subs["voltage_source"] = np.where(subs.voltage_kv.notna(), "osm_tag", None)
    m = subs.voltage_kv.isna() & subs.voltage_kv_line.notna()
    subs.loc[m, "voltage_source"] = "line_endpoint_300m"
    subs["voltage_kv"] = subs.voltage_kv.fillna(subs.voltage_kv_line)
    report["voltage_inferred_from_lines"] = int(m.sum())

    # owner (a) OSM operator regex
    subs["owner"] = subs.operator.map(normalise_owner)
    subs["owner_source"] = np.where(subs.owner.notna(), "osm", None)
    subs["owner_entity"] = np.where(subs.owner.notna(), subs.operator, None)

    # owner (b) CEA fuzzy match (same state for state agencies; strict national match otherwise)
    cea = con.execute(f"SELECT name, site, hv_kv, agency, sector, source_file FROM read_parquet('{CEA.as_posix()}')").df()
    cea["owner"] = [CEA_AGENCY.get(a, (None, None))[0] if isinstance(a, str) else None for a in cea.agency]
    cea["owner"] = cea.owner.fillna(cea.sector.map(CEA_SECTOR_OWNER)).fillna("PRIVATE")
    cea["state_code"] = [CEA_AGENCY.get(a, (None, None))[1] if isinstance(a, str) else None for a in cea.agency]
    cea["key"] = [clean_name(s if isinstance(s, str) and s else n) for s, n in zip(cea.site, cea.name)]
    cea = cea[cea.key.str.len() >= 4].reset_index(drop=True)
    subs["_key"] = subs.name.map(clean_name)
    cand = subs[subs.owner.isna() & (subs._key.str.len() >= 4)]
    matches = {}
    for sc, grp in cea.groupby(cea.state_code.fillna("__national__")):
        if sc == "__national__":
            pool = cand[cand.voltage_kv.isna() | (cand.voltage_kv >= 200)]
            cutoff = CEA_NATIONAL_CUTOFF
        else:
            pool = cand[cand.state_code == sc]
            cutoff = CEA_STATE_CUTOFF
        if pool.empty:
            continue
        keys = pool._key.tolist()
        for r in grp.itertuples():
            hits = process.extract(r.key, keys, scorer=fuzz.token_set_ratio, score_cutoff=cutoff, limit=3)
            hits = [h for h in hits if fuzz.token_sort_ratio(r.key, h[0]) >= CEA_SORT_GUARD]
            if not hits or (sc == "__national__" and len(hits) > 1 and hits[1][1] == hits[0][1]):
                continue  # national: ambiguous ties are dropped
            sub_idx = pool.index[hits[0][2]]
            prev = matches.get(sub_idx)
            if prev is None or hits[0][1] > prev[0]:
                matches[sub_idx] = (hits[0][1], r)
    for sub_idx, (score, r) in matches.items():
        subs.loc[sub_idx, "owner"] = r.owner
        subs.loc[sub_idx, "owner_source"] = "cea"
        subs.loc[sub_idx, "owner_entity"] = r.agency if isinstance(r.agency, str) else {"STU": geo.stu.get(subs.at[sub_idx, "state_code"]), "PGCIL": "PGCIL"}.get(r.owner, r.sector)
        subs.loc[sub_idx, "cea_match_name"] = r.name
        subs.loc[sub_idx, "cea_match_score"] = float(score)
        if pd.isna(subs.loc[sub_idx, "voltage_kv"]) and pd.notna(r.hv_kv):
            subs.loc[sub_idx, "voltage_kv"] = r.hv_kv
            subs.loc[sub_idx, "voltage_source"] = "cea_match"
    report["cea_matches"] = len(matches)
    subs["voltage_source"] = subs.voltage_source.fillna("unknown")

    # owner (c) voltage rule
    def rule(row):
        v = row.voltage_kv
        if pd.isna(v) or v < 60:
            return "DISCOM", geo.discom_default.get(row.state_code)
        if v >= 380:
            return "PGCIL", "PGCIL"
        return "STU", geo.stu.get(row.state_code)
    need = subs.owner.isna()
    res = subs.loc[need].apply(rule, axis=1, result_type="expand")
    subs.loc[need, "owner"] = res[0]
    subs.loc[need, "owner_entity"] = res[1]
    subs.loc[need, "owner_source"] = np.where(subs.loc[need, "voltage_kv"].isna(), "rule_unknown_voltage", "rule_voltage")
    subs["voltage_band"] = pd.cut(subs.voltage_kv, [-1, 30, 60, 100, 200, 380, 700, 10_000],
                                  labels=["<33kV", "33kV", "66kV", "132kV", "220kV", "400kV", "765kV+"], right=False).astype(str).replace("nan", "unknown")
    subs = subs.drop(columns=["_key", "voltage_kv_line"])
    subs["_kind"] = "substation"
    subs = subs.join(NAMER.label(subs, "_kind", ("name",), state_col="state")).drop(columns=["_kind"])
    subs = sort_cols(subs, ["id"] + SCOPE_COLS + ["osm_type", "osm_id", "name", "lon", "lat", "voltage_kv", "voltage_source", "voltage_band",
                                                  "owner", "owner_entity", "owner_source"])
    d, n = write_df(con, subs, "grid", "substations", "region NULLS LAST, state NULLS LAST, id")
    ch = L.Checks()
    n66 = con.execute(f"SELECT count(*) FILTER (WHERE voltage_source='osm_tag' AND voltage_kv>=60), count(*) FILTER (WHERE voltage_kv>=60), "
                      f"count(DISTINCT id), count(*) FILTER (WHERE voltage_source='unknown') FROM read_parquet('{d.as_posix()}/*.parquet')").fetchall()[0]
    ch.add("count_vs_08_17125_pm1pct", abs(n - 17125) <= 171.25, rows=n, expected=17125)
    ch.add("ge66kv_tagged_vs_08_9304_pm1pct", abs(n66[0] - 9304) <= 93.04, tagged_ge66=n66[0], ge66_after_inference=n66[1], expected=9304)
    ch.add("id_unique", n66[2] == n, distinct=n66[2])
    L.bbox_check(con, d, ch)
    metrics = scope_checks(con, d, ch)
    metrics.update(voltage_source=dict(con.execute(f"SELECT voltage_source, count(*) FROM read_parquet('{d.as_posix()}/*.parquet') GROUP BY 1").fetchall()),
                   owner=dict(con.execute(f"SELECT owner, count(*) FROM read_parquet('{d.as_posix()}/*.parquet') GROUP BY 1").fetchall()),
                   owner_source=dict(con.execute(f"SELECT owner_source, count(*) FROM read_parquet('{d.as_posix()}/*.parquet') GROUP BY 1").fetchall()),
                   null_pct=L.null_pct(con, d))
    ch.add("unknown_voltage_reduced", n66[3] < 7656, unknown_after=n66[3], unknown_before=7656)
    ch.write(d, metrics)
    meta = {**SCOPE_META, "id": (None, "Stable asset id ss_<n|w|r><osm_id>"), "voltage_kv": ("kV", "Highest voltage (tag, else inferred)"),
            "voltage_source": (None, "osm_tag | line_endpoint_300m | cea_match | unknown"), "voltage_band": (None, "CEA-style band"),
            "owner": (None, "PGCIL/DVC/CPSU_GEN/STATE_GEN/STU/DISCOM/PRIVATE/RAILWAY/CAPTIVE"), "owner_entity": (None, "Operator text, CEA agency, or rule entity (state STU / default DISCOM)"),
            "owner_source": (None, "osm (operator regex) | cea (fuzzy CEA match) | rule_voltage | rule_unknown_voltage"),
            "cea_match_name": (None, "Matched CEA record name"), "cea_match_score": ("0-100", "rapidfuzz token_set_ratio")}
    L.write_schema(con, d, meta, {"primary_key": ["id"], "sort_key": ["region", "state", "id"]})
    L.write_manifest(d, [L.source_entry(OSM / "substations.parquet"), L.source_entry(OSM / "lines.parquet"), L.source_entry(CEA), osm_src, bnd_src, sld_src],
                     len(subs), n, SCRIPT, VERSION, notes="Voltage radius 300 m from substation point (no polygons in extract); "
                     "CEA match: token_set_ratio>=88 same state (agency->state), >=95 national with tie drop; token_sort guard 60.")
    print(L.summary_line(d, n), "| inferred voltage:", report["voltage_inferred_from_lines"], "| CEA matches:", len(matches))

    # ---------------- lines: endpoint snapping, scope, owner
    sub_lookup = subs[["id", "owner", "lon", "lat"]].reset_index(drop=True)
    for end in ("from", "to"):
        e_ok = lines[f"lon_{end}"].notna().to_numpy()
        q = pts(lines[f"lon_{end}"].fillna(0), lines[f"lat_{end}"].fillna(0))
        qi, ti = sub_tree.query_nearest(q, max_distance=SNAP_RADIUS_KM, return_distance=False, all_matches=False)
        sel = e_ok[qi] & sub_ok[ti]
        col = np.array([None] * len(lines), dtype=object)
        col[qi[sel]] = sub_lookup.id.to_numpy()[ti[sel]]
        lines[f"{end}_substation_id"] = col
        dist = np.full(len(lines), np.nan)
        dist[qi[sel]] = shapely.distance(q[qi[sel]], sub_pts[ti[sel]])
        lines[f"{end}_snap_km"] = dist
    sc_from = geo.assign(lines, "lon_from", "lat_from")
    sc_to = geo.assign(lines, "lon_to", "lat_to")
    lines = pd.concat([lines, geo.assign(lines, operator_col="operator")], axis=1)
    lines["state_code_from"], lines["state_code_to"] = sc_from.state_code, sc_to.state_code
    lines["inter_state"] = (sc_from.state_code != sc_to.state_code) & sc_from.state_code.notna() & sc_to.state_code.notna()
    lines["id"] = "ln_w" + lines.osm_id.astype(str)
    lines["owner"] = lines.operator.map(normalise_owner)
    lines["owner_source"] = np.where(lines.owner.notna(), "osm", None)
    v = lines.voltage_kv
    rule_owner = np.select([v >= 380, lines.inter_state & (v >= 200), v >= 60, v > 0], ["PGCIL", "PGCIL", "STU", "DISCOM"], default=None)
    need = lines.owner.isna() & pd.notna(rule_owner)
    lines.loc[need, "owner"] = rule_owner[need.to_numpy()]
    lines.loc[need, "owner_source"] = "rule_voltage"
    own = dict(zip(sub_lookup.id, sub_lookup.owner))
    need = lines.owner.isna()
    topo = lines.loc[need, "from_substation_id"].map(own).fillna(lines.loc[need, "to_substation_id"].map(own))
    lines.loc[need, "owner"] = topo
    lines.loc[need & topo.reindex(lines.index).notna(), "owner_source"] = "topology"
    lines["owner_source"] = lines.owner_source.fillna("unknown")
    lines = sort_cols(lines, ["id"] + SCOPE_COLS + ["osm_id", "power", "name", "voltage_kv", "owner", "owner_source", "from_substation_id",
                                                    "to_substation_id", "from_snap_km", "to_snap_km", "inter_state", "length_km"])
    d, n = write_df(con, lines, "grid", "lines", "region NULLS LAST, state NULLS LAST, id")
    ch = L.Checks()
    nl, n132, both, one = con.execute(f"SELECT count(*) FILTER (WHERE power='line'), count(*) FILTER (WHERE power='line' AND voltage_kv>=100), "
                                      f"count(*) FILTER (WHERE from_substation_id IS NOT NULL AND to_substation_id IS NOT NULL), "
                                      f"count(*) FILTER (WHERE from_substation_id IS NOT NULL OR to_substation_id IS NOT NULL) "
                                      f"FROM read_parquet('{d.as_posix()}/*.parquet')").fetchall()[0]
    ch.add("line_ways_vs_08_46034_pm1pct", abs(nl - 46034) <= 460.34, line_ways=nl, all_rows=n, ge132kv=n132, expected_ge132=34658)
    L.bbox_check(con, d, ch)
    metrics = scope_checks(con, d, ch)
    metrics.update(snapped_both_ends=both, snapped_any_end=one,
                   owner_source=dict(con.execute(f"SELECT owner_source, count(*) FROM read_parquet('{d.as_posix()}/*.parquet') GROUP BY 1").fetchall()),
                   null_pct=L.null_pct(con, d))
    ch.write(d, metrics)
    L.write_schema(con, d, {**SCOPE_META, "id": (None, "ln_w<osm way id>"), "voltage_kv": ("kV", "Highest tagged voltage"),
                            "length_km": ("km", "Geodesic length"), "geom_wkb": (None, "LineString WKB, EPSG:4326 lon/lat"),
                            "lon": ("deg", "Line midpoint lon (used for state)"), "lat": ("deg", "Line midpoint lat"),
                            "from_substation_id": (None, "Nearest substation to first vertex within 500 m"),
                            "to_substation_id": (None, "Nearest substation to last vertex within 500 m"),
                            "from_snap_km": ("km", "Snap distance"), "to_snap_km": ("km", "Snap distance"),
                            "inter_state": (None, "Endpoints in different states"),
                            "owner_source": (None, "osm | rule_voltage (>=400 or inter-state>=220 PGCIL, >=66 STU, else DISCOM) | topology | unknown")},
                     {"primary_key": ["id"], "sort_key": ["region", "state", "id"]})
    L.write_manifest(d, [L.source_entry(OSM / "lines.parquet"), osm_src, bnd_src, sld_src], len(lines), n, SCRIPT, VERSION,
                     notes="Includes power=line, minor_line, cable; 08 count refers to power=line.")
    print(L.summary_line(d, n), "| snapped both ends:", both)
    del lines

    # ---------------- towers (>= 400 kV lines only)
    towers = con.execute(f"SELECT osm_id, lon, lat, line_voltage_kv, ref, operator, voltage_kv FROM read_parquet('{(OSM / 'towers.parquet').as_posix()}') "
                         f"WHERE line_voltage_kv >= 380").df()
    towers = pd.concat([towers, geo.assign(towers)], axis=1)
    towers["id"] = towers.osm_id
    towers = sort_cols(towers, ["id"] + SCOPE_COLS)
    d, n = write_df(con, towers, "grid", "towers_ge400kv", "region NULLS LAST, state NULLS LAST, id")
    ch = L.Checks()
    ch.add("towers_ge400kv_vs_08_461245_pm1pct", abs(n - 461245) <= 4612.45, rows=n, expected=461245)
    ch.add("all_ge_400kv", con.execute(f"SELECT min(line_voltage_kv) FROM read_parquet('{d.as_posix()}/*.parquet')").fetchall()[0][0] >= 380)
    L.bbox_check(con, d, ch)
    metrics = scope_checks(con, d, ch)
    metrics["by_line_kv"] = dict(con.execute(f"SELECT line_voltage_kv, count(*) FROM read_parquet('{d.as_posix()}/*.parquet') GROUP BY 1 ORDER BY 2 DESC LIMIT 10").fetchall())
    ch.write(d, metrics)
    L.write_schema(con, d, {**SCOPE_META, "id": (None, "OSM node id"), "line_voltage_kv": ("kV", "Voltage of the carrying line")},
                   {"primary_key": ["id"], "sort_key": ["region", "state", "id"], "note": "tile-only layer; not devices"})
    L.write_manifest(d, [L.source_entry(OSM / "towers.parquet"), osm_src, bnd_src], 1612362, n, SCRIPT, VERSION,
                     notes="Filtered to towers on >=400 kV lines (line_voltage_kv>=380) per retention rule.")
    print(L.summary_line(d, n))
    del towers

    # ---------------- plants + GPPD
    plants = con.execute(f"SELECT * FROM read_parquet('{(OSM / 'plants.parquet').as_posix()}')").df()
    plants = pd.concat([plants, geo.assign(plants, operator_col="operator")], axis=1)
    plants["id"] = "pl_" + plants.osm_type.str[0] + plants.osm_id.astype(str)
    plants["fuel"] = plants["plant:source"].fillna("").str.split(";").str[0].replace({"": None, "diesel": "oil", "biogas": "biomass", "biofuel": "biomass", "waste": "biomass"})

    def mw(s):
        if not isinstance(s, str):
            return np.nan
        m_ = re.match(r"^\s*([\d.,]+)\s*(gw|mw|kw|w)?", s.strip().lower())
        if not m_:
            return np.nan
        val = float(m_.group(1).replace(",", ""))
        return val * {"gw": 1000, "mw": 1, "kw": 1e-3, "w": 1e-6, None: 1}[m_.group(2)]
    plants["capacity_mw_osm"] = plants["plant:output:electricity"].map(mw)
    gp = pd.read_csv(GPPD)
    gp["fuel"] = gp.primary_fuel.str.lower()
    plants["gppd_id"], plants["gppd_name"], plants["gppd_capacity_mw"], plants["gppd_dist_km"] = None, None, np.nan, np.nan
    for fuel, g in gp.groupby("fuel"):
        tgt = plants[(plants.fuel == fuel) & plants.lon.notna()]
        if tgt.empty:
            continue
        gt = STRtree(pts(g.longitude, g.latitude))
        q = pts(tgt.lon, tgt.lat)
        qi, ti = gt.query_nearest(q, max_distance=GPPD_RADIUS_KM, all_matches=False)
        dist = shapely.distance(q[qi], gt.geometries[ti])
        ix = tgt.index[qi]
        plants.loc[ix, "gppd_id"] = g.gppd_idnr.to_numpy()[ti]
        plants.loc[ix, "gppd_name"] = g.name.to_numpy()[ti]
        plants.loc[ix, "gppd_capacity_mw"] = g.capacity_mw.to_numpy()[ti]
        plants.loc[ix, "gppd_dist_km"] = dist
    plants["capacity_mw"] = plants.capacity_mw_osm.fillna(plants.gppd_capacity_mw)
    plants["capacity_source"] = np.where(plants.capacity_mw_osm.notna(), "osm", np.where(plants.gppd_capacity_mw.notna(), "gppd_2km_same_fuel", "unknown"))
    plants = sort_cols(plants, ["id"] + SCOPE_COLS + ["osm_type", "osm_id", "name", "fuel", "capacity_mw", "capacity_source"])
    d, n = write_df(con, plants, "grid", "plants", "region NULLS LAST, state NULLS LAST, id")
    ch = L.Checks()
    ch.add("count_vs_08_4430", n == 4430, rows=n)
    L.bbox_check(con, d, ch)
    metrics = scope_checks(con, d, ch)
    metrics.update(capacity_source=dict(con.execute(f"SELECT capacity_source, count(*) FROM read_parquet('{d.as_posix()}/*.parquet') GROUP BY 1").fetchall()),
                   total_capacity_gw=con.execute(f"SELECT round(sum(capacity_mw)/1000,1) FROM read_parquet('{d.as_posix()}/*.parquet')").fetchall()[0][0])
    ch.write(d, metrics)
    L.write_schema(con, d, {**SCOPE_META, "capacity_mw": ("MW", "OSM plant:output:electricity, else GPPD nearest same-fuel plant <=2 km"),
                            "gppd_dist_km": ("km", "Distance to matched GPPD plant")}, {"primary_key": ["id"], "sort_key": ["region", "state", "id"]})
    L.write_manifest(d, [L.source_entry(OSM / "plants.parquet"), L.source_entry(GPPD), osm_src, bnd_src], len(plants), n, SCRIPT, VERSION)
    print(L.summary_line(d, n))

    # ---------------- essential sites -> nearest <=66 kV class substation, backup hours
    es = con.execute(f"SELECT * EXCLUDE (state) FROM read_parquet('{(OSM / 'essential_services.parquet').as_posix()}')").df()
    es = pd.concat([es, geo.assign(es, operator_col=None)], axis=1)
    es["id"] = "es_" + es.osm_type.str[0] + es.osm_id.astype(str)
    feeders = subs[sub_ok & ((subs.voltage_kv <= 66) | subs.voltage_kv.isna())].reset_index(drop=True)
    ft = STRtree(pts(feeders.lon, feeders.lat))
    q = pts(es.lon, es.lat)
    qi, ti = ft.query_nearest(q, all_matches=False)
    es.loc[es.index[qi], "feeder_substation_id"] = feeders.id.to_numpy()[ti]
    es.loc[es.index[qi], "feeder_distance_km"] = shapely.distance(q[qi], ft.geometries[ti])
    es.loc[es.index[qi], "feeder_substation_kv"] = feeders.voltage_kv.to_numpy()[ti]
    bh = tomllib.loads(BACKUP.read_text(encoding="utf-8"))
    es = es.join(NAMER.label(es, "kind", ("name:en", "name") if "name:en" in es else ("name",), state_col="state_code"))
    es["backup_hours"] = [bh.get(s, {}).get(k, {}).get("total_h", bh["default_total_h"]) for s, k in zip(es.sector, es.kind)]
    es["backup_confidence"] = [bh.get(s, {}).get(k, {}).get("confidence", "default") for s, k in zip(es.sector, es.kind)]
    es = sort_cols(es, ["id"] + SCOPE_COLS + ["osm_type", "osm_id", "sector", "kind", "name", "lon", "lat", "feeder_substation_id",
                                              "feeder_distance_km", "feeder_substation_kv", "backup_hours", "backup_confidence"])
    d, n = write_df(con, es, "grid", "essential_sites", "region NULLS LAST, state NULLS LAST, id")
    ch = L.Checks()
    ch.add("count_vs_08_86123_pm1pct", abs(n - 86123) <= 861.23, rows=n)
    ch.add("all_linked_to_feeder", con.execute(f"SELECT count(*) FROM read_parquet('{d.as_posix()}/*.parquet') WHERE feeder_substation_id IS NULL").fetchall()[0][0] == 0)
    L.bbox_check(con, d, ch)
    metrics = scope_checks(con, d, ch)
    metrics["feeder_distance_km_quantiles"] = con.execute(f"SELECT quantile_cont(feeder_distance_km,[0.5,0.9,0.99]) FROM read_parquet('{d.as_posix()}/*.parquet')").fetchall()[0][0]
    metrics["backup_hours_by_kind"] = {f"{a}.{b}": c for a, b, c in con.execute(f"SELECT sector, kind, any_value(backup_hours) FROM read_parquet('{d.as_posix()}/*.parquet') GROUP BY ALL ORDER BY 1,2").fetchall()}
    ch.write(d, metrics)
    L.write_schema(con, d, {**SCOPE_META, "feeder_substation_id": (None, "Nearest substation with voltage <=66 kV or unknown voltage (distribution class)"),
                            "feeder_distance_km": ("km", "Distance to feeder substation"), "backup_hours": ("h", "config/backup_hours.toml total_h by sector.kind")},
                   {"primary_key": ["id"], "sort_key": ["region", "state", "id"]})
    L.write_manifest(d, [L.source_entry(OSM / "essential_services.parquet"), L.source_entry(BACKUP), osm_src, bnd_src], len(es), n, SCRIPT, VERSION,
                     notes="Feeder candidates include unknown-voltage substations (mostly distribution class).")
    print(L.summary_line(d, n))
    del es

    # ---------------- places
    pl = con.execute(f"SELECT * EXCLUDE (state) FROM read_parquet('{(OSM / 'places.parquet').as_posix()}')").df()
    pl = pd.concat([pl, geo.assign(pl)], axis=1)
    pl["id"] = pl.osm_id
    pl = sort_cols(pl, ["id"] + SCOPE_COLS)
    d, n = write_df(con, pl, "grid", "places", "region NULLS LAST, state NULLS LAST, id")
    ch = L.Checks()
    ch.add("count_matches_interim", n == 201117, rows=n)
    L.bbox_check(con, d, ch)
    metrics = scope_checks(con, d, ch, max_unassigned_pct=0.5)
    metrics["by_place"] = dict(con.execute(f"SELECT place, count(*) FROM read_parquet('{d.as_posix()}/*.parquet') GROUP BY 1").fetchall())
    ch.write(d, metrics)
    L.write_schema(con, d, SCOPE_META, {"primary_key": ["id"], "sort_key": ["region", "state", "id"]})
    L.write_manifest(d, [L.source_entry(OSM / "places.parquet"), osm_src, bnd_src], len(pl), n, SCRIPT, VERSION)
    print(L.summary_line(d, n))
    del pl

    # ---------------- geo: state boundaries full (WKB parquet) + simplified GeoJSON at 3 tolerances
    gdir = L.dataset_dir("geo", "state_boundaries")
    props = [{"name": geo.state_of[nm], "boundary_name": nm, "state_code": geo.code_of[nm], "rldc": geo.rldc_of[nm],
              "region": RLDC_REGION.get(geo.rldc_of[nm])} for nm in geo.names]
    bdf = pd.DataFrame(props)
    bdf["geom_wkb"] = shapely.to_wkb(np.array(geo.geoms, dtype=object))
    bdf["area_km2_approx"] = [float(shapely.area(shapely.transform(g, lambda c: km_xy(c[:, 0], c[:, 1])))) for g in geo.geoms]
    con.register("bdf", bdf)
    n = L.write_sorted(con, "SELECT * FROM bdf", gdir, "region NULLS LAST, name")
    con.unregister("bdf")
    simp = {}
    for label, tol, nd in (("hi", 0.001, 5), ("mid", 0.005, 4), ("lo", 0.02, 3)):
        sg = shapely.coverage_simplify(np.array(geo.geoms, dtype=object), tolerance=tol)
        sg = shapely.set_precision(sg, 10 ** -nd)
        sg = shapely.make_valid(sg)
        feats = [{"type": "Feature", "properties": p, "geometry": mapping(g)} for p, g in zip(props, sg)]
        out = gdir / f"states_simplified_{label}_{tol}.geojson"
        out.write_text(json.dumps({"type": "FeatureCollection", "name": f"india_states_soi_{label}", "crs_note": "EPSG:4326, [lon, lat]",
                                   "features": feats}, separators=(",", ":")), encoding="utf-8")
        nverts = int(shapely.get_num_coordinates(sg).sum())
        simp[label] = {"file": out.name, "tolerance_deg": tol, "bytes": out.stat().st_size, "vertices": nverts,
                       "all_valid": bool(shapely.is_valid(sg).all()), "features": len(feats)}
    ch = L.Checks()
    ch.add("36_features", n == 36, rows=n)
    ch.add("all_states_mapped_to_sldcs", all(p["state_code"] for p in props))
    ch.add("simplified_valid", all(s["all_valid"] for s in simp.values()), **{k: v["vertices"] for k, v in simp.items()})
    ch.add("lon_lat_order", all(68 <= shapely.get_x(shapely.centroid(g)) <= 98 and 6 <= shapely.get_y(shapely.centroid(g)) <= 38 for g in geo.geoms))
    ch.add("jk_ladakh_present_soi", {"Jammu & Kashmir", "Ladakh"} <= set(geo.names))
    ch.write(gdir, {"simplified": simp, "full_vertices": int(sum(shapely.get_num_coordinates(g) for g in geo.geoms))})
    L.write_schema(con, gdir, {"geom_wkb": (None, "Full-resolution (Multi)Polygon WKB EPSG:4326"), "area_km2_approx": ("km2", "Equirectangular approx")},
                   {"primary_key": ["state_code"], "sort_key": ["region", "name"],
                    "geojson_files": {k: v["file"] for k, v in simp.items()},
                    "note": "Simplified with shapely.coverage_simplify (shared borders stay topologically consistent). SoI-compliant DataMeet source."})
    L.write_manifest(gdir, [bnd_src, sld_src], 36, n, SCRIPT, VERSION)
    print(L.summary_line(gdir, n), simp)
    print(f"done in {time.time() - t0:.0f}s peak_rss_mb={L.peak_rss_mb()}", report)


if __name__ == "__main__":
    main()
