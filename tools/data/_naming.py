"""Readable labels for unnamed OSM sites: "<kind label>, <nearest real OSM place>" (config/domains.yaml site_labels).

OpenStreetMap leaves most street furniture unnamed (95% of traffic signals, most water towers, half the substations).
A real OSM name always wins; otherwise the label is the kind plus the nearest city / town / village from the same OSM
extract (data/interim/osm/places.parquet), e.g. "Traffic signal, Karol Bagh". Distances use a local equirectangular
projection, which is accurate at these few-km scales.
"""
from __future__ import annotations

from pathlib import Path

import numpy as np
import pandas as pd
import yaml
from shapely import points
from shapely.strtree import STRtree

ROOT = Path(__file__).resolve().parents[2]


class Namer:
    def __init__(self, places_parquet: Path | None = None):
        cfg = yaml.safe_load((ROOT / "config" / "domains.yaml").read_text(encoding="utf-8"))
        self.labels: dict[str, str] = cfg["site_labels"]
        self.max_km: float = float(cfg["naming"]["max_place_km"])
        pl = pd.read_parquet(places_parquet or ROOT / "data" / "interim" / "osm" / "places.parquet",
                             columns=["name", "name_en", "place", "lon", "lat"])
        pl["label"] = pl["name_en"].where(pl["name_en"].notna() & (pl["name_en"].astype(str).str.len() > 0), pl["name"])
        pl = pl[pl["label"].notna() & (pl["label"].astype(str).str.strip() != "")].reset_index(drop=True)
        self.place_names = pl["label"].astype(str).to_numpy()
        self.plon, self.plat = pl["lon"].to_numpy(), pl["lat"].to_numpy()
        self.tree = STRtree(points(self.plon, self.plat))

    def nearest(self, lon: np.ndarray, lat: np.ndarray) -> tuple[np.ndarray, np.ndarray]:
        """Nearest named place and its distance in km for each point."""
        q = points(np.asarray(lon, float), np.asarray(lat, float))
        qi, ti = self.tree.query_nearest(q, all_matches=False)
        names = np.full(len(q), None, dtype=object)
        km = np.full(len(q), np.nan)
        names[qi] = self.place_names[ti]
        dx = (self.plon[ti] - np.asarray(lon, float)[qi]) * np.cos(np.radians(np.asarray(lat, float)[qi])) * 111.32
        dy = (self.plat[ti] - np.asarray(lat, float)[qi]) * 110.57
        km[qi] = np.hypot(dx, dy)
        return names, km

    def label(self, df: pd.DataFrame, kind_col: str, name_cols: tuple[str, ...] = ("name",), state_col: str | None = "state",
              extra: pd.Series | None = None) -> pd.DataFrame:
        """Returns columns near_place, near_place_km, display_name for df (lon/lat columns required)."""
        names, km = self.nearest(df["lon"].to_numpy(), df["lat"].to_numpy())
        real = pd.Series([None] * len(df), index=df.index, dtype=object)
        for c in name_cols:
            if c in df:
                # a "name" with no letters (OSM has substations named "+" or "1") is no name: use the generated label
                v = df[c].where(df[c].notna() & df[c].astype(str).str.contains(r"[A-Za-zऀ-ॿ]", regex=True))
                real = real.where(real.notna(), v)
        kind = df[kind_col].map(lambda k: self.labels.get(str(k), str(k).replace("_", " ").capitalize()))
        where = pd.Series(names, index=df.index).where(pd.Series(km, index=df.index) <= self.max_km)
        if state_col and state_col in df:
            where = where.where(where.notna(), df[state_col])
        made = kind + where.map(lambda w: f", {w}" if isinstance(w, str) and w else "")
        if extra is not None:
            made = made + extra.map(lambda e: f" ({e})" if isinstance(e, str) and e.strip() else "")
        return pd.DataFrame({"near_place": names, "near_place_km": np.round(km, 2),
                             "display_name": real.where(real.notna(), made)}, index=df.index)
