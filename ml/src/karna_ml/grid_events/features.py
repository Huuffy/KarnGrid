"""M34 feature construction shared by the lake build (tools/data/process/grid/grid_event_features.py) and live
scoring (karna_ml.models.m34): element parsing + linking + causes + context + leakage-free history.
"""
from __future__ import annotations

import bisect
import re
from collections import defaultdict

import numpy as np
import pandas as pd

from . import link as Lk
from . import parse as P

FEATURES_VERSION = "1.0.0"
SPLIT_TRAIN_END = pd.Timestamp("2024-07-01", tz="Asia/Kolkata")
SPLIT_VAL_END = pd.Timestamp("2025-07-01", tz="Asia/Kolkata")
KINDS = ["line", "ict", "generator", "bus", "hvdc", "reactor", "station", "other"]

STATE_ALIASES = {
    "jammu & kashmir": "Jammu & Kashmir", "j & k": "Jammu & Kashmir", "j&k": "Jammu & Kashmir", "jammu and kashmir": "Jammu & Kashmir",
    "tamilnadu": "Tamil Nadu", "uttrakhand": "Uttarakhand", "uttaranchal": "Uttarakhand", "new delhi": "Delhi", "orissa": "Odisha",
    "pondicherry": "Puducherry", "chattisgarh": "Chhattisgarh", "chhatisgarh": "Chhattisgarh", "telengana": "Telangana",
    "dvc": "Damodar Valley Corporation (control area spanning WB + JH)", "damodar valley corporation": "Damodar Valley Corporation (control area spanning WB + JH)",
}


def split_of(ts: pd.Timestamp | None) -> str | None:
    if ts is None or pd.isna(ts):
        return None
    t = ts.tz_convert("Asia/Kolkata")
    return "train" if t < SPLIT_TRAIN_END else ("val" if t < SPLIT_VAL_END else "test")


def resolve_state(area: str | None, details: str | None, linked_states: list[str], states: list[str]) -> tuple[str | None, str]:
    """State from the event's area column, then a state name in the text, then the linked substations' majority state."""
    low = {s.lower(): s for s in states}
    for txt, src in ((area, "area"), (details, "details")):
        if not isinstance(txt, str) or not txt:
            continue
        t = txt.lower()
        for a, s in STATE_ALIASES.items():
            if re.search(rf"\b{re.escape(a)}\b", t):
                return s, src
        for k, s in sorted(low.items(), key=lambda kv: -len(kv[0])):
            if len(k) > 3 and re.search(rf"\b{re.escape(k)}\b", t):
                return s, src
    if linked_states:
        vals, cnt = np.unique(linked_states, return_counts=True)
        return str(vals[cnt.argmax()]), "linked_substations"
    return None, "none"


def element_summary(elements: list[dict]) -> dict:
    kinds = [e["kind"] for e in elements]
    kvs = [e["kv"] for e in elements if e.get("kv")]
    first = elements[0] if elements else {}
    out = {"n_elements": len(elements), "n_circuits": int(sum(e.get("n_circuits", 1) for e in elements)),
           "first_kind": first.get("kind", "none"), "first_kv": first.get("kv"),
           "kv_max": max(kvs) if kvs else None, "kv_min": min(kvs) if kvs else None}
    for k in KINDS:
        out[f"n_{k}"] = kinds.count(k)
    return out


def history_features(df: pd.DataFrame, key_col: str = "element_keys", area_col: str = "area_key") -> pd.DataFrame:
    """Per-event history using ONLY events that started strictly before the event's own start_ts.

    df: one row per event with start_ts (UTC), escalated (bool), mw_lost, element_keys (list[str]), area_key.
    Returns columns hist_el_* (max over the event's element keys) and hist_area_*.
    """
    df = df.sort_values("start_ts").reset_index(drop=True)
    areas = [a if isinstance(a, str) and a else None for a in df[area_col]]
    keyl = [list(k) if k is not None and not (isinstance(k, float) and np.isnan(k)) else [] for k in df[key_col]]
    t = ((df["start_ts"] - pd.Timestamp("1970-01-01", tz="UTC")).dt.total_seconds()).to_numpy().astype("int64")
    esc = df["escalated"].astype(bool).to_numpy()
    mw = df["mw_lost"].fillna(0).to_numpy()
    el_hist: dict[str, list[int]] = defaultdict(list)       # key -> list of row idx (in time order)
    area_hist: dict[str, list[int]] = defaultdict(list)
    rows = []
    D = 86400

    def stats(idx: list[int], now: int) -> dict:
        if not idx:
            return {"n30": 0, "n90": 0, "n365": 0, "n_all": 0, "days_since": np.nan, "gd_share": np.nan, "mw_med": np.nan}
        ts = t[idx]
        return {"n30": int((ts > now - 30 * D).sum()), "n90": int((ts > now - 90 * D).sum()),
                "n365": int((ts > now - 365 * D).sum()), "n_all": len(idx), "days_since": (now - ts.max()) / D,
                "gd_share": float(esc[idx].mean()), "mw_med": float(np.median(mw[idx]))}

    i = 0
    n = len(df)
    while i < n:
        # events with the identical start time are processed as a group so none sees the others
        j = i
        while j < n and t[j] == t[i]:
            j += 1
        for r in range(i, j):
            now = t[r]
            el = [stats(el_hist[k], now) for k in keyl[r]]
            ar = stats(area_hist[areas[r]], now) if areas[r] else stats([], now)
            row = {"event_id": df.at[r, "event_id"]}
            for f in ("n30", "n90", "n365", "n_all", "gd_share", "mw_med"):
                vals = [e[f] for e in el if not (isinstance(e[f], float) and np.isnan(e[f]))]
                row[f"hist_el_{f}"] = max(vals) if vals else (0 if f.startswith("n") else np.nan)
            ds = [e["days_since"] for e in el if not np.isnan(e["days_since"])]
            row["hist_el_days_since"] = min(ds) if ds else np.nan
            for f, v in ar.items():
                row[f"hist_area_{f}"] = v
            rows.append(row)
        for r in range(i, j):
            for k in set(keyl[r]):
                el_hist[k].append(r)
            if areas[r]:
                area_hist[areas[r]].append(r)
        i = j
    return pd.DataFrame(rows)


def element_keys(elements: list[dict], region: str | None) -> list[str]:
    """History keys: linked substation ids, else region-scoped normalised names."""
    keys = []
    for e in elements:
        if e.get("substation_ids"):
            keys.extend(e["substation_ids"])
        else:
            for nm in e["ends"]:
                k = Lk.norm_key(nm)
                if len(k) >= 4:
                    keys.append(f"name:{region}:{k}")
    return list(dict.fromkeys(keys))


def parse_and_link(ev: pd.DataFrame, sidx: Lk.SubstationIndex, lidx: Lk.LineIndex) -> pd.DataFrame:
    rows = []
    for r in ev.itertuples(index=False):
        els = P.parse_elements(r.elements_tripped)
        el_src = "elements_tripped"
        if not els:
            els = P.parse_elements(r.details)
            el_src = "details"
        lk = Lk.link_event(els, P.detail_stations(r.details), r.region, sidx, lidx)
        cause, hits = P.cause_rules(r.details, r.elements_tripped)
        flags = P.antecedent_flags(r.details)
        rows.append({"event_id": r.event_id, "elements": els, "elements_source": el_src, **element_summary(els),
                     "substation_ids": lk["substation_ids"], "line_ids": lk["line_ids"], "match_score": lk["match_score"],
                     "match_method": lk["match_method"], "inferred": lk["inferred"], "n_names": lk["n_names"],
                     "n_names_linked": lk["n_names_linked"], "cause": cause, "cause_hits": hits, **flags,
                     "element_keys": element_keys(els, r.region)})
    return pd.DataFrame(rows)
