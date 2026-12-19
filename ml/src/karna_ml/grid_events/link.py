"""Asset linking: event end/station names -> grid/substations (RapidFuzz, within region) -> grid/lines.

match_method: exact (normalised key equal) | alias (CEA match name / abbreviation expansion) | fuzzy (ratio >= threshold)
Links below the threshold stay unlinked (`inferred=false` at the event level when nothing linked).
"""
from __future__ import annotations

import re
from collections import defaultdict

import pandas as pd
from rapidfuzz import fuzz, process

LINKER_VERSION = "1.0.0"
FUZZY_MIN = 88          # ratio on space-free keys
MIN_KEY_LEN = 4

_SUFFIX = re.compile(r"\b(?:sub\s*-?\s*station|substation|s\s*/\s*s|ss|gss|pss|pooling|pool|power\s*house|ph|"
                     r"tps|stps|sstps|tpp|stpp|hep|hpp|hps|hydro|ccpp|gpp|gbpp|nhpc|ntpc|pg|pgcil|kv|new|old|"
                     r"i{1,3}|iv|grid|station|switching|sw|stn|rs|ups?|end|bay|gis|ais|ckt|lines?|bus|hvdc|dop|gtg|stg|and)\b", re.I)
ABBREV = {"gr": "greater", "n": "new", "nagr": "nagar", "pur": "pur"}


def norm_key(name: str | None) -> str:
    if not name:
        return ""
    s = str(name).lower()
    s = re.sub(r"\([^)]*\)", " ", s)
    s = s.replace("&", " ").replace("_", " ")
    s = re.sub(r"\b(gr)\.?\s*", "greater ", s)
    s = re.sub(r"[^a-z ]", " ", s)
    s = _SUFFIX.sub(" ", s)
    s = re.sub(r"\s+", "", s)
    return s


class SubstationIndex:
    """Region-scoped name index over grid/substations (OSM name + CEA match name)."""

    def __init__(self, subs: pd.DataFrame):
        self.subs = subs.set_index("id")
        self.by_region: dict[str | None, dict[str, list[str]]] = defaultdict(lambda: defaultdict(list))
        for r in subs.itertuples(index=False):
            for nm in (r.name, r.cea_match_name):
                k = norm_key(nm)
                if len(k) >= MIN_KEY_LEN:
                    self.by_region[r.region][k].append(r.id)
                    self.by_region["*"][k].append(r.id)
        self.keys = {reg: list(d.keys()) for reg, d in self.by_region.items()}

    def _pick(self, ids: list[str], kv: float | None) -> str:
        if len(ids) == 1 or kv is None:
            # prefer the highest-voltage substation of that name
            return max(ids, key=lambda i: (self.subs.at[i, "voltage_kv"] or 0))
        return min(ids, key=lambda i: abs((self.subs.at[i, "voltage_kv"] or 0) - kv))

    def match(self, name: str, region: str | None, kv: float | None = None) -> dict | None:
        k = norm_key(name)
        if len(k) < MIN_KEY_LEN:
            return None
        regs = [region] if region in self.by_region else []
        regs.append("*")
        for reg in regs:
            d = self.by_region[reg]
            if k in d:
                return {"substation_id": self._pick(d[k], kv), "score": 100.0,
                        "method": "exact" if reg != "*" else "exact_any_region", "key": k}
        for reg in regs[:1] or ["*"]:
            keys = self.keys.get(reg) or []
            if not keys:
                continue
            hit = process.extractOne(k, keys, scorer=fuzz.ratio, score_cutoff=FUZZY_MIN)
            if hit:
                cand, score, _ = hit
                # guard: very short keys need near-exact matches
                if len(k) < 6 and score < 95:
                    continue
                return {"substation_id": self._pick(self.by_region[reg][cand], kv), "score": float(score),
                        "method": "fuzzy", "key": k, "matched_key": cand}
        return None


class LineIndex:
    def __init__(self, lines: pd.DataFrame):
        self.pair: dict[frozenset, list[tuple[str, float]]] = defaultdict(list)
        self.by_sub: dict[str, list[str]] = defaultdict(list)
        for r in lines.itertuples(index=False):
            a, b = r.from_substation_id, r.to_substation_id
            if isinstance(a, str) and isinstance(b, str) and a != b:
                self.pair[frozenset((a, b))].append((r.id, r.voltage_kv))
            for s in (a, b):
                if isinstance(s, str):
                    self.by_sub[s].append(r.id)

    def lines_between(self, a: str, b: str, kv: float | None) -> list[str]:
        c = self.pair.get(frozenset((a, b)), [])
        if kv is not None:
            same = [i for i, v in c if v and abs(v - kv) < 1]
            if same:
                return same
        return [i for i, _ in c]

    def degree(self, sub: str) -> int:
        return len(self.by_sub.get(sub, []))


def link_event(elements: list[dict], detail_names: list[str], region: str | None,
               sidx: SubstationIndex, lidx: LineIndex) -> dict:
    subs: dict[str, dict] = {}
    lines: list[str] = []
    n_names = n_linked_names = 0
    for e in elements:
        ids = []
        for nm in e["ends"]:
            n_names += 1
            m = sidx.match(nm, region, e.get("kv"))
            if m:
                n_linked_names += 1
                ids.append(m["substation_id"])
                if m["substation_id"] not in subs or subs[m["substation_id"]]["score"] < m["score"]:
                    subs[m["substation_id"]] = {**m, "name": nm, "source": "elements"}
        e["substation_ids"] = ids
        if e["kind"] in ("line", "hvdc") and len(ids) >= 2:
            ls = lidx.lines_between(ids[0], ids[1], e.get("kv"))
            e["line_ids"] = ls
            lines.extend(ls)
        else:
            e["line_ids"] = []
    for nm in detail_names:
        m = sidx.match(nm, region)
        if m and m["substation_id"] not in subs:
            subs[m["substation_id"]] = {**m, "name": nm, "source": "details"}
    best = max((v["score"] for v in subs.values()), default=None)
    methods = sorted({v["method"] for v in subs.values()})
    return {"substation_ids": list(subs.keys()), "line_ids": list(dict.fromkeys(lines)),
            "match_score": best, "match_method": "+".join(methods) if methods else "unlinked",
            "inferred": bool(subs), "n_names": n_names, "n_names_linked": n_linked_names,
            "links": [{"substation_id": k, **{kk: vv for kk, vv in v.items() if kk != "substation_id"}} for k, v in subs.items()]}
