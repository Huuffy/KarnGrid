"""M35 cyber-campaign precedent matcher.

Library: every ATT&CK ICS campaign, group and software (malware/tool) -> an ordered technique sequence
(tactic matrix order, then technique id; the STIX relationships carry no per-step timestamps), with all ids
resolved through attack_ics_revoked_map. Entries are enriched with targeted asset classes, software, family
(attributed group), CERT-In CIAD advisories and intel items that mention the entry or its software.

Matching: weighted Smith-Waterman local alignment of the live technique stream against every entry; match
reward = technique IDF over the library (rare techniques count more), mismatch and gap penalties, order
respected. Score -> probability by a logistic link; v1 is UNCALIBRATED (default link) until simulator runs
of D1-D12 (sim.truth.*) are available: `calibrate(runs)` fits the link (Platt) and re-registers.
"""
from __future__ import annotations

import json
import math
import re
from collections import Counter, defaultdict
from pathlib import Path

import numpy as np
import pandas as pd

from .. import artefacts as A
from .. import core as C
from .. import lake

SPEC = C.ModelSpec(
    name="M35", title="Cyber-campaign precedent matcher", module="karna_ml.models.m35_campaign",
    datasets=["cyber__attack_ics_campaign", "cyber__attack_ics_group", "cyber__attack_ics_software",
              "cyber__attack_ics_relationship", "cyber__attack_ics_revoked_map", "cyber__attack_ics_technique",
              "cyber__attack_ics_tactic", "cyber__attack_ics_asset", "cyber__certin_ciad", "intel__intel_item",
              "catalog__d3fend_attack_map", "catalog__d3fend_technique"],
    gates=[C.Gate("scenario_suite.family_top1_by_step3", ">=", 0.80, "correct family ranked first by the 3rd matched step (simulator D1-D12)"),
           C.Gate("scenario_suite.false_matches_per_day", "<=", 1.0, "false matches per day on the normal replay")],
    provenance="real", algorithm="weighted Smith-Waterman alignment (IDF rewards) + logistic link",
    status="uncalibrated", split_note="no training split: library built from all real ATT&CK ICS objects; calibration on simulator runs")

MATCH_GAP = 0.35
MISMATCH = 0.25
DEFAULT_LINK = {"a": 6.0, "b": 0.55, "calibrated": False}


def _resolver() -> dict[str, str]:
    rm = lake.q("SELECT old_id, new_id FROM cyber__attack_ics_revoked_map")
    m = dict(zip(rm.old_id, rm.new_id))
    # follow chains
    def res(x):
        seen = set()
        while x in m and x not in seen:
            seen.add(x)
            x = m[x]
        return x
    return {k: res(k) for k in m}


def build_library() -> dict:
    res = _resolver()
    R = lambda t: res.get(t, t)  # noqa: E731
    tech = lake.q("SELECT technique_id, name, tactics, revoked, deprecated, status FROM cyber__attack_ics_technique")
    tac = lake.q("SELECT tactic_id, name, shortname, matrix_order FROM cyber__attack_ics_tactic")
    tac_order = dict(zip(tac.tactic_id, tac.matrix_order))
    tac_name = dict(zip(tac.tactic_id, tac.name))
    t_info = {}
    for r in tech.itertuples(index=False):
        tl = list(r.tactics) if r.tactics is not None else []
        t_info[r.technique_id] = {"name": r.name, "tactics": tl,
                                  "order": min([tac_order.get(t, 99) for t in tl] or [99]),
                                  "tactic": tac_name.get(min(tl, key=lambda t: tac_order.get(t, 99))) if tl else None}
    rel = lake.q("SELECT relationship_type, src_type, src_id, dst_type, dst_id, status FROM cyber__attack_ics_relationship "
                 "WHERE coalesce(status,'active') <> 'revoked'")
    camp = lake.q("SELECT campaign_id AS id, name, description, aliases, first_seen, status FROM cyber__attack_ics_campaign")
    grp = lake.q("SELECT group_id AS id, name, description, aliases, status FROM cyber__attack_ics_group")
    sw = lake.q("SELECT software_id AS id, name, description, aliases, status, software_type FROM cyber__attack_ics_software")
    uses = defaultdict(set)
    targets = defaultdict(set)
    attributed = {}
    sw_used_by = defaultdict(set)
    for r in rel.itertuples(index=False):
        if r.relationship_type == "uses" and r.dst_type == "attack-pattern":
            uses[r.src_id].add(R(r.dst_id))
        elif r.relationship_type == "uses" and r.dst_type in ("malware", "tool"):
            uses[r.src_id].add("SW:" + r.dst_id)
            sw_used_by[r.dst_id].add(r.src_id)
        elif r.relationship_type == "targets":
            targets[R(r.src_id)].add(r.dst_id)
        elif r.relationship_type == "attributed-to":
            attributed[r.src_id] = r.dst_id
    assets = lake.q("SELECT asset_id, name FROM cyber__attack_ics_asset")
    asset_name = dict(zip(assets.asset_id, assets.name))
    names = {**dict(zip(camp.id, camp.name)), **dict(zip(grp.id, grp.name)), **dict(zip(sw.id, sw.name))}
    # D3FEND countermeasures per technique
    d3 = lake.q("SELECT m.attack_id, m.d3fend_id, any_value(t.label) AS name, any_value(t.tactic) AS d3_tactic FROM catalog__d3fend_attack_map m "
                "LEFT JOIN catalog__d3fend_technique t ON t.d3fend_id = m.d3fend_id GROUP BY 1, 2")
    d3map = defaultdict(list)
    for r in d3.itertuples(index=False):
        d3map[R(r.attack_id)].append({"id": r.d3fend_id, "name": r.name})
    # CIAD / intel enrichment by name/alias mention
    ciad = lake.q("SELECT code, title, issued, overview, software_affected, cves FROM cyber__certin_ciad")
    intel = lake.q("SELECT id, title, summary, published, source, techniques FROM intel__intel_item")
    ciad_txt = (ciad.title.fillna("") + " " + ciad.overview.fillna("") + " " + ciad.software_affected.fillna("")).str.lower()
    intel_txt = (intel.title.fillna("") + " " + intel.summary.fillna("")).str.lower()

    def mentions(terms: list[str], txt: pd.Series) -> list[int]:
        terms = [t.lower() for t in terms if t and len(t) >= 5]
        if not terms:
            return []
        rx = re.compile("|".join(r"\b" + re.escape(t) + r"\b" for t in terms))
        return [i for i, s in enumerate(txt) if rx.search(s)]

    entries = []
    for kind, df in (("campaign", camp), ("group", grp), ("software", sw)):
        for r in df.itertuples(index=False):
            techs = {t for t in uses.get(r.id, set()) if not t.startswith("SW:")}
            swids = [t[3:] for t in uses.get(r.id, set()) if t.startswith("SW:")]
            if kind == "campaign":   # a campaign's sequence includes techniques of the software it used
                for s in swids:
                    techs |= {t for t in uses.get(s, set()) if not t.startswith("SW:")}
            techs = {t for t in techs if t in t_info}
            if len(techs) < 2:
                continue
            seq = sorted(techs, key=lambda t: (t_info[t]["order"], t))
            if kind == "campaign":
                fam_id = attributed.get(r.id, r.id)
            elif kind == "software":
                users = sorted(u for u in sw_used_by.get(r.id, set()) if u.startswith("G"))
                fam_id = users[0] if users else r.id
            else:
                fam_id = r.id
            aliases = list(r.aliases) if r.aliases is not None else []
            terms = list(dict.fromkeys([r.name] + aliases + [names.get(s, "") for s in swids]))
            entries.append({
                "id": r.id, "kind": kind, "name": r.name, "status": r.status, "family_id": fam_id, "family": names.get(fam_id, fam_id),
                "sequence": seq, "tactics": [t_info[t]["tactic"] for t in seq], "technique_names": [t_info[t]["name"] for t in seq],
                "software": [{"id": s, "name": names.get(s)} for s in swids],
                "assets": sorted({asset_name.get(a, a) for t in seq for a in targets.get(t, set())}),
                "first_seen": getattr(r, "first_seen", None),
                "ciad": [ciad.code.iloc[i] for i in mentions(terms, ciad_txt)][:10],
                "intel": [{"id": intel.id.iloc[i], "title": intel.title.iloc[i]} for i in mentions(terms, intel_txt)][:10]})
    df_ = Counter(t for e in entries for t in set(e["sequence"]))
    N = len(entries)
    idf = {t: math.log((N + 1) / (n + 0.5)) for t, n in df_.items()}
    return {"entries": entries, "idf": idf, "technique_names": {k: v["name"] for k, v in t_info.items()},
            "technique_tactic": {k: v["tactic"] for k, v in t_info.items()},
            "d3fend": {k: v[:5] for k, v in d3map.items()}, "revoked_map": res, "link": dict(DEFAULT_LINK),
            "params": {"gap": MATCH_GAP, "mismatch": MISMATCH}}


def smith_waterman(obs: list[str], ref: list[str], idf: dict[str, float], gap: float = MATCH_GAP,
                   mismatch: float = MISMATCH) -> tuple[float, list[tuple[int, int]]]:
    """Local alignment; returns (score, aligned (obs_i, ref_j) match pairs)."""
    n, m = len(obs), len(ref)
    H = np.zeros((n + 1, m + 1))
    for i in range(1, n + 1):
        for j in range(1, m + 1):
            s = idf.get(obs[i - 1], 1.0) if obs[i - 1] == ref[j - 1] else -mismatch
            H[i, j] = max(0.0, H[i - 1, j - 1] + s, H[i - 1, j] - gap, H[i, j - 1] - gap)
    i, j = np.unravel_index(np.argmax(H), H.shape)
    best = float(H[i, j])
    pairs = []
    while i > 0 and j > 0 and H[i, j] > 0:
        if obs[i - 1] == ref[j - 1] and np.isclose(H[i, j], H[i - 1, j - 1] + idf.get(obs[i - 1], 1.0)):
            pairs.append((i - 1, j - 1))
            i, j = i - 1, j - 1
        elif np.isclose(H[i, j], H[i - 1, j] - gap):
            i -= 1
        elif np.isclose(H[i, j], H[i, j - 1] - gap):
            j -= 1
        else:
            i, j = i - 1, j - 1
    return best, pairs[::-1]


class M35Predictor:
    """Loaded by karna_ml.serve.load('M35')."""

    def __init__(self, d: Path | None = None, lib: dict | None = None):
        self.lib = lib if lib is not None else A.read_json(Path(d) / "model.json")
        self.idf = self.lib["idf"]
        self.res = self.lib["revoked_map"]

    def resolve(self, t: str) -> str:
        return self.res.get(t, t)

    def match(self, techniques: list[str], top: int = 3, min_steps: int = 1) -> list[dict]:
        obs = [self.resolve(t) for t in techniques if t]
        out = []
        for e in self.lib["entries"]:
            score, pairs = smith_waterman(obs, e["sequence"], self.idf, **{k: self.lib["params"][k] for k in ("gap", "mismatch")})
            if len(pairs) < min_steps:
                continue
            denom = sum(self.idf.get(t, 1.0) for t in dict.fromkeys(obs)) or 1.0
            cover = sum(self.idf.get(e["sequence"][j], 1.0) for _, j in pairs) / (sum(self.idf.get(t, 1.0) for t in e["sequence"]) or 1)
            norm = 0.7 * min(score / denom, 1.0) + 0.3 * cover
            L = self.lib["link"]
            p = 1 / (1 + math.exp(-L["a"] * (norm - L["b"])))
            last = pairs[-1][1] if pairs else -1
            nxt = e["sequence"][last + 1: last + 4]
            out.append({"entry_id": e["id"], "name": e["name"], "kind": e["kind"], "family": e["family"], "score": score,
                        "norm_score": norm, "probability": p, "calibrated": L.get("calibrated", False),
                        "matched_steps": len(pairs), "matched": [e["sequence"][j] for _, j in pairs],
                        "campaign_length": len(e["sequence"]),
                        "next_techniques": [{"id": t, "name": self.lib["technique_names"].get(t), "tactic": self.lib["technique_tactic"].get(t),
                                             "d3fend": self.lib["d3fend"].get(t, [])} for t in nxt],
                        "assets": e["assets"][:8], "ciad": e["ciad"][:5], "intel": e["intel"][:3]})
        out.sort(key=lambda x: (-x["probability"], -x["score"]))
        return out[:top]

    def predict_proba(self, df: pd.DataFrame) -> np.ndarray:
        """df with a `techniques` column (list per row) -> best-match probability per row."""
        return np.array([(self.match(list(t), top=1) or [{"probability": 0.0}])[0]["probability"] for t in df["techniques"]])

    def explain(self, df: pd.DataFrame) -> list[dict]:
        return [(self.match(list(t), top=1) or [None])[0] for t in df["techniques"]]


def self_consistency(pred: M35Predictor, runs_per_entry: int = 20, seed: int = C.SEED) -> dict:
    """Library self-consistency (NOT the gate): noisy partial replays of each entry (20% dropped steps, one random
    noise technique per 3 steps) -> is the entry's family ranked first after 3 matched steps? Plus random
    'normal' technique streams -> how many cross the default CAMP-1 threshold (0.7, >= 3 steps)."""
    rng = np.random.default_rng(seed)
    techs = list(pred.idf)
    ok = tot = 0
    by_family = defaultdict(lambda: [0, 0])
    for e in pred.lib["entries"]:
        if len(e["sequence"]) < 4:
            continue
        for _ in range(runs_per_entry):
            seq = [t for t in e["sequence"] if rng.random() > 0.2]
            noisy = []
            for i, t in enumerate(seq):
                noisy.append(t)
                if i % 3 == 2:
                    noisy.append(techs[rng.integers(len(techs))])
            # first prefix with >= 3 matched steps to this entry
            for k in range(3, len(noisy) + 1):
                m = pred.match(noisy[:k], top=1)
                _, pairs = smith_waterman([pred.resolve(x) for x in noisy[:k]], e["sequence"], pred.idf)
                if len(pairs) >= 3:
                    hit = bool(m) and m[0]["family"] == e["family"]
                    ok += hit
                    tot += 1
                    by_family[e["family"]][0] += hit
                    by_family[e["family"]][1] += 1
                    break
    fm = 0
    n_norm = 300
    for _ in range(n_norm):
        stream = [techs[rng.integers(len(techs))] for _ in range(6)]
        m = pred.match(stream, top=1)
        fm += bool(m) and m[0]["probability"] >= 0.7 and m[0]["matched_steps"] >= 3
    return {"family_top1_by_step3": ok / max(tot, 1), "runs": tot,
            "by_family": {k: v[0] / v[1] for k, v in by_family.items()},
            "random_stream_false_match_rate": fm / n_norm, "random_streams": n_norm,
            "note": "library self-consistency on noisy replays of the library itself; optimistic; not the plan gate"}


def load_from_simulator(path: str | Path) -> list[dict]:
    """Simulator scenario runs: JSONL rows {run_id, scenario, family (sim.truth), day, techniques:[...], normal: bool}."""
    return [json.loads(x) for x in Path(path).read_text(encoding="utf-8").splitlines() if x.strip()]


def calibrate(runs: list[dict], version: str = "1") -> dict:
    """Fit the logistic link on simulator runs (Platt on the normalised score of the top match) and evaluate the gate."""
    from sklearn.linear_model import LogisticRegression
    d = A.ARTEFACTS / "M35" / version
    pred = M35Predictor(d)
    xs, ys, top1, fm_days = [], [], [], defaultdict(int)
    for r in runs:
        m = pred.match(r["techniques"], top=1)
        if not m:
            continue
        xs.append(m[0]["norm_score"])
        ys.append(int((not r.get("normal")) and m[0]["family"] == r.get("family")))
        if not r.get("normal") and m[0]["matched_steps"] >= 3:
            top1.append(m[0]["family"] == r.get("family"))
    lr = LogisticRegression().fit(np.array(xs).reshape(-1, 1), ys)
    a = float(lr.coef_[0, 0])
    pred.lib["link"] = {"a": a, "b": float(-lr.intercept_[0] / a), "calibrated": True, "n_runs": len(runs)}
    for r in runs:
        if r.get("normal"):
            m = pred.match(r["techniques"], top=1)
            if m and m[0]["probability"] >= 0.7 and m[0]["matched_steps"] >= 3:
                fm_days[r.get("day", 0)] += 1
    n_days = len({r.get("day", 0) for r in runs if r.get("normal")}) or 1
    A.write_json(d / "model.json", pred.lib)
    m = A.read_json(d / "metrics.json")
    m["scenario_suite"] = {"family_top1_by_step3": float(np.mean(top1)) if top1 else None,
                           "false_matches_per_day": sum(fm_days.values()) / n_days, "runs": len(runs)}
    m.pop("gates", None)
    m.pop("gate_pass", None)
    spec = C.ModelSpec(**{**SPEC.__dict__, "status": "trained"})
    return C.finish(spec, m, d, status="trained")


def train(spec: C.ModelSpec = SPEC) -> dict:
    d = A.model_dir(spec.name, spec.version)
    lib = build_library()
    A.write_json(d / "model.json", lib)
    pred = M35Predictor(lib=lib)
    sc = self_consistency(pred)
    # a real-world spot check: the opening of the 2016 Ukraine attack (Industroyer) as it would be observed
    ukr = next((e for e in lib["entries"] if e["id"] == "C0025"), None)
    demo = pred.match(ukr["sequence"][:4], top=3) if ukr else []
    metrics = {"library": {"entries": len(lib["entries"]), "by_kind": dict(Counter(e["kind"] for e in lib["entries"])),
                           "families": len({e["family"] for e in lib["entries"]}), "techniques": len(lib["idf"]),
                           "revoked_ids_resolved": len(lib["revoked_map"]),
                           "entries_with_ciad": sum(bool(e["ciad"]) for e in lib["entries"]),
                           "entries_with_intel": sum(bool(e["intel"]) for e in lib["entries"])},
               "self_consistency": sc,
               "scenario_suite": {"family_top1_by_step3": None, "false_matches_per_day": None,
                                  "status": "pending_simulator (D1-D12 sim.truth runs); probability link uncalibrated"},
               "demo_ukraine_2016_first4": [{k: x[k] for k in ("name", "family", "probability", "matched_steps")} for x in demo]}
    A.write_json(d / "features.json", {"input": "ordered list of ATT&CK technique ids (any version; revoked ids resolved)",
                                       "link": lib["link"], "params": lib["params"]})
    A.write_json(d / "shap_summary.json", {"method": "not applicable (alignment model); top IDF techniques",
                                           "top_idf": dict(sorted(lib["idf"].items(), key=lambda kv: -kv[1])[:20])})
    C.log("M35 library", metrics["library"], "self-consistency", {k: sc[k] for k in ("family_top1_by_step3", "random_stream_false_match_rate")})
    return C.finish(spec, metrics, d, status="uncalibrated",
                    headline={"library_entries": len(lib["entries"]), "self_consistency_top1": sc["family_top1_by_step3"],
                              "gate": "pending_simulator"},
                    notes="v1 uncalibrated: probability link is a default logistic; calibrate(load_from_simulator(path)) when D1-D12 runs exist")


PREDICTOR = M35Predictor
