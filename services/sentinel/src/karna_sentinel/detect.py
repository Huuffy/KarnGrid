"""Sentinel detection: rules + ML (experts/M36/novelty via karna_ml.serve.CyberBrain when its
artefacts are present) + enrichment + P1–P4 scoring. Pure logic; the clock is injected."""
from __future__ import annotations

import re

import statistics
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

import structlog
import yaml

from karna_common.settings import ROOT, load_toml

log = structlog.get_logger("sentinel")

_TAX = yaml.safe_load((ROOT / "config" / "cyber_rules" / "taxonomy.yaml").read_text(encoding="utf-8"))
IMPACT = {k: v["impact"] for k, v in _TAX["classes"].items()}
STAGE = {k: (v["stage"], v["stage_weight"]) for k, v in _TAX["classes"].items()}
KILLCHAIN_ORDER = list(_TAX["killchain_order"])
OT_SURFACES = set(_TAX["ot_surfaces"])
# A missing field never matches: "not in the allowlist" must not fire on data that has no such field at all
# (1 Nov: CICIoV2024 CAN rows carry no can_id, so every normal frame looked like an unknown ID).
OPS = {"eq": lambda a, b: a == b, "ne": lambda a, b: a is not None and a != b, "in": lambda a, b: a in b,
       "not_in": lambda a, b: a is not None and a not in b,
       "gt": lambda a, b: a is not None and a > b, "gte": lambda a, b: a is not None and a >= b,
       "lt": lambda a, b: a is not None and a < b, "lte": lambda a, b: a is not None and a <= b,
       "contains": lambda a, b: a is not None and str(b) in str(a),
       "regex": lambda a, b: a is not None and re.search(b, str(a), re.I) is not None}   # re caches compiled patterns



_ABSDIFF = re.compile(r"^absdiff\(([\w.]+),\s*([\w.]+)\)$")


def field_value(features: dict[str, Any], name: str) -> Any:
    """A flow field, or a derived one: absdiff(a,b) = |a - b| (e.g. a valve's commanded vs measured position)."""
    m = _ABSDIFF.match(name)
    if not m:
        return features.get(name)
    try:
        return abs(float(features[m.group(1)]) - float(features[m.group(2)]))
    except (KeyError, TypeError, ValueError):
        return None

@dataclass(slots=True)
class DeviceCtx:
    device_id: str
    cls: str
    criticality: int
    region: str | None
    sldc_code: str | None
    site_id: str | None
    internet_exposed: bool
    cve_count: int
    kev: bool = False
    downstream_essential: int = 0


@dataclass
class Detection:
    device_id: str | None
    source: str                      # rule:<id> | ml | novelty | correlation:<id>
    canonical_class: str
    confidence: float
    techniques: list[str]
    title: str
    surface: str | None = None
    evidence: dict[str, Any] = field(default_factory=dict)
    explain: dict[str, Any] = field(default_factory=dict)
    ts: float = 0.0


def load_rules(path: Path | None = None, revoked: dict[str, str] | None = None) -> list[dict[str, Any]]:
    rules: list[dict[str, Any]] = []
    for f in sorted((path or ROOT / "config" / "cyber_rules").glob("*.yaml")):
        rules += yaml.safe_load(f.read_text(encoding="utf-8")).get("rules", [])  # taxonomy.yaml has no rules
    for r in rules:
        r["techniques"] = [(revoked or {}).get(t, t) for t in r.get("techniques", [])]
    return rules


class Scorer:
    def __init__(self, cfg: dict[str, Any] | None = None):
        self.c = cfg or load_toml("thresholds")["cyber_alert"]

    def score(self, d: Detection, dev: DeviceCtx | None) -> tuple[str, float, dict[str, float]]:
        c = self.c
        parts = {
            "confidence": d.confidence,
            "technique_impact": IMPACT.get(d.canonical_class, 0.5),
            "killchain_stage": STAGE.get(d.canonical_class, ("unknown", 0.5))[1],
            "asset_criticality": (dev.criticality / 5) if dev else 0.6,
            "exposure_kev": (1.0 if dev and (dev.internet_exposed or dev.kev) else 0.5 if dev and dev.cve_count else 0.0),
            "downstream_essential": min(1.0, (dev.downstream_essential if dev else 0) / 20),
        }
        w = {"confidence": c["w_confidence"], "technique_impact": c["w_technique_impact"],
             "killchain_stage": c["w_killchain_stage"], "asset_criticality": c["w_asset_criticality"],
             "exposure_kev": c["w_exposure_kev"], "downstream_essential": c["w_downstream_essential"]}
        s = sum(parts[k] * w[k] for k in parts) / sum(w.values())
        pr = "P1" if s >= c["p1_min"] else "P2" if s >= c["p2_min"] else "P3" if s >= c["p3_min"] else "P4"
        return pr, round(s, 4), {k: round(v, 3) for k, v in parts.items()}


class Detector:
    def __init__(self, devices: dict[str, DeviceCtx], rules: list[dict[str, Any]] | None = None,
                 iocs: set[str] | None = None, brain: Any = None, clock: Callable[[], float] = time.time):
        self.devices, self.rules = devices, rules if rules is not None else load_rules()
        self.iocs = iocs or set()
        self.brain = brain
        self.clock = clock
        ca = load_toml("thresholds")["cyber_alert"]
        self.novelty_min = ca["novelty_min"]
        self.novelty_hits = int(ca.get("novelty_min_hits", 1))
        self.novelty_window = float(ca.get("novelty_window_s", 300))
        self._novel: dict[str, deque] = defaultdict(deque)
        self.shadow = False   # set by main from the model registry (gate not passed -> shadow mode)
        self.shadow_novelty = False   # novelty (zero-day) component: its own gates (novelty.*) decide
        self._events: dict[tuple[str, str], deque] = defaultdict(deque)
        self._beacons: dict[tuple[str, str], deque] = defaultdict(lambda: deque(maxlen=32))
        self.flows_seen: dict[str, float] = {}   # area -> last flow ts (watchdog)

    def _rules(self, typ: str, surface: str | None = None) -> list[dict[str, Any]]:
        return [r for r in self.rules if r["type"] == typ and (surface is None or surface in r.get("surfaces", [surface]))]

    def _det(self, r: dict[str, Any], device_id: str | None, surface: str | None, evidence: dict[str, Any]) -> Detection:
        return Detection(device_id, f"rule:{r['id']}", r["canonical_class"], float(r["confidence"]), list(r["techniques"]),
                         r["title"], surface, evidence, {"rule": r["id"]}, self.clock())

    def ml_batch(self, items: list[tuple[str, str, dict[str, Any], float]]) -> list[Detection]:
        """Score many flows per CyberBrain call (grouped by surface): per-call overhead is amortised."""
        if self.brain is None or not items:
            return []
        import pandas as pd
        out: list[Detection] = []
        by: dict[str, list[tuple[str, str, dict[str, Any], float]]] = defaultdict(list)
        for it in items:
            by[it[1]].append(it)
        for surface, group in by.items():
            try:
                res = self.brain.score(surface, pd.DataFrame([g[2] for g in group]))
            except Exception as e:
                log.warning("brain_batch_failed", surface=surface, n=len(group), error=str(e)[:200])
                continue
            for (did, _s, _f, ts), r in zip(group, res):
                out += self._ml_detections(did, surface, r, ts)
        return out

    def _ml_detections(self, device_id: str, surface: str, res: dict[str, Any], ts: float) -> list[Detection]:
        out = self._ml_detections_raw(device_id, surface, res, ts)
        for d in out:   # each component is gated by its own plan gates (novelty can pass while the classifier does not)
            d.explain["shadow"] = self.shadow_novelty if d.source == "novelty" else self.shadow
        return out

    def _ml_detections_raw(self, device_id: str, surface: str, res: dict[str, Any], ts: float) -> list[Detection]:
        cls = res["canonical_class"]
        if cls not in ("normal", "novel_attack") and res["confidence"] >= 0.5:
            return [Detection(device_id, "ml", cls, float(res["confidence"]), list(res.get("techniques", [])),
                              f"ML: {cls.replace('_', ' ')} on {surface}", surface, {"fine_class": res.get("fine_class")},
                              {"expert_votes": res.get("expert_votes"), "shap_top": res.get("shap_top"),
                               "killchain_stage": res.get("killchain_stage"), "novelty": res.get("novelty")}, ts)]
        if cls == "novel_attack" or (res.get("novelty") or 0) >= self.novelty_min:
            q = self._novel[device_id]
            q.append(ts)
            while q and ts - q[0] > self.novelty_window:
                q.popleft()
            if len(q) < self.novelty_hits:
                return []   # not (yet) sustained
            return [Detection(device_id, "novelty", "novel_attack", float(res.get("novelty") or 0), [],
                              f"Unknown/novel behaviour on {surface}", surface, {},
                              {"novelty": res.get("novelty"), "expert_votes": res.get("expert_votes")}, ts)]
        return []

    def on_flow(self, device_id: str, surface: str, features: dict[str, Any], ts: float | None = None,
                use_ml: bool = True) -> list[Detection]:
        ts = self.clock() if ts is None else ts
        dev = self.devices.get(device_id)
        if dev and dev.sldc_code:
            self.flows_seen[dev.sldc_code] = ts
        out: list[Detection] = []
        for r in self._rules("flow", surface):
            if all(OPS[op](field_value(features, f), v) for f, cond in r["where"].items() for op, v in cond.items()):
                out.append(self._det(r, device_id, surface, {k: field_value(features, k) for k in r["where"]}))
        dst = features.get("dst_ip") or features.get("host") or features.get("url")
        if dst and dst in self.iocs:
            for r in self._rules("ioc", surface):
                out.append(self._det(r, device_id, surface, {"dst": dst}))
        if dst:
            for r in self._rules("beacon", surface):
                q = self._beacons[(device_id, dst)]
                q.append(ts)
                if len(q) >= r["min_events"]:
                    gaps = [b - a for a, b in zip(q, list(q)[1:])]
                    mean = statistics.mean(gaps)
                    if mean > 0 and statistics.pstdev(gaps) / mean <= r["max_cv"]:
                        out.append(self._det(r, device_id, surface, {"dst": dst, "period_s": round(mean, 1), "n": len(q)}))
                        q.clear()
        if self.brain is not None and use_ml:
            try:
                res = self.brain.score(surface, features)
            except Exception as e:  # model failure must not stop rules; surfaced in /health
                log.warning("brain_score_failed", error=str(e))
                res = None
            if res:
                cls = res["canonical_class"]
                if cls != "normal" and res["confidence"] >= 0.5:
                    out.append(Detection(device_id, "ml", cls, float(res["confidence"]), list(res.get("techniques", [])),
                                         f"ML: {cls.replace('_', ' ')} on {surface}", surface,
                                         {"fine_class": res.get("fine_class")},
                                         {"expert_votes": res.get("expert_votes"), "shap_top": res.get("shap_top"),
                                          "killchain_stage": res.get("killchain_stage"), "novelty": res.get("novelty")}, ts))
                elif (res.get("novelty") or 0) >= self.novelty_min:
                    out.append(Detection(device_id, "novelty", "novel_attack", float(res["novelty"]), [],
                                         f"Unknown/novel behaviour on {surface}", surface, {},
                                         {"novelty": res["novelty"], "expert_votes": res.get("expert_votes")}, ts))
        return out

    def on_event(self, device_id: str | None, kind: str, details: dict[str, Any], ts: float | None = None) -> list[Detection]:
        ts = self.clock() if ts is None else ts
        out = []
        for r in self._rules("event"):
            if kind not in r["kinds"]:
                continue
            q = self._events[(r["id"], device_id or "-")]
            q.append(ts)
            while q and q[0] < ts - r["window_s"]:
                q.popleft()
            if len(q) >= r["count"]:
                out.append(self._det(r, device_id, None, {"kind": kind, "count": len(q), "window_s": r["window_s"], **details}))
                q.clear()
        return out

    def on_decoy(self, details: dict[str, Any]) -> list[Detection]:
        return [self._det(r, None, "decoy", details) for r in self._rules("decoy")]

    def silent_areas(self, now: float, limit_s: float) -> list[str]:
        return [a for a, t in self.flows_seen.items() if now - t > limit_s]
