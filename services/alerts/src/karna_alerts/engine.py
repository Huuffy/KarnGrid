"""Alert rules engine: threshold-with-duration, rate, stale, flatline, event-memory (M34) and ML anomaly.

Pure logic with an injected clock. Bands come from config/thresholds.toml; rules from config/alert_rules/*.yaml.
`Signal`s say "condition X is active/clear on device D"; the AlertBook turns them into alert lifecycle changes.
"""
from __future__ import annotations

import time
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

import yaml

from karna_common.settings import ROOT, load_toml

SEV_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


@dataclass
class DeviceInfo:
    device_id: str
    cls: str
    criticality: int
    site_id: str | None
    region: str | None
    sldc_code: str | None
    nominal_kv: float | None


@dataclass
class Signal:
    rule: str
    device_id: str
    active: bool
    severity: str = "medium"
    title: str = ""
    kind: str = "threshold"
    value: float | None = None
    detail: dict[str, Any] = field(default_factory=dict)


def load_rules(path: Path | None = None) -> list[dict[str, Any]]:
    rules: list[dict[str, Any]] = []
    for f in sorted((path or ROOT / "config" / "alert_rules").glob("*.yaml")):
        rules += yaml.safe_load(f.read_text(encoding="utf-8"))["rules"]
    ids = [r["id"] for r in rules]
    assert len(ids) == len(set(ids)), "duplicate rule ids"
    return rules


class Bands:
    """RAG classification from thresholds.toml. Returns (rag, severity) where rag in green/amber/red."""

    def __init__(self, t: dict[str, Any] | None = None):
        self.t = t or load_toml("thresholds")
        self.volt = sorted(((v["nominal"], v) for k, v in self.t["voltage"].items() if k != "lt230"), key=lambda x: x[0])

    def classify(self, band: str, value: float, dev: DeviceInfo) -> str:
        t = self.t
        if band == "frequency":
            f = t["frequency"]
            if f["iegc_low_hz"] <= value <= f["iegc_high_hz"]:
                return "green"
            if f["amber_low_hz"] <= value <= f["amber_high_hz"]:
                return "amber"
            return "red"
        if band == "voltage":
            nom = dev.nominal_kv
            if not nom:
                return "green"  # cannot judge without a nominal: never invent a status
            nominal, b = min(self.volt, key=lambda x: abs(x[0] - nom))
            if abs(nom - nominal) > nominal * self.t.get("voltage_match", {}).get("max_rel_diff", 0.02):
                return "green"  # no AC band for this nominal (e.g. ±800 kV HVDC): not judged, never invented
            if abs(value - nominal) <= nominal * 0.03:
                return "green"
            return "amber" if b["min"] <= value <= b["max"] else "red"
        if band == "voltage_lt":
            v = t["voltage"]["lt230"]
            lo, hi = v["min"] * 1000, v["max"] * 1000
            if lo <= value <= hi:
                return "green"
            rlo, rhi = v.get("red_min", v["min"] * 0.95) * 1000, v.get("red_max", v["max"] * 1.05) * 1000
            return "amber" if rlo <= value <= rhi else "red"
        if band == "loading_pct":
            b = t["loading_pct"]
            return "green" if value < b["amber"] else "amber" if value <= b["red"] else "red"
        if band == "top_oil":
            b = t["transformer"]
            return "green" if value < b["top_oil_amber_c"] else "amber" if value < b["top_oil_red_c"] else "red"
        if band == "winding":
            b = t["transformer"]
            return "green" if value < b["winding_amber_c"] else "amber" if value < b["winding_red_c"] else "red"
        if band == "c2h2":
            b = t["transformer"]
            return "green" if value < 1 else "amber" if value <= b["c2h2_red_ppm"] else "red"
        if band == "tilt":
            b = t["tower"]
            return "green" if value < b["tilt_amber_deg"] else "amber" if value <= b["tilt_red_deg"] else "red"
        raise ValueError(f"unknown band {band}")


def severity_for(rag: str, dev: DeviceInfo) -> str:
    if rag == "red":
        return "critical" if dev.criticality >= 4 else "high"
    return "medium" if rag == "amber" else "info"


@dataclass
class _DevState:
    last_ts: float = 0.0
    last: dict[str, tuple[float, float]] = field(default_factory=dict)     # metric -> (ts, value)
    pending: dict[str, tuple[str, float]] = field(default_factory=dict)    # rule -> (rag, since)
    flat: dict[str, deque] = field(default_factory=dict)                   # metric -> (ts, value) within the window
    hist: dict[str, deque] = field(default_factory=dict)                   # metric -> (ts, value) for windowed rates
    active: set[str] = field(default_factory=set)                           # rules currently active


class Engine:
    def __init__(self, devices: dict[str, DeviceInfo], rules: list[dict[str, Any]] | None = None,
                 bands: Bands | None = None, clock: Callable[[], float] = time.time):
        self.devices, self.rules = devices, rules if rules is not None else load_rules()
        self.bands = bands or Bands()
        self.clock = clock
        self.state: dict[str, _DevState] = {}
        stale = self.bands.t.get("comms", {}).get("stale_missed_intervals")
        for r in self.rules:
            if r["kind"] == "stale" and stale:
                r["missed"] = stale

    def hydrate(self, active: list[tuple], now: float | None = None) -> int:
        """Seed in-memory rule state from alerts the book still holds open (condition active) after a restart, so a
        device that reports again (or returns to band) clears and auto-resolves them instead of leaving them open
        forever. Silence is measured from now: a device must stay silent a full stale window to re-alert."""
        now = self.clock() if now is None else now
        n = 0
        per_metric = {r["id"] for r in self.rules if r["kind"] == "flatline"}
        for row in active:
            device_id, rule = row[0], row[1]
            metric = row[2] if len(row) > 2 else None
            if device_id in self.devices and ":" not in rule:
                st = self.state.setdefault(device_id, _DevState())
                st.active.add(f"{rule}:{metric}" if rule in per_metric and metric else rule)
                if rule == "STALE" and not st.last_ts:
                    st.last_ts = now
                n += 1
        return n

    def _by_kind(self, kind: str) -> list[dict[str, Any]]:
        return [r for r in self.rules if r["kind"] == kind]

    def on_telemetry(self, device_id: str, ts: float, metrics: dict[str, float]) -> list[Signal]:
        dev = self.devices.get(device_id)
        if dev is None:
            return []
        st = self.state.setdefault(device_id, _DevState())
        out: list[Signal] = []
        if "STALE" in st.active:
            st.active.discard("STALE")
            out.append(Signal("STALE", device_id, False, kind="stale"))
        st.last_ts = ts
        if "kv_nominal" in metrics and not dev.nominal_kv:
            dev.nominal_kv = metrics["kv_nominal"]
        for r in self._by_kind("threshold"):
            v = metrics.get(r["metric"])
            if v is None or dev.cls in r.get("skip_classes", ()):
                continue
            rag = self.bands.classify(r["band"], float(v), dev)
            prev = st.pending.get(r["id"])
            if rag == "green":
                st.pending.pop(r["id"], None)
                if r["id"] in st.active:
                    st.active.discard(r["id"])
                    det = {"metric": r["metric"]}
                    if r.get("per") == "area":
                        det["dedupe_key"] = f'{r["id"]}:area:{dev.sldc_code or dev.region}'
                    out.append(Signal(r["id"], device_id, False, kind="threshold", value=v, detail=det))
                continue
            # the duration counts while the reading stays out of band: moving between amber and red keeps the timer
            # (a value hovering around the red edge would otherwise never stay long enough to alert)
            since = prev[1] if prev else ts
            st.pending[r["id"]] = (rag, since)
            need = r.get("for_s_red", r.get("for_s", 0)) if rag == "red" else r.get("for_s", 0)
            if ts - since >= need:
                st.active.add(r["id"])
                det = {"rag": rag, "metric": r["metric"], "band": r["band"], "for_s": r.get("for_s", 0), "nominal_kv": dev.nominal_kv}
                if r.get("per") == "area":
                    det["dedupe_key"] = f'{r["id"]}:area:{dev.sldc_code or dev.region}'
                sev = severity_for(rag, dev)
                if r.get("max_severity") and SEV_ORDER[sev] > SEV_ORDER[r["max_severity"]]:
                    sev = r["max_severity"]
                out.append(Signal(r["id"], device_id, True, sev, r["title"], "threshold", v, det))
        for r in self._by_kind("rate"):
            v = metrics.get(r["metric"])
            if v is None:
                continue
            win = float(r.get("window_s", 0))
            h = st.hist.setdefault(r["metric"], deque() if win else deque(maxlen=2))
            h.append((ts, float(v)))
            while win and len(h) > 2 and ts - h[1][0] >= win:
                h.popleft()
            prev = h[0] if win else st.last.get(r["metric"])
            if prev and ts > prev[0] and (not win or ts - prev[0] >= win * 0.9):
                rate = (float(v) - prev[1]) / (ts - prev[0])
                hit = abs(rate) > r["max_abs_per_s"]
                if hit or r["id"] in st.active:
                    (st.active.add if hit else st.active.discard)(r["id"])
                    out.append(Signal(r["id"], device_id, hit, r["severity"], r["title"], "rate", v,
                                      {"rate_per_s": round(rate, 4), "limit": r["max_abs_per_s"], "metric": r["metric"]}))
        for r in self._by_kind("flatline"):
            for m in r["metrics"]:
                if m not in metrics:
                    continue
                key = f"{r['id']}:{m}"
                win = float(r.get("window_s", 0))
                q = st.flat.setdefault(m, deque() if win else deque(maxlen=r["samples"]))
                q.append((ts, round(float(metrics[m]), 6)))
                if win:
                    while len(q) > 2 and ts - q[1][0] >= win:
                        q.popleft()
                    full = ts - q[0][0] >= win and len(q) >= r.get("min_samples", 3)
                else:
                    full = len(q) == r["samples"]
                frozen = full and len({x[1] for x in q}) == 1
                if frozen and key not in st.active:
                    st.active.add(key)
                    out.append(Signal(r["id"], device_id, True, r["severity"], r["title"], "flatline", q[-1][1],
                                      {"metric": m, "samples": len(q), "window_s": win or None}))
                elif not frozen and key in st.active:
                    st.active.discard(key)
                    out.append(Signal(r["id"], device_id, False, kind="flatline", detail={"metric": m}))
        for m, v in metrics.items():
            st.last[m] = (ts, float(v))
        return out

    def check_stale(self, now: float | None = None) -> list[Signal]:
        now = self.clock() if now is None else now
        out = []
        for r in self._by_kind("stale"):
            limit = r["interval_s"] * r["missed"]
            for did, st in self.state.items():
                if st.last_ts and now - st.last_ts > limit and "STALE" not in st.active:
                    st.active.add("STALE")
                    out.append(Signal("STALE", did, True, r["severity"], r["title"], "stale", None,
                                      {"silent_s": round(now - st.last_ts, 1), "limit_s": limit}))
        return out

    def on_risk(self, data: dict[str, Any], thresholds: dict[str, Any]) -> list[Signal]:
        """risk.updated payloads with `kind` recurrence / precedent / anomaly (M34, M10/M30)."""
        kind, did = data.get("kind"), data.get("device_id") or data.get("entity_id")
        em = thresholds.get("event_memory", {})
        if did not in self.devices:
            return []
        if kind == "recurrence":
            p = float(data.get("p7d", 0))
            r = next(x for x in self.rules if x["id"] == "REC-1")
            return [Signal("REC-1", did, p >= em.get("recurrence_p7d", 0.35), r["severity"], r["title"], "event_memory", p,
                           {k: data[k] for k in data if k not in ("kind",)})]
        if kind == "precedent":
            p = float(data.get("p_escalation", 0))
            r = next(x for x in self.rules if x["id"] == "PRE-1")
            sev = "critical" if p >= em.get("precedent_escalation_p", 0.6) else r["severity"]
            return [Signal("PRE-1", did, p >= 0.3, sev, r["title"], "event_memory", p, {k: data[k] for k in data if k != "kind"})]
        if kind == "anomaly":
            s = float(data.get("score", 0))
            r = next(x for x in self.rules if x["id"] == "ML-ANOMALY")
            return [Signal("ML-ANOMALY", did, s >= r["min_score"], r["severity"], r["title"], "ml_anomaly", s,
                           {k: data[k] for k in data if k != "kind"})]
        return []
