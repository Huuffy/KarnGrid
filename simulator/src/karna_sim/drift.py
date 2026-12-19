"""Physical effects applied to device telemetry, and the stealthy-drift generator (D11, M30).

One code path: the same functions transform a live device's readings during a scenario and generate M30 training
sequences (`export.py`). Effects only change what a device *reports* (and, for physical effects such as a breaker
trip, what it physically measures); detectors must find them from the metrics — no label rides on the telemetry.

Kinds:
- drift: a slow ramp (rate per second, capped) — every reading stays inside its band
- freeze: the reading is held at its value when the effect starts (flatline)
- replay: a recorded window of earlier readings is looped (Stuxnet-style)
- offset / scale / set: false data injection or a physical step (setpoint change, breaker trip)
- silence: the device stops reporting (bricking, comms loss)
"""
from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from typing import Any

import numpy as np


# ---------------------------------------------------------------- array generator (training + tests)
def drift_array(x: np.ndarray, start: int, rate_per_step: float, cap: float | None = None) -> np.ndarray:
    y = x.astype(float).copy()
    n = len(y) - start
    if n > 0:
        ramp = np.arange(1, n + 1) * rate_per_step
        if cap is not None:
            ramp = np.clip(ramp, -abs(cap), abs(cap))
        y[start:] += ramp
    return y


def freeze_array(x: np.ndarray, start: int) -> np.ndarray:
    y = x.astype(float).copy()
    if 0 < start < len(y):
        y[start:] = y[start - 1]
    return y


def replay_array(x: np.ndarray, start: int, window: int) -> np.ndarray:
    y = x.astype(float).copy()
    if start >= window > 0:
        loop = y[start - window:start].copy()
        for i in range(start, len(y)):
            y[i] = loop[(i - start) % window]
    return y


INJECTORS = {"drift": drift_array, "freeze": freeze_array, "replay": replay_array}


# ---------------------------------------------------------------- live effects
@dataclass
class Effect:
    kind: str                         # drift|freeze|replay|offset|scale|set|silence
    device_id: str
    metrics: dict[str, Any] = field(default_factory=dict)   # metric -> parameter (rate, delta, factor, value)
    start: float = 0.0                # sim time
    end: float | None = None
    cap: dict[str, float] = field(default_factory=dict)
    window_s: float = 60.0
    scenario: str | None = None
    step: str | None = None
    _held: dict[str, float] = field(default_factory=dict)
    _hist: dict[str, deque] = field(default_factory=dict)
    _loop: dict[str, list] = field(default_factory=dict)
    _i: int = 0

    def active(self, t: float) -> bool:
        return t >= self.start and (self.end is None or t < self.end)

    def observe(self, t: float, metrics: dict[str, float]) -> None:
        """Called with the clean readings before the effect starts (keeps a window for freeze/replay)."""
        for m in self.metrics or metrics:
            if m in metrics:
                self._hist.setdefault(m, deque(maxlen=512)).append((t, metrics[m]))

    def apply(self, t: float, metrics: dict[str, float]) -> dict[str, float] | None:
        if self.kind == "silence":
            return None
        out = dict(metrics)
        el = t - self.start
        for m, p in self.metrics.items():
            if m not in out and self.kind not in ("set",):
                continue
            if self.kind == "drift":
                d = float(p) * el
                c = self.cap.get(m)
                out[m] = out[m] + (max(-c, min(c, d)) if c is not None else d)
            elif self.kind == "offset":
                out[m] = out[m] + float(p)
            elif self.kind == "scale":
                out[m] = out[m] * float(p)
            elif self.kind == "set":
                out[m] = float(p)
            elif self.kind == "freeze":
                if m not in self._held:
                    h = self._hist.get(m)
                    self._held[m] = h[-1][1] if h else out[m]
                out[m] = self._held[m]
            elif self.kind == "replay":
                if m not in self._loop:
                    h = [v for ts, v in self._hist.get(m, []) if ts >= self.start - self.window_s]
                    self._loop[m] = h or [out[m]]
                loop = self._loop[m]
                out[m] = loop[self._i % len(loop)]
        self._i += 1
        return out

    def describe(self) -> dict[str, Any]:
        return {"kind": self.kind, "device_id": self.device_id, "metrics": self.metrics, "start": round(self.start, 3),
                "end": None if self.end is None else round(self.end, 3), "cap": self.cap, "scenario": self.scenario,
                "step": self.step}


class Effects:
    """Active effects per device. Clean readings are always observed so freeze/replay have history."""

    def __init__(self):
        self.by_dev: dict[str, list[Effect]] = {}

    def add(self, e: Effect) -> Effect:
        self.by_dev.setdefault(e.device_id, []).append(e)
        return e

    def clear(self, scenario: str | None = None) -> int:
        n = 0
        for dev in list(self.by_dev):
            keep = [e for e in self.by_dev[dev] if scenario is not None and e.scenario != scenario]
            n += len(self.by_dev[dev]) - len(keep)
            if keep:
                self.by_dev[dev] = keep
            else:
                del self.by_dev[dev]
        return n

    def apply(self, dev: str, t: float, metrics: dict[str, float]) -> dict[str, float] | None:
        effs = self.by_dev.get(dev)
        if not effs:
            return metrics
        out: dict[str, float] | None = metrics
        for e in effs:
            if t < e.start:
                e.observe(t, metrics)
                continue
            if e.end is not None and t >= e.end:
                continue
            if out is None:
                return None
            out = e.apply(t, out)
        return out

    def describe(self) -> list[dict[str, Any]]:
        return [e.describe() for effs in self.by_dev.values() for e in effs]

    def __len__(self) -> int:
        return sum(len(v) for v in self.by_dev.values())
