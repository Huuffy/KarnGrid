"""`national_replay` pack: control-centre EMS/SCADA telemetry from the real national traces.

- frequency: `ops__frequency_10s` (last 12 months, day-of-year aligned to now)
- demand: NLDC from `ops__nldc_scada_1min` NLDC_DEMAND (falls back to `ops__psp_15min` demand_met); RLDC/SLDC
  from the PSP intraday shape × POSOCO state energy (via `grid_fleet` anchors)
"""
from __future__ import annotations

import numpy as np

from ..signals import NationalAnchors
from . import Pack, register


@register
class NationalReplayPack(Pack):
    name = "national_replay"
    classes = frozenset({"ems_scada"})
    datasets = ("ops/frequency_10s", "ops/nldc_scada_1min", "ops/psp_15min")
    priority = 50

    def load(self) -> None:
        nat = self.ctx.get("national")
        if nat is None:
            nat = NationalAnchors(self.ctx.lake)
            self.ctx.services["national"] = nat
        self.nat = nat
        sldc = self.ctx.lake.public_sql("SELECT code, rldc FROM ref__sldc")
        self.region_states: dict[str, list[str]] = {}
        rl = {r["id"] if "id" in r else None: r for r in self.ctx.lake.public_sql("SELECT id, region FROM ref__rldc")}
        for s in sldc:
            reg = rl.get(s["rldc"], {}).get("region") if s["rldc"] else None
            if reg:
                self.region_states.setdefault(reg, []).append(s["code"])

    def _state_mw(self, t: float, code: str) -> float | None:
        grid = self.ctx.get("grid")
        if grid is None:
            return None
        mu = grid.state_energy_mu(t, code)
        return mu * 1000.0 / 24.0 * self.nat.demand_ratio(t) if mu else None

    def telemetry(self, devices, t, rng: np.random.Generator):
        hz = self.nat.hz(t)
        out = []
        noise = rng.normal(0, 1, size=(len(devices), 2))
        for k, d in enumerate(devices):
            m: dict[str, float] = {"comms_ok": 1.0, "cpu_pct": round(18 + 20 * d.h("cpu") + 2 * noise[k, 1], 2)}
            if hz is not None:
                m["hz"] = round(hz + 0.0005 * noise[k, 0], 4)
            if d.sldc_code:
                mw = self._state_mw(t, d.sldc_code)
            elif d.region:
                parts = [self._state_mw(t, c) for c in self.region_states.get(d.region, [])]
                mw = sum(p for p in parts if p) or None
            else:
                mw = self.nat.scada(t, "NLDC_DEMAND") or self.nat.psp(t)
            if mw:
                m["mw"] = round(mw, 1)
            out.append(m)
        return out
