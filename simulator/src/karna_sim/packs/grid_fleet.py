"""`grid_fleet` pack: telemetry for the grid device classes, every value derived from a real anchor.

| class | metrics | anchors |
|---|---|---|
| rtu | hz, kv, kv_nominal, mw, load_pct, comms_ok, cpu_pct | freq 10 s, PSP shape × POSOCO state energy, substation kV (OSM) |
| ied (protection relay) | kv, current_a, load_pct, pf, breaker_open | as rtu |
| pmu | hz, rocof_hz_s, kv | freq 10 s + PMU 1 s fine structure |
| transformer_monitor | load_pct, oil_temp_c, winding_temp_c, h2_ppm, c2h2_ppm, health_index | weather (ambient), DGA series, load |
| dt_meter | lt_v, current_a, load_pct, kwh, comms_ok, tamper | CEEW 3-min meters (+ real outage runs → read gaps), DT kVA |
| feeder_meter_agg | lt_v, kv, kv_nominal, load_pct, kwh | CEEW 15-min meters, feeder kV |
| tower_iot | tilt_deg, vibration_g, conductor_temp_c, comms_ok | weather (wind, sun, ambient) |
| any class no pack claims | comms_ok, cpu_pct | PSP intraday shape (host load follows the grid's day) |

Thermal model: IEEE C57.91 steady-state top-oil rise Δθ_TO = Δθ_TO,R · ((K²R + 1)/(R + 1))^n (ONAN: 45 K, R = 6,
n = 0.8), hot-spot = top-oil + 20 K · K^1.6. Static per-device heterogeneity comes from a hash of the device id
(not the run seed), so a device behaves the same across runs; the run seed only drives the noise.
"""
from __future__ import annotations

import math

import numpy as np

from ..signals import GridAnchors, NationalAnchors
from . import Pack, register

import yaml as _yaml
from karna_common.settings import ROOT as _ROOT

DGA = _yaml.safe_load((_ROOT / "config" / "fleet_spec.yaml").read_text(encoding="utf-8"))["transformer_dga"]

SQ3 = math.sqrt(3)


def mva_for_kv(kv: float) -> float:
    """Typical transformer/bay MVA by nominal voltage (CEA practice), used to turn loading into MW/current."""
    for lim, mva in ((700, 1500), (380, 630), (200, 200), (120, 80), (60, 30), (30, 15), (0, 5)):
        if kv >= lim:
            return mva
    return 5


@register
class GridFleetPack(Pack):
    name = "grid_fleet"
    classes = frozenset({"rtu", "ied", "pmu", "transformer_monitor", "dt_meter", "feeder_meter_agg", "tower_iot", "*"})
    datasets = ("grid/substations", "grid/towers_ge400kv", "ops/pmu_freq_1s", "ops/posoco_daily_long",
                "weather/hourly", "ml/transformer_rul/dga_series", "cyber/csaf_product", "fleet/device",
                "fleet/feeder", "fleet/distribution_transformer", "meters/smart_meter_3min",
                "meters/smart_meter_15min", "meters/smart_meter_outages")
    priority = 100

    def load(self) -> None:
        lake = self.ctx.lake
        if self.ctx.get("national") is None:
            self.ctx.services["national"] = NationalAnchors(lake)
        self.nat: NationalAnchors = self.ctx.services["national"]
        names = {r["code"]: r["state_ut"] for r in lake.public_sql("SELECT code, state_ut FROM ref__sldc")}
        if self.ctx.get("grid") is None:
            self.ctx.services["grid"] = GridAnchors(lake, names)
        self.grid: GridAnchors = self.ctx.services["grid"]
        self.start = self.ctx.services.get("sim_start", 0.0)
        # towers carrying the tower IoT sensors (real ≥400 kV towers; line voltage for conductor model)
        tower_ids = [d.site_id for d in self.ctx.fleet.by_class.get("tower_iot", [])]
        self.tower_kv: dict[str, float] = {}
        if tower_ids:
            ids = sorted({int(s.split(":")[-1]) for s in tower_ids if s and s.split(":")[-1].isdigit()})
            for i in range(0, len(ids), 1000):
                chunk = ids[i:i + 1000]
                for r in lake.scoped("grid__towers_ge400kv", ["id", "line_voltage_kv"],
                                     where=f"id IN ({','.join('?' * len(chunk))})", params=chunk):
                    self.tower_kv[str(r["id"])] = float(r["line_voltage_kv"] or 400)
        # firmware/CPE provenance for the fleet (CSAF product tree): which devices carry a real advisory product
        prods = sorted({d.csaf_product for d in self.ctx.fleet.devices if d.csaf_product})
        self.csaf_known = 0
        for i in range(0, len(prods), 500):
            chunk = prods[i:i + 500]
            self.csaf_known += len(lake.rows(
                f"SELECT DISTINCT full_name FROM cyber__csaf_product WHERE full_name IN ({','.join('?' * len(chunk))})",
                chunk))

    # ------------------------------------------------------------------ helpers
    def load_pct(self, d, t: float) -> float:
        base = 40 + 30 * d.h("load")                       # 40–70 % typical loading
        lf = self.nat.demand_ratio(t) * self.grid.state_load_factor(t, d.sldc_code) if d.sldc_code else \
            self.nat.demand_ratio(t)
        return base * lf

    def thermal(self, load_pct: float, ambient: float) -> tuple[float, float]:
        k = max(0.0, load_pct / 100.0)
        rise = 45.0 * ((k * k * 6 + 1) / 7) ** 0.8
        oil = ambient + rise
        return oil, oil + 20.0 * k ** 1.6

    # ------------------------------------------------------------------ telemetry
    def telemetry(self, devices, t, rng: np.random.Generator):
        hz = self.nat.hz(t)
        noise = rng.normal(0, 1, size=(len(devices), 4))
        sim_days = max(0.0, (t - self.start) / 86400.0)
        out: list[dict[str, float] | None] = []
        pmu_detail = None
        for k, d in enumerate(devices):
            z = noise[k]
            c = d.cls
            m: dict[str, float] = {}
            if c in ("rtu", "ied", "pmu", "transformer_monitor"):
                lp = self.load_pct(d, t) * (1 + 0.01 * z[0])
                if d.kv_nominal:
                    kvn = d.kv_nominal
                    m["kv"] = round(kvn * (1.01 - 0.03 * (lp / 100 - 0.6)) + 0.002 * kvn * z[1], 3)
                    m["kv_nominal"] = kvn
                if c == "rtu":
                    if hz is not None:
                        m["hz"] = round(hz + 0.001 * (d.h("reg") - 0.5) + 0.0004 * z[2], 4)
                    if d.kv_nominal:
                        m["mw"] = round(mva_for_kv(d.kv_nominal) * lp / 100 * 0.95, 2)
                    m["load_pct"] = round(lp, 2)
                    m["comms_ok"] = 1.0
                    m["cpu_pct"] = round(12 + 10 * d.h("cpu") + 1.5 * z[3], 2)
                elif c == "ied":
                    kv = m.get("kv") or 11.0
                    mw = mva_for_kv(d.kv_nominal or 11.0) * lp / 100 * 0.95
                    m.update(current_a=round(mw * 1000 / (SQ3 * kv * 0.95), 2), load_pct=round(lp, 2), pf=0.95,
                             breaker_open=0.0)
                elif c == "pmu":
                    if hz is not None:
                        if pmu_detail is None:
                            pmu_detail = self.grid.pmu_detail(t)
                        dev, rocof = pmu_detail
                        m["hz"] = round(hz + dev + 0.001 * (d.h("reg") - 0.5) + 0.0002 * z[2], 5)
                        m["rocof_hz_s"] = round(rocof + 0.0005 * z[3], 5)
                else:  # transformer monitor
                    w = self.grid.weather(t, d.sldc_code) if d.sldc_code else {"temp_c": 28.0}
                    oil, wind = self.thermal(lp, float(w["temp_c"]))
                    if d.h("dga_state") < DGA["degrading_share"]:
                        g = self.grid.dga(d.h("dga"), 0.25 * d.h("dga0"), sim_days)
                    else:   # healthy unit: steady low gases (config/fleet_spec.yaml transformer_dga)
                        lvl = d.h("dga_lvl")
                        c_lo, c_hi = DGA["healthy_c2h2_ppm"]
                        h_lo, h_hi = DGA["healthy_h2_ppm"]
                        l_lo, l_hi = DGA["healthy_life_frac"]
                        g = {"h2_ppm": h_lo + (h_hi - h_lo) * lvl * (1 + 0.02 * z[0]),
                             "c2h2_ppm": max(0.0, c_lo + (c_hi - c_lo) * d.h("dga_c2") * (1 + 0.05 * z[1])),
                             "life_frac": l_lo + (l_hi - l_lo) * lvl}
                    m.update(load_pct=round(lp, 2), oil_temp_c=round(oil + 0.3 * z[2], 2),
                             winding_temp_c=round(wind + 0.4 * z[3], 2), h2_ppm=round(g["h2_ppm"], 2),
                             c2h2_ppm=round(g["c2h2_ppm"], 3), health_index=round(100 * (1 - g["life_frac"]), 1))
            elif c == "dt_meter":
                meter = self.grid.meter_for(d.h("meter"))
                if self.grid.in_long_outage(t, meter):
                    out.append(None)              # real outage run → read gap (device silent)
                    continue
                r = self.grid.meter_3min(t, meter)
                if r is None:
                    out.append({"comms_ok": 1.0})
                    continue
                v = 0.0 if r["outage"] else r["v"]
                cur = 0.0 if r["outage"] else r["i"] * d.rating * 0.45   # consumers ≈ kVA/0.5; CEEW mean i 1.6 A → ~50 % load
                kva = 3 * v * cur / 1000
                m.update(lt_v=round(v + 0.2 * z[0] if v else 0.0, 2), current_a=round(cur, 2),
                         load_pct=round(100 * kva / max(d.rating, 1), 2), kwh=round(kva * 0.92 * 5 / 3600, 4),
                         comms_ok=1.0, tamper=0.0)
            elif c == "feeder_meter_agg":
                r = self.grid.meter_15min(t, self.grid.meter_for(d.h("meter")))
                lp = self.load_pct(d, t)
                if r is not None:
                    m["lt_v"] = round(r["v"], 2)
                    if d.kv_nominal:
                        m["kv"] = round(d.kv_nominal * (r["v"] / 230.0 if r["v"] else 0.0), 3)
                        m["kv_nominal"] = d.kv_nominal
                    m["kwh"] = round(r["kwh"] * (d.h("cons") * 400 + 100), 3)   # feeder ≈ 100–500 consumers
                m["load_pct"] = round(lp * (1 + 0.01 * z[0]), 2)
            elif c == "tower_iot":
                w = self.grid.weather(t, d.sldc_code) if d.sldc_code else {"temp_c": 28, "wind_kmh": 8, "sw": 0}
                wind = float(w.get("wind_kmh") or 0)
                sun = float(w.get("sw") or 0)
                m.update(tilt_deg=round(0.05 + 0.15 * d.h("tilt") + 0.003 * wind + 0.01 * z[0], 4),
                         vibration_g=round(0.01 + 0.004 * wind + 0.003 * abs(z[1]), 4),
                         conductor_temp_c=round(float(w["temp_c"]) + 10 + 0.012 * sun - 0.15 * wind + 0.3 * z[2], 2),
                         comms_ok=1.0)
            else:  # host health for classes no domain pack claims yet
                m.update(comms_ok=1.0,
                         cpu_pct=round(max(1.0, (10 + 25 * d.h("cpu")) * self.nat.demand_ratio(t) + 2 * z[0]), 2))
            out.append(m)
        return out
