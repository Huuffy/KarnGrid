"""Real-data anchors for live signals. Every value a simulated device reports is derived from a real trace:

| anchor | view | how it is used |
|---|---|---|
| national frequency | `ops__frequency_10s` (last 12 months) | day-of-year aligned, time-shifted to now; ±1–3 mHz regional noise |
| PMU fine structure | `ops__pmu_freq_1s` | 1 s deviations around the 10 s mean (ROCOF) for PMUs |
| national demand / mix / inertia | `ops__psp_15min`, `ops__nldc_scada_1min` | intraday demand shape, generation mix, inertia |
| state energy | `ops__posoco_daily_long` (EnergyMet) | state load level → substation/feeder loading |
| weather | `weather__hourly` (37 control areas) | ambient temperature/wind → transformer thermal model, conductor temp |
| transformer DGA | `ml__transformer_rul__dga_series` | per-transformer gas trajectory (1 step per simulated day) |
| LT voltage/current/outages | `meters__smart_meter_3min`, `_15min`, `_outages` (CEEW UP) | DT meters and feeder aggregates |

Anchors are cached in small windows (one hour / one day) and reloaded lazily, so RAM stays flat.
"""
from __future__ import annotations

import bisect
import hashlib
import math
import time
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta, timezone
from typing import Any

import numpy as np

from .lake import SimLake

DAY = 86400.0
YEAR = 365 * DAY
IST = timezone(timedelta(hours=5, minutes=30))
DGA_PPM_SCALE = 1e5   # Katser series are normalised fractions; ×1e5 puts the early-life C2H2 median below the
                      # IEEE C57.104 red limit (35 ppm in thresholds.toml) and end-of-life values above it.

# POSOCO state names that differ from ref__sldc.state_ut (data aliases, not per-state logic)
import yaml as _yaml
from karna_common.settings import ROOT as _ROOT
POSOCO_ALIASES = _yaml.safe_load((_ROOT / "config" / "name_aliases.yaml").read_text(encoding="utf-8"))["posoco_to_sldc"]


@dataclass
class SimClock:
    """Simulated time = start + (wall − wall0) × time_scale. `wall` is injectable for deterministic tests."""
    time_scale: float = 1.0
    start: float | None = None
    wall: Any = time.time
    wall0: float = field(default=0.0)

    def __post_init__(self):
        self.wall0 = self.wall()
        if self.start is None:
            self.start = self.wall0

    def now(self) -> float:
        return self.start + (self.wall() - self.wall0) * self.time_scale

    def set_scale(self, scale: float) -> None:
        self.start, self.wall0, self.time_scale = self.now(), self.wall(), scale


def align_years(t: float, lo: float, hi: float) -> float:
    """Shift by whole 365-day years until inside [lo, hi) (day-of-year aligned replay)."""
    while t >= hi:
        t -= YEAR
    while t < lo:
        t += YEAR
    if t >= hi:  # window shorter than a year
        t = align_days(t, lo, hi)
    return t


def align_days(t: float, lo: float, hi: float) -> float:
    """Keep time-of-day, wrap the day index into [lo, hi) (for traces shorter than a year)."""
    span_days = max(1, int((hi - lo) // DAY))
    d0 = math.floor(lo / DAY)
    day = math.floor(t / DAY)
    tod = t - day * DAY
    return (d0 + (day - d0) % span_days) * DAY + tod


def _epoch(x: Any) -> float:
    return x.timestamp() if isinstance(x, datetime) else float(x)


class Window:
    """A cached [lo, hi) window of a time series loaded by `loader(lo, hi) -> (t[], v[])`."""

    def __init__(self, loader, width: float):
        self.loader, self.width = loader, width
        self.lo = self.hi = -1.0
        self.t: np.ndarray = np.empty(0)
        self.v: np.ndarray = np.empty(0)

    def at(self, t: float) -> float | None:
        if not (self.lo <= t < self.hi):
            self.lo = math.floor(t / self.width) * self.width
            self.hi = self.lo + self.width
            self.t, self.v = self.loader(self.lo, self.hi)
        if len(self.t) == 0:
            return None
        return float(np.interp(t, self.t, self.v))


class NationalAnchors:
    """`national_replay` anchors: frequency 10 s, PSP 15 min, NLDC SCADA 1 min."""

    SCADA_TAGS = ("NLDC_DEMAND", "SYS_IN", "INTRA_SYSTEM_INTERTIA", "ALL_INDIA_WIND", "ALL_IND_SOLAR",
                  "TOTAL_THM_ONLY", "TOTAL_NLDC_HYD", "TOTAL_NLDC_GAS", "TOTAL_NLDC_NPC", "ER_Total_Inertia")

    def __init__(self, lake: SimLake):
        self.lake = lake
        r = lake.public_sql("SELECT epoch(min(ts)) AS lo, epoch(max(ts)) AS hi FROM ops__frequency_10s")[0]
        self.f_lo, self.f_hi = r["lo"], r["hi"] + 10
        r = lake.public_sql("SELECT epoch(min(ts)) AS lo, epoch(max(ts)) AS hi FROM ops__psp_15min")[0]
        self.p_lo, self.p_hi = r["lo"], r["hi"] + 900
        r = lake.public_sql("SELECT epoch(min(ts)) AS lo, epoch(max(ts)) AS hi FROM ops__nldc_scada_1min")[0]
        self.s_lo, self.s_hi = r["lo"], r["hi"] + 60
        self._freq = Window(self._load_freq, 3600.0)
        self._psp: dict[str, Window] = {}
        self._scada_lo = -1.0
        self._scada: dict[str, tuple[np.ndarray, np.ndarray]] = {}
        self._psp_mean: tuple[float, float] = (-1.0, 0.0)

    def _load_freq(self, lo: float, hi: float):
        rows = self.lake.public_sql("SELECT epoch(ts) AS t, hz FROM ops__frequency_10s "
                                    "WHERE ts >= to_timestamp(?) AND ts < to_timestamp(?) ORDER BY ts", [lo, hi])
        return np.array([r["t"] for r in rows]), np.array([r["hz"] for r in rows], dtype=float)

    def hz(self, t: float) -> float | None:
        return self._freq.at(align_years(t, self.f_lo, self.f_hi))

    def anchor_freq_ts(self, t: float) -> float:
        return align_years(t, self.f_lo, self.f_hi)

    def psp(self, t: float, col: str = "demand_met") -> float | None:
        w = self._psp.get(col)
        if w is None:
            def load(lo, hi, col=col):
                rows = self.lake.public_sql(f"SELECT epoch(ts) AS t, {col} AS v FROM ops__psp_15min "
                                            "WHERE ts >= to_timestamp(?) AND ts < to_timestamp(?) AND "
                                            f"{col} IS NOT NULL ORDER BY ts", [lo, hi])
                return np.array([r["t"] for r in rows]), np.array([r["v"] for r in rows], dtype=float)
            w = self._psp[col] = Window(load, DAY)
        return w.at(align_years(t, self.p_lo, self.p_hi))

    def demand_ratio(self, t: float) -> float:
        """Demand now / mean demand of the aligned day (intraday shape, ~0.8–1.15)."""
        a = align_years(t, self.p_lo, self.p_hi)
        day = math.floor(a / DAY) * DAY
        if self._psp_mean[0] != day:
            r = self.lake.public_sql("SELECT avg(demand_met) AS m FROM ops__psp_15min WHERE ts >= to_timestamp(?) "
                                     "AND ts < to_timestamp(?)", [day, day + DAY])
            self._psp_mean = (day, float(r[0]["m"] or 0.0))
        d = self.psp(t)
        return d / self._psp_mean[1] if d and self._psp_mean[1] else 1.0

    def scada(self, t: float, tag: str) -> float | None:
        a = align_years(t, self.s_lo, self.s_hi)
        lo = math.floor(a / 3600) * 3600
        if lo != self._scada_lo:
            rows = self.lake.public_sql("SELECT epoch(ts) AS t, tag, mean FROM ops__nldc_scada_1min "
                                        "WHERE ts >= to_timestamp(?) AND ts < to_timestamp(?) ORDER BY ts",
                                        [lo, lo + 3600])
            by: dict[str, tuple[list, list]] = {}
            for r in rows:
                tt, vv = by.setdefault(r["tag"], ([], []))
                tt.append(r["t"])
                vv.append(r["mean"])
            self._scada = {k: (np.array(v[0]), np.array(v[1], dtype=float)) for k, v in by.items()}
            self._scada_lo = lo
        s = self._scada.get(tag)
        if s is None or not len(s[0]):
            return None
        return float(np.interp(a, s[0], s[1]))


class GridAnchors:
    """`grid_fleet` anchors: PMU 1 s, weather, POSOCO state energy, DGA series, CEEW smart meters."""

    def __init__(self, lake: SimLake, sldc_names: dict[str, str]):
        self.lake = lake
        r = lake.rows("SELECT epoch(min(ts)) AS lo, epoch(max(ts)) AS hi FROM ops__pmu_freq_1s")[0]
        self.pmu_lo, self.pmu_hi = r["lo"], r["hi"] + 1
        self._pmu = Window(self._load_pmu, 600.0)
        r = lake.rows("SELECT epoch(min(ts)) AS lo, epoch(max(ts)) AS hi FROM weather__hourly")[0]
        self.w_lo, self.w_hi = r["lo"], r["hi"] + 3600
        self._weather_hour = -1.0
        self._weather: dict[str, dict[str, float]] = {}
        r = lake.rows("SELECT epoch(min(date)::TIMESTAMP) AS lo, epoch(max(date)::TIMESTAMP) AS hi "
                      "FROM ops__posoco_daily_long WHERE entity_type = 'state' AND metric = 'EnergyMet'")[0]
        self.e_lo, self.e_hi = r["lo"], r["hi"] + DAY
        self._energy_day = -1.0
        self._energy: dict[str, float] = {}
        self._energy_mean: dict[str, float] = {}
        self._name_to_codes = self._names(sldc_names)
        r = lake.rows("SELECT epoch(min(ts)) AS lo, epoch(max(ts)) AS hi FROM meters__smart_meter_3min")[0]
        self.m_lo, self.m_hi = r["lo"], r["hi"] + 180
        self.meters = [x["meter"] for x in lake.rows("SELECT DISTINCT meter FROM meters__smart_meter_3min ORDER BY 1")]
        self._m3_lo = -1.0
        self._m3: dict[str, tuple[np.ndarray, np.ndarray, np.ndarray, np.ndarray]] = {}
        self._m15_day = -1.0
        self._m15: dict[str, tuple[np.ndarray, np.ndarray, np.ndarray]] = {}
        self._outages: dict[str, list[tuple[float, float]]] | None = None
        self._dga: tuple[list[str], np.ndarray, np.ndarray] | None = None
        self.overrides: dict[str, dict[str, Any]] = {}   # scenario weather (e.g. D12 real heatwave hour)

    def weather_at(self, epoch: float, code: str) -> dict[str, Any] | None:
        rows = self.lake.rows("SELECT code, temperature_2m AS temp_c, wind_speed_10m AS wind_kmh, relative_humidity_2m "
                              "AS rh, shortwave_radiation AS sw, epoch(ts) AS anchor_ts FROM weather__hourly WHERE "
                              "code = ? AND ts = to_timestamp(?)", [code, math.floor(epoch / 3600) * 3600])
        return rows[0] if rows else None

    @staticmethod
    def _names(sldc_names: dict[str, str]) -> dict[str, list[str]]:
        m = {name: [code] for code, name in sldc_names.items()}
        m.update(POSOCO_ALIASES)
        return m

    # ---- PMU 1 s
    def _load_pmu(self, lo: float, hi: float):
        rows = self.lake.tuples("SELECT epoch(ts), hz FROM ops__pmu_freq_1s WHERE ts >= to_timestamp(?) AND "
                                "ts < to_timestamp(?) ORDER BY ts", [lo, hi])
        return np.array([r[0] for r in rows]), np.array([r[1] for r in rows], dtype=float)

    def pmu_detail(self, t: float) -> tuple[float, float]:
        """(1 s deviation from the local 10 s mean, ROCOF Hz/s) from the real PMU trace."""
        a = align_days(t, self.pmu_lo, self.pmu_hi)
        v = self._pmu.at(a)
        if v is None:
            return 0.0, 0.0
        w0 = math.floor(a / 10) * 10
        m = np.mean([self._pmu.at(w0 + k) or v for k in range(10)])
        prev = self._pmu.at(a - 1) or v
        return v - float(m), v - prev

    # ---- weather
    def weather(self, t: float, code: str) -> dict[str, float]:
        ov = self.overrides.get(code)
        if ov is not None:
            return ov
        a = align_years(t, self.w_lo, self.w_hi)
        hour = math.floor(a / 3600) * 3600
        if hour != self._weather_hour:
            rows = self.lake.rows("SELECT code, temperature_2m AS temp_c, wind_speed_10m AS wind_kmh, "
                                  "relative_humidity_2m AS rh, shortwave_radiation AS sw FROM weather__hourly "
                                  "WHERE ts = to_timestamp(?)", [hour])
            self._weather = {r["code"]: r for r in rows}
            self._weather_hour = hour
        return self._weather.get(code) or {"temp_c": 28.0, "wind_kmh": 8.0, "rh": 60.0, "sw": 0.0, "code": code,
                                           "missing": True}

    def hottest_hour(self, code: str, months: tuple[int, ...] = (4, 5, 6)) -> dict[str, Any] | None:
        """The real hottest hour on record for a control area (heatwave scenario anchor, D12)."""
        r = self.lake.rows("SELECT epoch(ts) AS t, temperature_2m AS temp_c FROM weather__hourly WHERE code = ? AND "
                           f"month(ts) IN ({','.join(str(m) for m in months)}) ORDER BY temperature_2m DESC LIMIT 1",
                           [code])
        return r[0] if r else None

    # ---- state energy (POSOCO EnergyMet, MU/day)
    def state_load_factor(self, t: float, code: str) -> float:
        """State energy on the aligned day relative to the state's mean over the trailing 365 days."""
        a = align_years(t, self.e_lo, self.e_hi)
        day = math.floor(a / DAY) * DAY
        if day != self._energy_day:
            d = datetime.fromtimestamp(day, tz=timezone.utc).date()
            rows = self.lake.rows("SELECT entity, value FROM ops__posoco_daily_long WHERE entity_type = 'state' AND "
                                  "metric = 'EnergyMet' AND date = ?", [d])
            mean = self.lake.rows("SELECT entity, avg(value) AS m FROM ops__posoco_daily_long WHERE "
                                  "entity_type = 'state' AND metric = 'EnergyMet' AND date > ? AND date <= ? "
                                  "GROUP BY entity", [d - timedelta(days=365), d])
            self._energy, self._energy_mean = {}, {}
            for r in rows:
                for c in self._name_to_codes.get(r["entity"], []):
                    self._energy[c] = (self._energy.get(c, 0.0) + (r["value"] or 0.0))
            for r in mean:
                for c in self._name_to_codes.get(r["entity"], []):
                    self._energy_mean[c] = (self._energy_mean.get(c, 0.0) + (r["m"] or 0.0))
            self._energy_day = day
        e, m = self._energy.get(code), self._energy_mean.get(code)
        return e / m if e and m else 1.0

    def state_energy_mu(self, t: float, code: str) -> float | None:
        self.state_load_factor(t, code)
        return self._energy.get(code)

    # ---- DGA
    def _load_dga(self) -> None:
        ids: list[str] = []
        idx: dict[str, int] = {}
        h2 = np.zeros((3000, 421), dtype=np.float32)
        c2h2 = np.zeros((3000, 421), dtype=np.float32)
        for batch in self.lake.batches("SELECT transformer_id, step, h2, c2h2 FROM ml__transformer_rul__dga_series",
                                       size=50_000):
            for r in batch:
                i = idx.get(r["transformer_id"])
                if i is None:
                    i = idx[r["transformer_id"]] = len(ids)
                    ids.append(r["transformer_id"])
                    if i >= h2.shape[0]:
                        h2 = np.vstack([h2, np.zeros_like(h2)])
                        c2h2 = np.vstack([c2h2, np.zeros_like(c2h2)])
                s = min(int(r["step"]), 420)
                h2[i, s], c2h2[i, s] = r["h2"] or 0.0, r["c2h2"] or 0.0
        self._dga = (ids, h2[: len(ids)], c2h2[: len(ids)])

    def dga(self, device_key: float, start_frac: float, sim_days: float) -> dict[str, float]:
        """Gas levels (ppm) of the series assigned to a transformer, one step per simulated day."""
        if self._dga is None:
            self._load_dga()
        ids, h2, c2h2 = self._dga
        i = int(device_key * len(ids))
        last = int(np.max(np.nonzero(h2[i])[0])) if h2[i].any() else 1
        step = min(last, max(1, int(start_frac * last) + int(sim_days)))
        return {"h2_ppm": float(h2[i, step]) * DGA_PPM_SCALE, "c2h2_ppm": float(c2h2[i, step]) * DGA_PPM_SCALE,
                "life_frac": step / max(1, last), "series": ids[i]}

    # ---- CEEW meters
    def meter_for(self, device_key: float) -> str:
        return self.meters[int(device_key * len(self.meters))]

    def meter_3min(self, t: float, meter: str) -> dict[str, float] | None:
        a = align_years(t, self.m_lo, self.m_hi)
        lo = math.floor(a / 3600) * 3600
        if lo != self._m3_lo:
            rows = self.lake.tuples("SELECT meter, epoch(ts), v, i, is_outage FROM meters__smart_meter_3min "
                                    "WHERE ts >= to_timestamp(?) AND ts < to_timestamp(?) ORDER BY meter, ts",
                                    [lo, lo + 3600])
            by: dict[str, list] = {}
            for m, tt, v, i, o in rows:
                by.setdefault(m, []).append((tt, v or 0.0, i or 0.0, 1.0 if o else 0.0))
            self._m3 = {m: tuple(np.array(c) for c in zip(*vals)) for m, vals in by.items()}
            self._m3_lo = lo
        s = self._m3.get(meter)
        if s is None:
            return None
        k = min(len(s[0]) - 1, max(0, bisect.bisect_right(s[0].tolist(), a) - 1))
        return {"v": float(s[1][k]), "i": float(s[2][k]), "outage": bool(s[3][k])}

    def meter_15min(self, t: float, meter: str) -> dict[str, float] | None:
        a = align_years(t, self.m_lo, self.m_hi)
        day = math.floor(a / DAY) * DAY
        if day != self._m15_day:
            rows = self.lake.tuples("SELECT meter, epoch(ts), v_mean, i_mean, kwh FROM meters__smart_meter_15min "
                                    "WHERE ts >= to_timestamp(?) AND ts < to_timestamp(?) ORDER BY meter, ts",
                                    [day, day + DAY])
            by: dict[str, list] = {}
            for m, tt, v, i, kwh in rows:
                by.setdefault(m, []).append((tt, v or 0.0, i or 0.0, kwh or 0.0))
            self._m15 = {m: tuple(np.array(c) for c in zip(*vals)) for m, vals in by.items()}
            self._m15_day = day
        s = self._m15.get(meter)
        if s is None or not len(s[0]):
            return None
        k = min(len(s[0]) - 1, max(0, int(np.searchsorted(s[0], a, side="right")) - 1))
        return {"v": float(s[1][k]), "i": float(s[2][k]), "kwh": float(s[3][k])}

    def in_long_outage(self, t: float, meter: str, min_minutes: float = 30.0) -> bool:
        """True while the assigned meter's real outage run (≥ min_minutes) covers the aligned time: the DT meter
        goes silent (read gap), as real meters do."""
        if self._outages is None:
            self._outages = {}
            for batch in self.lake.batches("SELECT meter, epoch(start_ts) AS s, epoch(end_ts) AS e FROM "
                                           "meters__smart_meter_outages WHERE duration_min >= ? ORDER BY meter, s",
                                           [min_minutes]):
                for r in batch:
                    self._outages.setdefault(r["meter"], []).append((r["s"], r["e"]))
        a = align_years(t, self.m_lo, self.m_hi)
        runs = self._outages.get(meter, [])
        i = bisect.bisect_right([r[0] for r in runs], a) - 1
        return i >= 0 and runs[i][0] <= a < runs[i][1]


def stable_unit(*parts: Any) -> float:
    d = hashlib.blake2b("|".join(str(p) for p in parts).encode(), digest_size=8).digest()
    return int.from_bytes(d, "big") / 2**64


def iso(t: float) -> str:
    return datetime.fromtimestamp(t, tz=timezone.utc).isoformat()
