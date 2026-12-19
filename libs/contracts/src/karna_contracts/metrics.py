"""Canonical telemetry metric names (simulator, ingest, alerts, risk-ml and the UI all use these).

Values are in the units given. Voltage RAG bands depend on the device's nominal kV, which alerts takes from the
fleet (site substation voltage); devices may also send `kv_nominal`.
"""
from __future__ import annotations

METRICS: dict[str, str] = {
    "hz": "frequency, Hz",
    "rocof_hz_s": "rate of change of frequency, Hz/s (PMU)",
    "kv": "bus/line voltage, kV",
    "kv_nominal": "nominal voltage of the measured bus, kV (static)",
    "lt_v": "LT phase voltage, V (DT meters, consumer aggregates)",
    "current_a": "current, A",
    "mw": "active power, MW",
    "mvar": "reactive power, MVAr",
    "load_pct": "loading of line/transformer/feeder, % of rating",
    "pf": "power factor",
    "oil_temp_c": "transformer top-oil temperature, °C",
    "winding_temp_c": "transformer winding hot-spot temperature, °C",
    "c2h2_ppm": "dissolved acetylene, ppm (DGA)",
    "h2_ppm": "dissolved hydrogen, ppm (DGA)",
    "health_index": "transformer health index 0-100",
    "tilt_deg": "tower tilt, degrees",
    "vibration_g": "tower/conductor vibration, g",
    "conductor_temp_c": "conductor temperature, °C",
    "breaker_open": "breaker state (1 open, 0 closed)",
    "comms_ok": "device link healthy (1/0)",
    "cpu_pct": "host/controller CPU %",
    "pressure_bar": "water pressure, bar",
    "level_pct": "tank/reservoir level, %",
    "flow_m3h": "water flow, m3/h",
    "pump_on": "pump state (1/0)",
    "chlorine_mgl": "residual chlorine, mg/L",
    "kwh": "energy, kWh (interval)",
    "tamper": "meter tamper flag (1/0)",
    "disconnects_per_min": "HES disconnect commands per minute",
    "vehicles_per_min": "junction vehicle count per minute",
    "signal_plan_hash_ok": "signal timing plan matches baseline (1/0)",
    "req_per_s": "portal requests per second",
    "error_pct": "portal HTTP 5xx %",
}
