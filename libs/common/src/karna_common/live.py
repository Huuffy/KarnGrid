"""Registry of live (runtime) lake tables written only by the store service.

Live data lives in store/live/<table>/date=YYYY-MM-DD/hour=HH/part-*.parquet (git-ignored runtime state), sorted
by `sort` and readable through snapshot views named live__<table>. `writers` lists the services allowed to append.
"""
from __future__ import annotations

from dataclasses import dataclass, field, replace

import pyarrow as pa


@dataclass(frozen=True)
class LiveTable:
    name: str
    schema: pa.Schema
    sort: tuple[str, ...]
    retention_days: int | None
    writers: frozenset[str]
    hourly: bool = True             # partition by hour as well as date
    scope_cols: tuple[str, str] | None = ("region", "sldc_code")
    rollup_of: str | None = None
    extra: dict = field(default_factory=dict)


TS = pa.timestamp("us", tz="UTC")

_TELEMETRY = pa.schema([("ts", TS), ("device_id", pa.string()), ("region", pa.string()), ("sldc_code", pa.string()),
                        ("class", pa.string()), ("metric", pa.string()), ("value", pa.float64()),
                        ("quality", pa.int8())])
_ROLLUP = pa.schema([("ts", TS), ("device_id", pa.string()), ("region", pa.string()), ("sldc_code", pa.string()),
                     ("class", pa.string()), ("metric", pa.string()), ("avg", pa.float64()), ("min", pa.float64()),
                     ("max", pa.float64()), ("n", pa.int64())])

LIVE_TABLES: dict[str, LiveTable] = {t.name: t for t in [
    LiveTable("telemetry", _TELEMETRY, ("device_id", "ts"), 14, frozenset({"ingest", "simulator"})),
    LiveTable("telemetry_1m", _ROLLUP, ("device_id", "ts"), 30, frozenset({"store"}), rollup_of="telemetry",
              extra={"bucket": "1 minute"}),
    LiveTable("telemetry_15m", _ROLLUP, ("device_id", "ts"), 365, frozenset({"store"}), hourly=False,
              rollup_of="telemetry", extra={"bucket": "15 minutes"}),
    LiveTable("telemetry_1h", _ROLLUP, ("device_id", "ts"), None, frozenset({"store"}), hourly=False,
              rollup_of="telemetry", extra={"bucket": "1 hour"}),
    LiveTable("telemetry_1d", _ROLLUP, ("device_id", "ts"), None, frozenset({"store"}), hourly=False,
              rollup_of="telemetry", extra={"bucket": "1 day"}),
    LiveTable("security_event", pa.schema([("ts", TS), ("device_id", pa.string()), ("region", pa.string()),
                                           ("sldc_code", pa.string()), ("kind", pa.string()), ("src", pa.string()),
                                           ("dst", pa.string()), ("protocol", pa.string()), ("details", pa.string()),
                                           ("ml_score", pa.float64())]),
              ("ts",), 180, frozenset({"ingest", "sentinel", "decoy", "simulator"})),  # CERT-In: logs >= 180 days
    LiveTable("sec_flow", pa.schema([("ts", TS), ("device_id", pa.string()), ("region", pa.string()),
                                     ("sldc_code", pa.string()), ("surface", pa.string()), ("source_dataset", pa.string()),
                                     ("features", pa.string()), ("truth_label", pa.string())]),
              ("device_id", "ts"), 180, frozenset({"sentinel", "simulator", "ingest"})),  # CERT-In: logs >= 180 days
    LiveTable("cyber_alert", pa.schema([("ts", TS), ("alert_id", pa.string()), ("device_id", pa.string()),
                                        ("region", pa.string()), ("sldc_code", pa.string()), ("priority", pa.string()),
                                        ("canonical_class", pa.string()), ("confidence", pa.float64()),
                                        ("features", pa.string()), ("verdict", pa.string())]),
              ("ts",), None, frozenset({"sentinel"}), hourly=False),
    LiveTable("risk_score", pa.schema([("ts", TS), ("entity_type", pa.string()), ("entity_id", pa.string()),
                                       ("region", pa.string()), ("sldc_code", pa.string()), ("likelihood", pa.float64()),
                                       ("impact", pa.float64()), ("score", pa.float64()), ("components", pa.string())]),
              ("entity_id", "ts"), 90, frozenset({"risk_ml"}), hourly=False),
    LiveTable("forecast", pa.schema([("ts", TS), ("issued_at", TS), ("scope", pa.string()), ("horizon_h", pa.int32()),
                                     ("p10", pa.float64()), ("p50", pa.float64()), ("p90", pa.float64()),
                                     ("model", pa.string())]),
              ("scope", "ts"), 365, frozenset({"risk_ml"}), hourly=False, scope_cols=None),
]}


# Retention is policy (config/policy.toml [store.retention_days]); the numbers above are only the schema defaults.
# Security logs never go below the CERT-In minimum (thresholds.toml log_retention_min_days).
SECURITY_LOG_TABLES = frozenset({"security_event", "sec_flow", "cyber_alert"})


def _apply_retention_policy() -> None:
    try:
        from .settings import load_toml
        days = load_toml("policy").get("store", {}).get("retention_days", {})
        floor = int(next((v["log_retention_min_days"] for v in load_toml("thresholds").values()
                          if isinstance(v, dict) and "log_retention_min_days" in v), 180))
    except Exception:   # config unreadable: keep the schema defaults
        return
    for name, t in list(LIVE_TABLES.items()):
        d = days.get(name, None) if name in days else None
        if name in SECURITY_LOG_TABLES and d is not None:
            d = max(int(d), floor)
        LIVE_TABLES[name] = replace(t, retention_days=None if d is None else int(d))


_apply_retention_policy()
