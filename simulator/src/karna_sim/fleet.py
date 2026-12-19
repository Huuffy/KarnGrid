"""The live fleet in memory: compact per-device records loaded from `fleet__device` (live = true), plus the static
context each signal model needs (substation voltage, feeder kV, DT rating). ~35.6k devices ≈ 25 MB.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import Iterable

from .lake import SimLake


def topic_tokens(region: str | None, area: str | None) -> tuple[str, str]:
    """Same rule as karna_ingest.domain.topic_tokens: RLDC devices have no SLDC, NLDC devices no region."""
    return (region or "IN", area or (f"RLDC_{region}" if region else "NLDC"))

DEVICE_COLS = ["device_id", "class", "site_type", "site_id", "region", "sldc_code", "vendor", "protocols",
               "network_zone", "purdue_level", "criticality", "internet_exposed", "default_creds_changed",
               "vendor_remote_access", "firmware_sha256", "firmware_version", "csaf_product", "lon", "lat"]


@dataclass(slots=True)
class Device:
    device_id: str
    cls: str
    site_type: str
    site_id: str
    region: str | None
    sldc_code: str | None
    vendor: str | None
    protocols: tuple[str, ...]
    zone: str | None
    purdue: float | None
    criticality: int
    exposed: bool
    creds_changed: bool
    vendor_remote: bool
    firmware_sha256: str | None
    firmware_version: str | None
    csaf_product: str | None
    lon: float | None
    lat: float | None
    kv_nominal: float = 0.0
    rating: float = 0.0          # kVA for DT meters; MVA proxy otherwise
    phase: int = 0               # 0..interval-1 stagger slot

    @property
    def topic(self) -> str:
        r, a = topic_tokens(self.region, self.sldc_code)
        return f"karna/{r}/{a}/{self.cls}/{self.device_id}"

    @property
    def weather_code(self) -> str | None:
        return self.sldc_code

    def h(self, salt: str = "") -> float:
        """Stable per-device uniform in [0, 1) (static heterogeneity, independent of the run seed)."""
        d = hashlib.blake2b(f"{self.device_id}|{salt}".encode(), digest_size=8).digest()
        return int.from_bytes(d, "big") / 2**64


@dataclass
class LiveFleet:
    devices: list[Device]
    by_id: dict[str, Device] = field(default_factory=dict)
    by_class: dict[str, list[Device]] = field(default_factory=dict)

    def __post_init__(self):
        self.by_id = {d.device_id: d for d in self.devices}
        by: dict[str, list[Device]] = {}
        for d in self.devices:
            by.setdefault(d.cls, []).append(d)
        self.by_class = by

    def __len__(self) -> int:
        return len(self.devices)

    def select(self, *, cls: str | Iterable[str] | None = None, sldc_code: str | Iterable[str] | None = None,
               region: str | None = None, site_type: str | None = None, min_kv: float | None = None,
               vendor_like: str | None = None, exposed: bool | None = None,
               creds_changed: bool | None = None) -> list[Device]:
        classes = {cls} if isinstance(cls, str) else set(cls) if cls else None
        areas = {sldc_code} if isinstance(sldc_code, str) else set(sldc_code) if sldc_code else None
        pool = [d for c in classes for d in self.by_class.get(c, [])] if classes else self.devices
        out = []
        for d in pool:
            if areas and d.sldc_code not in areas:
                continue
            if region and d.region != region:
                continue
            if site_type and d.site_type != site_type:
                continue
            if min_kv is not None and d.kv_nominal < min_kv:
                continue
            if vendor_like and (not d.vendor or vendor_like.lower() not in d.vendor.lower()):
                continue
            if exposed is not None and d.exposed != exposed:
                continue
            if creds_changed is not None and d.creds_changed != creds_changed:
                continue
            out.append(d)
        return sorted(out, key=lambda d: d.device_id)


def load_live_fleet(lake: SimLake, areas: Iterable[str] | None = None, interval_s: int = 5,
                    limit: int | None = None) -> LiveFleet:
    where, params = "live", []
    areas = sorted(set(areas)) if areas else None
    if areas:
        where += f" AND sldc_code IN ({','.join('?' * len(areas))})"
        params = list(areas)
    rows = lake.scoped("fleet__device", DEVICE_COLS, where=where, params=params, order_by="device_id")
    if limit:
        rows = rows[:limit]
    # substation nominal kV for devices sited at substations
    sub_kv = {r["id"]: r["voltage_kv"] for r in lake.scoped("grid__substations", ["id", "voltage_kv"],
                                                                where="voltage_kv IS NOT NULL")}
    feeder_kv = {r["feeder_id"]: r["voltage_kv"] for r in lake.scoped("fleet__feeder", ["feeder_id", "voltage_kv"])}
    dt_kva = {r["dt_id"]: r["kva"] for r in lake.scoped("fleet__distribution_transformer", ["dt_id", "kva"])}
    devices = []
    for r in rows:
        d = Device(r["device_id"], r["class"], r["site_type"], r["site_id"], r["region"], r["sldc_code"],
                   r["vendor"], tuple(p for p in (r["protocols"] or "").split(",") if p), r["network_zone"],
                   r["purdue_level"], int(r["criticality"] or 1), bool(r["internet_exposed"]),
                   bool(r["default_creds_changed"]), bool(r["vendor_remote_access"]), r["firmware_sha256"],
                   r["firmware_version"], r["csaf_product"], r["lon"], r["lat"])
        if d.site_type == "substation":
            d.kv_nominal = float(sub_kv.get(d.site_id) or 0.0)
        elif d.site_type == "feeder":
            d.kv_nominal = float(feeder_kv.get(d.site_id) or 11.0)
        elif d.site_type == "dt":
            d.kv_nominal = 0.415
            d.rating = float(dt_kva.get(d.site_id) or 100)
        d.phase = int(d.h("phase") * interval_s)
        devices.append(d)
    del sub_kv, feeder_kv, dt_kva
    return LiveFleet(devices)
