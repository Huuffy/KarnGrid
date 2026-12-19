"""`ids_replay` pack: protocol taps that replay real labelled rows.

For every device protocol family the tap replays rows from the matching dataset's **test/replay pool only**
(`split IN ('test','replay')`, never training rows). Normal rows stream in the background at a configurable
national rate; attack rows are replayed only when a scenario step asks for them. Every flow is published as
`sec.flow.<surface>` (`SecFlow`) with `source_dataset` and the canonical `truth_label` (detectors must not read
it), and attack flows also publish ground truth on `sim.truth.<scenario>`.

Rows are fetched in pages of 256 (LIMIT/OFFSET on the read-only snapshot, one thread, insertion order), so
replay is deterministic for a seed and RAM stays bounded even for the 17.5 M-row Car-Hacking set.
"""
from __future__ import annotations

import json
import math
import re
from dataclasses import dataclass
from typing import Any

import numpy as np

from ..labels import canonical
from ..lake import view_of
from . import Pack, register

# dataset -> (surface, live device classes that speak that protocol family)
TAPS: dict[str, tuple[str, tuple[str, ...]]] = {
    "ml/ics_iec104/iec104_cic_15s": ("iec104", ("rtu", "transport_scada", "ems_scada")),
    "ml/ics_iec104/iec104_cic_alt_timeouts": ("iec104", ("rtu", "transport_scada", "ems_scada")),
    "ml/ics_iec104/iec104_apdu_15s": ("iec104", ("rtu", "transport_scada", "ems_scada")),
    "ml/ics_iec104/iec104_apdu_alt_timeouts": ("iec104", ("rtu", "transport_scada", "ems_scada")),
    "ml/ics_dnp3/dnp3_cic_120s": ("dnp3", ("rtu",)),
    "ml/ics_msu/msu_power_system": ("pmu", ("pmu", "ied")),
    "ml/iot_edge/edge_iiotset_ml": ("iot", ("tower_iot", "water_rtu", "streetlight_ccms")),
    "ml/iot_ton/ton_iot_network": ("iot", ("cctv_nvr", "streetlight_ccms", "iccc_server")),
    "ml/iot_xiiotid/x_iiotid": ("iot", ("tower_iot", "water_rtu", "rtu")),
    "ml/iot_wustl/wustl_iiot_2021": ("iot", ("water_plc", "transport_scada", "rtu")),
    "ml/iot_ciciot2023/ciciot2023_partial": ("iot", ("cctv_nvr", "streetlight_ccms", "tower_iot")),
    "ml/iot_nbaiot/nbaiot_device2": ("iot", ("cctv_nvr",)),
    "ml/iot_iot23/iot23_conn": ("iot", ("cctv_nvr", "telecom_controller")),
    "ml/iot_mqtt/mqttset_reduced": ("iot", ("tower_iot", "dt_meter", "water_rtu")),
    "ml/iot_diad/cic_iot_diad2024_sample": ("iot", ("streetlight_ccms", "cctv_nvr")),
    "ml/iomt_wustl_ehms/wustl_ehms_2020": ("iomt", ("iomt_gateway",)),
    "ml/iomt_ecu_ioht/ecu_ioht": ("iomt", ("iomt_gateway",)),
    "ml/telecom_5g/nidd_5g": ("5g", ("telecom_controller",)),
    "ml/can_ciciov/ciciov2024_decimal": ("can", ("transport_scada",)),
    "ml/can_ciciov/ciciov2024_windows": ("can", ("transport_scada",)),
    "ml/m7_can_ids/car_hacking": ("can", ("transport_scada",)),
    "ml/m19_v2x_misbehaviour/veremi_ext": ("v2x", ("transport_scada",)),
    "ml/m21_water_process/hai_2305": ("water", ("water_plc",)),
    "ml/m21_water_process/swat": ("water", ("water_plc",)),
    "ml/m21_water_process/wadi": ("water", ("water_plc",)),
    "ml/m8_batadal/batadal": ("water", ("water_plc", "water_rtu")),
    "ml/m24_dlms_session/dlms_pcaps": ("dlms", ("dt_meter", "ami_hes")),
    "ml/m18_theft/lcl_synthetic": ("dlms", ("dt_meter",)),
    "ml/ami_theft_sgcc/consumers": ("dlms", ("feeder_meter_agg",)),
    "ml/m25_http/csic2010": ("http", ("iccc_server", "cloud_workload")),
    "ml/m25_http/cicids2017_web": ("http", ("iccc_server", "cloud_workload")),
    "ml/m25_http/web_payloads": ("http", ("iccc_server", "cloud_workload")),
    "ml/m26_ddos/cicddos2019": ("ddos", ("iccc_server", "cloud_workload")),
    "ml/m27_url/urls_unified": ("url", ("iccc_server", "cloud_workload")),
    "ml/cloud_beth/beth_process": ("host", ("cloud_workload", "ami_hes", "historian", "jump_host")),
}
_LABELISH = re.compile(r"^(label.*|.*_label|split|row_hash|source_file|source|category|specific_class|attack_cat|"
                       r"attack_type|target|is_attack|ciciov_label|ts|date|capture|uid)$", re.I)
PAGE = 256


@dataclass
class Pool:
    dataset: str
    label: str
    rows: int
    offset: int = 0
    page: list[dict[str, Any]] | None = None
    i: int = 0


@register
class IdsReplayPack(Pack):
    name = "ids_replay"
    surfaces = frozenset(s for s, _ in TAPS.values())
    datasets = tuple(TAPS)
    priority = 100

    def load(self) -> None:
        self.lake = self.ctx.lake
        self._catalog: dict[str, dict[str, int]] = {}
        self._cols: dict[str, list[str]] = {}
        self._pools: dict[tuple[str, str], Pool] = {}
        avail = {v for v in TAPS if self.lake.has_view(view_of(v))}
        self.available = [d for d in TAPS if d in avail]
        self.by_class: dict[str, list[str]] = {}
        for d in self.available:
            for c in TAPS[d][1]:
                self.by_class.setdefault(c, []).append(d)
        fleet = self.ctx.fleet
        self.tap_devices = [dev for c in sorted(self.by_class) for dev in fleet.by_class.get(c, [])]
        self.rate = float(self.ctx.services.get("flow_rate_per_s", 20.0))

    # ---------------- catalog ----------------
    def catalog(self, dataset: str) -> dict[str, int]:
        """label -> rows in the test/replay pool."""
        c = self._catalog.get(dataset)
        if c is None:
            v = view_of(dataset)
            rows = self.lake.tuples(f'SELECT label, count(*) FROM "{v}" WHERE split IN (\'test\', \'replay\') '
                                    "GROUP BY label ORDER BY label")
            c = self._catalog[dataset] = {str(lab): int(n) for lab, n in rows if lab is not None}
        return c

    def coverage(self) -> list[dict[str, Any]]:
        """Every (dataset, label, canonical class) pair reachable by the taps."""
        out = []
        for d in self.available:
            for lab, n in self.catalog(d).items():
                out.append({"dataset": d, "surface": TAPS[d][0], "label": lab, "canonical": canonical(d, lab),
                            "rows": n})
        return out

    def feature_columns(self, dataset: str) -> list[str]:
        cols = self._cols.get(dataset)
        if cols is None:
            cols = [c for c, _t in self.lake.columns(view_of(dataset)) if not _LABELISH.match(c)]
            self._cols[dataset] = cols
        return cols

    def _pool(self, dataset: str, label: str) -> Pool:
        p = self._pools.get((dataset, label))
        if p is None:
            n = self.catalog(dataset).get(label, 0)
            if not n:
                raise KeyError(f"{dataset} has no {label!r} rows in its test/replay pool")
            # deterministic start offset per seed so two runs with one seed replay the same rows
            from ..signals import stable_unit
            start = int(stable_unit(self.ctx.seed, dataset, label) * max(1, n - PAGE)) if n > PAGE else 0
            p = self._pools[(dataset, label)] = Pool(dataset, label, n, offset=start)
        return p

    def next_row(self, dataset: str, label: str) -> dict[str, Any]:
        p = self._pool(dataset, label)
        if p.page is None or p.i >= len(p.page):
            cols = ", ".join(f'"{c}"' for c in self.feature_columns(dataset))
            page = self.lake.rows(f'SELECT {cols} FROM "{view_of(dataset)}" WHERE split IN (\'test\', \'replay\') '
                                  f"AND label = ? LIMIT {PAGE} OFFSET {p.offset}", [label])
            if not page:
                p.offset = 0
                page = self.lake.rows(f'SELECT {cols} FROM "{view_of(dataset)}" WHERE split IN (\'test\', '
                                      f"'replay') AND label = ? LIMIT {PAGE}", [label])
            p.page, p.i = page, 0
            p.offset = (p.offset + len(page)) % max(1, p.rows)
        row = p.page[p.i]
        p.i += 1
        return {k: _jsonable(v) for k, v in row.items()}

    # ---------------- flows ----------------
    def flow(self, dataset: str, label: str, device, t_wall: float) -> dict[str, Any]:
        from ..signals import iso
        return {"device_id": device.device_id, "ts": iso(t_wall), "surface": TAPS[dataset][0],
                "features": self.next_row(dataset, label), "source_dataset": dataset,
                "truth_label": canonical(dataset, label), "_label": label, "_region": device.region,
                "_sldc_code": device.sldc_code}

    def normal_labels(self, dataset: str) -> list[str]:
        return [lab for lab in self.catalog(dataset) if canonical(dataset, lab) == "normal"]

    def datasets_for(self, device) -> list[str]:
        return self.by_class.get(device.cls, [])

    def background(self, t: float, rng: np.random.Generator) -> list[dict[str, Any]]:
        """Normal flows for this second: Poisson(rate) taps on random live devices of tap-able classes."""
        if not self.tap_devices or self.rate <= 0:
            return []
        n = int(rng.poisson(self.rate))
        out = []
        t_wall = self.ctx.services["wall"]()
        for _ in range(n):
            dev = self.tap_devices[int(rng.integers(len(self.tap_devices)))]
            dss = [d for d in self.datasets_for(dev) if self.normal_labels(d)]
            if not dss:
                continue
            ds = dss[int(rng.integers(len(dss)))]
            labels = self.normal_labels(ds)
            out.append(self.flow(ds, labels[int(rng.integers(len(labels)))], dev, t_wall))
        return out


def _jsonable(v: Any) -> Any:
    if v is None or isinstance(v, (bool, int, str)):
        return v
    if isinstance(v, float):
        return None if math.isnan(v) or math.isinf(v) else v
    if hasattr(v, "isoformat"):
        return v.isoformat()
    if isinstance(v, (bytes, bytearray)):
        return v.hex()
    if isinstance(v, (list, tuple)):
        return [_jsonable(x) for x in v]
    if isinstance(v, dict):
        return {str(k): _jsonable(x) for k, x in v.items()}
    try:
        return float(v)
    except Exception:
        return json.dumps(v, default=str)
