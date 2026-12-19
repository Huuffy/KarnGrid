"""Domain pack plug-in interface (`karna_sim.packs.Pack`).

A pack owns a set of live device classes and/or attack modules. The engine asks each pack to:
1. `load()` its assets and real anchors (lazily, in bounded windows),
2. `telemetry(devices, t, rng)` → one metrics dict per due device (None = the device is silent this interval),
3. `background(t, rng)` → normal protocol-tap flows (`SecFlow` dicts) for its surfaces,
4. expose `actions()` → scenario step handlers (attack modules with ground truth).

Built-in packs: `grid_fleet`, `national_replay`, `ids_replay`. Domain packs (`its_pack`, `water_pack`, `ami_pack`,
`muni_pack`) plug in the same way: put a module in `karna_sim.packs`, decorate the class with `@register`, or
expose it through the `karna_sim.packs` entry-point group, and list it in `KARNA_SIM_PACKS`. When a domain pack
claims a device class (e.g. `water_plc`), it takes over that class's telemetry from `grid_fleet`.

Metric names and units: `karna_contracts.metrics.METRICS` only.
"""
from __future__ import annotations

from abc import ABC
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Awaitable, Callable

import numpy as np

if TYPE_CHECKING:
    from ..fleet import Device, LiveFleet
    from ..lake import SimLake
    from ..scenarios import ScenarioRun, Step

PACKS: dict[str, type["Pack"]] = {}
ActionHandler = Callable[["Step", "ScenarioRun"], Awaitable[None] | None]


def register(cls: type["Pack"]) -> type["Pack"]:
    PACKS[cls.name] = cls
    return cls


@dataclass
class PackContext:
    lake: "SimLake"
    fleet: "LiveFleet"
    seed: int
    services: dict[str, Any] = field(default_factory=dict)   # national/grid anchors, effects, emit, …

    def get(self, name: str) -> Any:
        return self.services.get(name)


class Pack(ABC):
    name: str = "pack"
    classes: frozenset[str] = frozenset()        # live device classes whose telemetry this pack generates
    surfaces: frozenset[str] = frozenset()       # sec.flow surfaces this pack taps
    datasets: tuple[str, ...] = ()               # lake datasets this pack reads (data_usage registry)
    priority: int = 100                          # lower wins when two packs claim one class

    def __init__(self, ctx: PackContext):
        self.ctx = ctx

    def load(self) -> None:
        """Load assets and anchors (bounded; never whole datasets)."""

    def telemetry(self, devices: list["Device"], t: float, rng: np.random.Generator) -> list[dict[str, float] | None]:
        return [None] * len(devices)

    def background(self, t: float, rng: np.random.Generator) -> list[dict[str, Any]]:
        return []

    def actions(self) -> dict[str, ActionHandler]:
        return {}

    def describe(self) -> dict[str, Any]:
        return {"name": self.name, "classes": sorted(self.classes), "surfaces": sorted(self.surfaces),
                "datasets": list(self.datasets), "actions": sorted(self.actions())}


def discover() -> dict[str, type[Pack]]:
    """Built-in packs plus any registered through the `karna_sim.packs` entry-point group."""
    from . import grid_fleet, ids_replay, national_replay  # noqa: F401  (register built-ins)
    try:
        from importlib.metadata import entry_points
        for ep in entry_points(group="karna_sim.packs"):
            try:
                ep.load()
            except Exception:
                pass
    except Exception:
        pass
    import importlib
    import pkgutil
    for m in pkgutil.iter_modules(__path__):
        if m.name.endswith("_pack"):
            try:
                importlib.import_module(f"{__name__}.{m.name}")
            except Exception:
                pass
    return dict(PACKS)
