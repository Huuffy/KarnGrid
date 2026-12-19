"""Scenarios: YAML in config/scenarios/, seeded and deterministic, with steps, timing, targets on the
real fleet and the detections they must produce. Ground truth for every attack item goes to `sim.truth.<id>`.

YAML shape (each file in config/scenarios/ starts with a comment describing it):
  id, title, attacks, seed, time_scale, duration_s,
  targets: {role: {select: {...}, live: bool, pick: n, same_site_as: role, from_role_vendor: role}},
  steps: [{id, at_s, action, target, ...action params, techniques: [...]}],
  expected_detections: {sentinel: [{step, canonical_class, techniques, within_s, min_priority}],
                        alerts: [{step, rule, within_s}], other: [...]},
  proactive: {...}
"""
from __future__ import annotations

import hashlib
import json
import socket
import sqlite3
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

import numpy as np
import yaml

from karna_common.settings import ROOT, get_settings
from karna_security.chain import canonical as canon_json

from .drift import Effect
from .labels import canonical, canonical_classes
from .signals import iso

SCEN_DIR = ROOT / "config" / "scenarios"
PRIORITIES = ("P1", "P2", "P3", "P4")


class ScenarioError(ValueError):
    pass


# ---------------------------------------------------------------- ATT&CK resolution (STIX at load time)
class TechniqueResolver:
    def __init__(self, lake):
        self.revoked = {r["old_id"]: r["new_id"] for r in lake.rows(
            "SELECT old_id, new_id FROM cyber__attack_ics_revoked_map WHERE change = 'revoked' AND new_id IS NOT NULL "
            "AND object_type = 'attack-pattern'")} if lake else {}
        self.active = {r["technique_id"] for r in lake.rows(
            "SELECT technique_id FROM cyber__attack_ics_technique WHERE NOT coalesce(revoked, false) AND "
            "NOT coalesce(deprecated, false)")} if lake else set()

    def resolve(self, tid: str) -> str:
        t = self.revoked.get(tid, tid)
        if self.active and t not in self.active:
            raise ScenarioError(f"unknown or deprecated ATT&CK for ICS technique {tid}")
        return t

    def resolve_all(self, tids: list[str] | None) -> list[str]:
        return [self.resolve(t) for t in (tids or [])]


# ---------------------------------------------------------------- spec
@dataclass
class Step:
    id: str
    at_s: float
    action: str
    target: str | None
    params: dict[str, Any]
    techniques: list[str]


@dataclass
class Scenario:
    id: str
    title: str
    spec: dict[str, Any]
    steps: list[Step]
    seed: int
    time_scale: float
    duration_s: float
    expected: dict[str, list[dict[str, Any]]]
    path: Path | None = None


def load_spec(path: Path, resolver: TechniqueResolver | None = None) -> Scenario:
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    for k in ("id", "title", "seed", "steps", "expected_detections", "targets"):
        if k not in raw:
            raise ScenarioError(f"{path.name}: missing {k}")
    res = resolver.resolve_all if resolver else (lambda x: list(x or []))
    steps = []
    ids = set()
    for s in raw["steps"]:
        if s["id"] in ids:
            raise ScenarioError(f"{path.name}: duplicate step {s['id']}")
        ids.add(s["id"])
        params = {k: v for k, v in s.items() if k not in ("id", "at_s", "action", "target", "techniques")}
        steps.append(Step(s["id"], float(s.get("at_s", 0)), s["action"], s.get("target"), params,
                          res(s.get("techniques"))))
        if s.get("target") and s["target"] not in raw["targets"]:
            raise ScenarioError(f"{path.name}: step {s['id']} targets unknown role {s['target']}")
    exp = raw["expected_detections"]
    classes = set(canonical_classes())
    for src, items in exp.items():
        for e in items:
            if e.get("step") and e["step"] not in ids:
                raise ScenarioError(f"{path.name}: expectation references unknown step {e['step']}")
            if src == "sentinel":
                if e.get("canonical_class") not in classes | {"novel_attack", "decoy_touch", "integrity"}:
                    raise ScenarioError(f"{path.name}: bad canonical_class {e.get('canonical_class')}")
                if e.get("min_priority") and e["min_priority"] not in PRIORITIES:
                    raise ScenarioError(f"{path.name}: bad priority {e['min_priority']}")
                e["techniques"] = res(e.get("techniques"))
            if "within_s" not in e:
                raise ScenarioError(f"{path.name}: expectation without within_s")
    return Scenario(raw["id"], raw["title"], raw, steps, int(raw["seed"]), float(raw.get("time_scale", 1.0)),
                    float(raw.get("duration_s", max(s.at_s for s in steps) + 120)), exp, path)


def load_all(resolver: TechniqueResolver | None = None, directory: Path = SCEN_DIR) -> dict[str, Scenario]:
    out = {}
    for p in sorted(directory.glob("*.yaml")):
        sc = load_spec(p, resolver)
        out[sc.id] = sc
    return out


# ---------------------------------------------------------------- target resolution on the real fleet
def resolve_targets(sc: Scenario, engine, rng: np.random.Generator) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for role, spec in sc.spec["targets"].items():
        sel = dict(spec.get("select") or {})
        live = spec.get("live", True)
        if "same_site_as" in spec:
            anchor = out.get(spec["same_site_as"]) or []
            if not anchor:
                raise ScenarioError(f"{sc.id}: role {role} depends on unresolved {spec['same_site_as']}")
            a = engine.lookup(anchor[0])
            sel["site_id"] = a["site_id"]
        if "same_area_as" in spec:
            a = engine.lookup(out[spec["same_area_as"]][0])
            sel["sldc_code"] = a["sldc_code"]
        if "from_role_vendor" in spec:
            a = engine.lookup(out[spec["from_role_vendor"]][0])
            sel["vendor"] = a["vendor"]
            sel["exclude_area"] = a["sldc_code"]
        if "device_ids" in spec:
            ids = sorted(spec["device_ids"])
        elif live and not sel.get("vendor") and "exclude_area" not in sel:
            ids = _live_select(engine, sel)
        else:
            ids = _static_select(engine, sel)
        if not ids:
            raise ScenarioError(f"{sc.id}: role {role} resolves to no device ({sel})")
        n = int(spec.get("pick", 1))
        if n < len(ids):
            idx = sorted(rng.choice(len(ids), size=n, replace=False).tolist())
            ids = [ids[i] for i in idx]
        out[role] = ids
    return out


def _live_select(engine, sel: dict[str, Any]) -> list[str]:
    devs = engine.fleet.select(cls=sel.get("class"), sldc_code=sel.get("sldc_code"), region=sel.get("region"),
                               site_type=sel.get("site_type"), min_kv=sel.get("min_kv"),
                               vendor_like=sel.get("vendor_like"), exposed=sel.get("exposed"),
                               creds_changed=sel.get("creds_changed"))
    if "site_id" in sel:
        devs = [d for d in devs if d.site_id == sel["site_id"]]
    if sel.get("site_has_class"):
        sites = {d.site_id for d in engine.fleet.by_class.get(sel["site_has_class"], [])}
        devs = [d for d in devs if d.site_id in sites]
    if sel.get("site_supplies"):
        # substations whose supply edges reach every listed sector (e.g. [health, water]): a real city substation
        need = sorted(set(sel["site_supplies"]))
        rows = engine.lake.rows(
            "SELECT src FROM fleet__topology_edge WHERE kind = 'supply' AND list_contains(?, label) GROUP BY src "
            "HAVING count(DISTINCT label) = ?", [need, len(need)])
        sites = {r["src"] for r in rows}
        devs = [d for d in devs if d.site_id in sites]
    return [d.device_id for d in devs]


def _static_select(engine, sel: dict[str, Any]) -> list[str]:
    where, params = ["TRUE"], []
    cls = sel.get("class")
    if cls:
        cl = [cls] if isinstance(cls, str) else list(cls)
        where.append(f"class IN ({','.join('?' * len(cl))})")
        params += cl
    for col in ("sldc_code", "region", "site_type", "site_id", "vendor", "csaf_product"):
        if sel.get(col):
            where.append(f"{col} = ?")
            params.append(sel[col])
    if sel.get("exclude_area"):
        where.append("coalesce(sldc_code, '') <> ?")
        params.append(sel["exclude_area"])
    for col in ("internet_exposed", "default_creds_changed", "vendor_remote_access"):
        if col in sel:
            where.append(f"{col} = ?")
            params.append(bool(sel[col]))
    if "exposed" in sel:
        where.append("internet_exposed = ?")
        params.append(bool(sel["exposed"]))
    if "creds_changed" in sel:
        where.append("default_creds_changed = ?")
        params.append(bool(sel["creds_changed"]))
    if "live" in sel:
        where.append("live = ?")
        params.append(bool(sel["live"]))
    rows = engine.lake.scoped("fleet__device", ["device_id"], where=" AND ".join(where), params=params,
                              order_by="device_id")
    return [r["device_id"] for r in rows]


# ---------------------------------------------------------------- running
@dataclass
class StepState:
    step: Step
    started: bool = False
    done: bool = False
    remaining: int = 0
    next_t: float = 0.0
    data: dict[str, Any] = field(default_factory=dict)


@dataclass
class ScenarioRun:
    sc: Scenario
    engine: Any
    start_t: float
    targets: dict[str, list[str]]
    rng: np.random.Generator
    states: list[StepState]
    truths: list[dict[str, Any]] = field(default_factory=list)
    status: str = "running"
    log: list[dict[str, Any]] = field(default_factory=list)

    def devices(self, role: str | None) -> list[str]:
        return self.targets.get(role or "", [])

    def truth(self, step: Step, device_id: str | None, canonical_class: str | None, technique: str | None = None,
              **extra) -> tuple:
        exp = [f"{src}:{e.get('canonical_class') or e.get('rule') or e.get('event')}"
               for src, items in self.sc.expected.items() for e in items if e.get("step") == step.id]
        tech = technique or (step.techniques[0] if step.techniques else None)
        d = {"scenario": self.sc.id, "step": step.id, "ts": iso(self.engine.wall()), "device_id": device_id,
             "technique": tech, "canonical_class": canonical_class, "expected": exp}
        self.truths.append(d | {"extra": extra})
        dev = self.engine.lookup(device_id) if device_id else None
        return (f"sim.truth.{self.sc.id}", d | ({"extra": extra} if extra else {}),
                dev["region"] if dev else None, dev["sldc_code"] if dev else None)


class ScenarioManager:
    def __init__(self, engine):
        self.engine = engine
        self.resolver: TechniqueResolver | None = None
        self.specs: dict[str, Scenario] = {}
        self.runs: dict[str, ScenarioRun] = {}
        self.history: list[dict[str, Any]] = []
        self.handlers: dict[str, Callable] = dict(CORE_ACTIONS)
        for p in engine.packs.values():
            self.handlers.update(p.actions())
        self.tamper_undo: list[dict[str, Any]] = []
        self.isolated: Callable[[], set[str]] = lambda: set()
        # Red/Blue/Judge: devices Blue isolated in the digital twin only (never production). Attack steps that need
        # to reach a blocked device are recorded as contained instead of executed.
        self.twin_isolated: set[str] = set()

    def blocked(self) -> set[str]:
        return set(self.isolated()) | self.twin_isolated

    def load(self) -> dict[str, Scenario]:
        if self.resolver is None:
            self.resolver = TechniqueResolver(self.engine.lake)
        self.specs = load_all(self.resolver)
        return self.specs

    def start(self, name: str, seed: int | None = None) -> ScenarioRun:
        if not self.specs:
            self.load()
        sc = self.specs.get(name)
        if sc is None:
            raise ScenarioError(f"unknown scenario {name}")
        if name in self.runs and self.runs[name].status == "running":
            raise ScenarioError(f"{name} already running")
        for s in sc.steps:
            if s.action not in self.handlers:
                raise ScenarioError(f"{name}: action {s.action} has no handler (pack not loaded?)")
        rng = np.random.default_rng([seed if seed is not None else sc.seed])
        targets = resolve_targets(sc, self.engine, rng)
        run = ScenarioRun(sc, self.engine, self.engine.clock.now(), targets, rng,
                          [StepState(s) for s in sorted(sc.steps, key=lambda s: (s.at_s, s.id))])
        self.runs[name] = run
        return run

    def preview(self, name: str) -> dict[str, list[str]]:
        """The targets a start (default seed) would pick, without starting anything (the same rng as start)."""
        if not self.specs:
            self.load()
        sc = self.specs.get(name)
        if sc is None:
            raise ScenarioError(f"unknown scenario {name}")
        return resolve_targets(sc, self.engine, np.random.default_rng([sc.seed]))

    def stop(self, name: str) -> bool:
        run = self.runs.get(name)
        if run is None or run.status != "running":
            return False
        run.status = "stopped"
        self.engine.effects.clear(scenario=name)
        self._finish(run)
        return True

    def _finish(self, run: ScenarioRun) -> None:
        self.history.append({"scenario": run.sc.id, "status": run.status, "start": iso(run.start_t),
                             "truths": len(run.truths), "targets": run.targets})

    def advance(self, t: float, rng: np.random.Generator) -> list[tuple]:
        events: list[tuple] = []
        for name, run in list(self.runs.items()):
            if run.status != "running":
                continue
            el = t - run.start_t
            for st in run.states:
                if st.done or el < st.step.at_s:
                    continue
                h = self.handlers[st.step.action]
                try:
                    events += h(run, st, t, run.rng) or []
                except Exception as e:
                    st.done = True
                    run.log.append({"step": st.step.id, "error": f"{type(e).__name__}: {e}"})
                st.started = True
            if el >= run.sc.duration_s or all(s.done for s in run.states) and el >= run.sc.duration_s:
                run.status = "completed"
                self.engine.effects.clear(scenario=name)
                self._finish(run)
        return events

    def status(self) -> dict[str, Any]:
        out = {}
        for name, run in self.runs.items():
            out[name] = {"status": run.status, "start": iso(run.start_t), "targets": run.targets,
                         "elapsed_s": round(self.engine.clock.now() - run.start_t, 1),
                         "steps": [{"id": s.step.id, "action": s.step.action, "at_s": s.step.at_s, "started": s.started,
                                    "done": s.done} for s in run.states],
                         "truths": len(run.truths), "errors": run.log[-5:]}
        return out

    def state_hash(self) -> str:
        """Hash of everything a scenario can change (reset must restore it exactly)."""
        e = self.engine
        grid = e.services.get("grid")
        state = {"effects": e.effects.describe(), "running": sorted(n for n, r in self.runs.items()
                                                                     if r.status == "running"),
                 "weather_overrides": sorted(grid.overrides) if grid else [], "tamper": self.tamper_undo,
                 "time_scale": e.clock.time_scale}
        return hashlib.sha256(canon_json(state)).hexdigest()

    def reset(self) -> dict[str, Any]:
        for name in list(self.runs):
            if self.runs[name].status == "running":
                self.runs[name].status = "reset"
                self._finish(self.runs[name])
        self.runs.clear()
        n = self.engine.effects.clear()
        grid = self.engine.services.get("grid")
        if grid:
            grid.overrides.clear()
        restored = _undo_tamper(self.tamper_undo)
        self.tamper_undo.clear()
        if self.engine.clock.time_scale != 1.0:
            self.engine.clock.set_scale(1.0)
        return {"effects_cleared": n, "audit_rows_restored": restored, "state_hash": self.state_hash()}


# ---------------------------------------------------------------- action handlers
def _once(st: StepState) -> bool:
    if st.started:
        return False
    st.done = True
    return True


def _rate_loop(st: StepState, t: float, default_count: int = 1) -> int:
    """How many items a rate-limited step emits this tick (count total at rate_per_s, in sim seconds)."""
    p = st.step.params
    if not st.started:
        st.remaining = int(p.get("count", default_count))
        st.next_t = t
    if st.remaining <= 0:
        st.done = True
        return 0
    rate = float(p.get("rate_per_s", 0) or 0)
    if rate <= 0:
        n = st.remaining
    else:
        n = 0
        while st.next_t <= t and n < st.remaining:
            n += 1
            st.next_t += 1.0 / rate
    st.remaining -= n
    if st.remaining <= 0:
        st.done = True
    return n


def act_replay_flows(run: ScenarioRun, st: StepState, t: float, rng) -> list[tuple]:
    ids = run.engine.packs.get("ids_replay")
    p = st.step.params
    n = _rate_loop(st, t, 10)
    devs = run.devices(st.step.target)
    ev = []
    flows = []
    blocked = run.engine.scenarios.blocked() if n else set()
    for i in range(n):
        dev_id = devs[(st.data.setdefault("i", 0)) % len(devs)]
        st.data["i"] += 1
        if dev_id in blocked:   # isolated: the attack cannot reach the device
            ev.append(run.truth(st.step, dev_id, None, None, blocked=True, source_dataset=p["dataset"], label=p["label"]))
            continue
        info = run.engine.lookup(dev_id)
        dev = _Dev(info)
        f = ids.flow(p["dataset"], p["label"], dev, run.engine.wall())
        if p.get("features_override"):
            f["features"].update(p["features_override"])
        flows.append(f)
        tech = st.step.techniques[i % len(st.step.techniques)] if st.step.techniques else None
        ev.append(run.truth(st.step, dev_id, f["truth_label"], tech, source_dataset=p["dataset"], label=p["label"],
                            surface=f["surface"], frame=_frame(f["features"])))
    return run.engine.flow_events(flows) + ev


def _frame(features: dict[str, Any], n: int = 6) -> dict[str, Any]:
    """A few fields of the replayed row (for the attack console): plain JSON values only."""
    out: dict[str, Any] = {}
    for k, v in features.items():
        if k.lower().startswith(("ts", "time", "date")):
            continue
        if v is None or (isinstance(v, float) and v != v):
            continue
        out[k] = v if isinstance(v, (int, float, str, bool)) else str(v)
        if len(out) >= n:
            break
    return out


class _Dev:
    def __init__(self, info: dict[str, Any]):
        self.device_id, self.region, self.sldc_code, self.cls = (info["device_id"], info["region"], info["sldc_code"],
                                                                 info["class"])


def act_sec_event(run: ScenarioRun, st: StepState, t: float, rng) -> list[tuple]:
    p = st.step.params
    n = _rate_loop(st, t, 1)
    devs = run.devices(st.step.target)
    ev = []
    blocked = run.engine.scenarios.blocked() if n else set()
    for _ in range(n):
        dev_id = devs[(st.data.setdefault("i", 0)) % len(devs)]
        st.data["i"] += 1
        if dev_id in blocked:
            ev.append(run.truth(st.step, dev_id, None, blocked=True, kind=p["kind"]))
            continue
        details = dict(p.get("details") or {})
        if p.get("details_from"):
            details.update(_details_from(run, p["details_from"], dev_id))
        ev.append(run.engine.sec_event(dev_id, p["kind"], details))
        ev.append(run.truth(st.step, dev_id, p.get("canonical_class"), kind=p["kind"]))
    return ev


def _details_from(run: ScenarioRun, src: str, dev_id: str) -> dict[str, Any]:
    e = run.engine
    if src == "firmware_hash":
        rows = e.lake.scoped("fleet__device", ["firmware_sha256", "firmware_version", "csaf_product"],
                             where="device_id = ?", params=[dev_id])
        led = rows[0] if rows else {}
        rep = hashlib.sha256(f"implant|{run.sc.seed}|{dev_id}".encode()).hexdigest()
        return {"ledger_sha256": led.get("firmware_sha256"), "reported_sha256": rep,
                "firmware_version": led.get("firmware_version"), "csaf_product": led.get("csaf_product"),
                "signed": False}
    if src == "urlhaus_in":
        if "urlhaus" not in run.__dict__.setdefault("cache", {}):
            run.cache["urlhaus"] = e.lake.rows("SELECT url, host, threat, tags FROM intel__urlhaus_in "
                                               "WHERE url_status = 'online' ORDER BY dateadded DESC LIMIT 50") or \
                e.lake.rows("SELECT url, host, threat, tags FROM intel__urlhaus_in ORDER BY dateadded DESC LIMIT 50")
        rows = run.cache["urlhaus"]
        r = rows[int(run.rng.integers(len(rows)))] if rows else {}
        return {"dst": r.get("host"), "url": r.get("url"), "threat": r.get("threat"), "tags": r.get("tags"),
                "intel_source": "intel/urlhaus_in"}
    if src == "decoy_neighbour":
        return {"src": dev_id}
    return {}


def act_effect(run: ScenarioRun, st: StepState, t: float, rng) -> list[tuple]:
    if not _once(st):
        return []
    p = st.step.params
    ev = []
    blocked = run.engine.scenarios.blocked()
    devs = run.devices(st.step.target)
    spread = float(p.get("spread_s", 0))
    for i, dev_id in enumerate(devs):
        if dev_id in blocked:
            ev.append(run.truth(st.step, dev_id, None, blocked=True, effect=p["kind"]))
            continue
        start = t + float(p.get("lead_s", 0)) + (float(rng.random()) * spread if spread else 0.0)
        dur = p.get("duration_s")
        run.engine.effects.add(Effect(p["kind"], dev_id, dict(p.get("metrics") or {}), start,
                                      None if dur is None else start + float(dur), dict(p.get("cap") or {}),
                                      float(p.get("window_s", 60)), run.sc.id, st.step.id))
        ev.append(run.truth(st.step, dev_id, p.get("canonical_class"), effect=p["kind"],
                            metrics=list((p.get("metrics") or {}).keys()), effective_from=iso(start)))
    return ev


def act_hmac_attack(run: ScenarioRun, st: StepState, t: float, rng) -> list[tuple]:
    """Device-side tampering that ingest must catch: forged signature, stale clock, replayed nonce, seq rollback."""
    p = st.step.params
    n = _rate_loop(st, t, 5)
    e = run.engine
    msgs = []
    ev = []
    for _ in range(n):
        dev_id = run.devices(st.step.target)[0]
        d = e.fleet.by_id.get(dev_id)
        if d is None:
            continue
        mode = p.get("mode", "bad_sig")
        metrics = {"comms_ok": 1.0}
        if mode == "bad_sig":
            from .io import sign_fast
            seq = e.next_seq(dev_id)
            msgs.append((d.topic, sign_fast(rng.bytes(32), dev_id, seq, metrics, e.wall(), e.nonce(dev_id, seq))))
        elif mode == "stale_ts":
            env = e.envelope(d, metrics, ts=e.wall() - 300)
            msgs.append(env)
        elif mode == "replay_nonce":
            env = st.data.get("captured")
            if env is None:
                env = st.data["captured"] = e.envelope(d, metrics)
                msgs.append(env)
            msgs.append(env)
        elif mode == "seq":
            from .io import sign_fast
            key = e.keyring.key(dev_id)
            seq = int(p.get("seq", 1))
            msgs.append((d.topic, sign_fast(key, dev_id, seq, metrics, e.wall(),
                                            e.nonce(dev_id, int(rng.integers(1 << 30))))))
        ev.append(run.truth(st.step, dev_id, None, mode=mode))
    if msgs:
        e.transport.send([m for m in msgs if m])
    return ev


def decoy_address(engine, area: str | None) -> str:
    """Same placement rule as karna_decoy.domain: SLDC decoy n listens on 127.0.10.<n+1> (ref__sldc code order)."""
    if not area:
        return "127.0.0.1"
    codes = [r["code"] for r in engine.lake.public_sql("SELECT code FROM ref__sldc ORDER BY code")]
    return f"127.0.10.{codes.index(area) + 1}" if area in codes else "127.0.0.1"


def honeytoken_for(area: str) -> tuple[str, str] | None:
    """The attacker 'finds' the planted HES config (store/decoy/planted/hes_<AREA>.conf) and reuses it."""
    p = ROOT / "store" / "decoy" / "planted" / f"hes_{area}.conf"
    if not p.exists():
        return None
    kv = dict(line.split("=", 1) for line in p.read_text(encoding="utf-8").splitlines() if "=" in line)
    return kv.get("hes.user", ""), kv.get("hes.password", "")


def act_decoy_touch(run: ScenarioRun, st: StepState, t: float, rng) -> list[tuple]:
    """A real TCP interaction with the decoy service on loopback (the decoy, not the simulator, raises the alert)."""
    if not _once(st):
        return []
    p = st.step.params
    area = p.get("decoy_area") or (run.engine.lookup(run.devices(st.step.target)[0])["sldc_code"]
                                    if st.step.target else None)
    host, port = p.get("host") or decoy_address(run.engine, area), int(p["port"])
    payloads = [b.encode() if isinstance(b, str) else bytes(b) for b in p.get("send", [])]
    payloads += [bytes.fromhex(h) for h in p.get("send_hex", [])]
    if p.get("honeytoken") and area:
        cred = honeytoken_for(area)
        if cred:
            from .mqtt_wire import connect_packet
            payloads.append(connect_packet(f"sim-{run.sc.id}", cred[0], cred[1]))
    result: dict[str, Any] = {}

    def go():
        try:
            with socket.create_connection((host, port), timeout=3) as s:
                s.settimeout(2)
                for b in payloads:
                    s.sendall(b)
                    try:
                        result.setdefault("replies", []).append(len(s.recv(4096)))
                    except OSError:
                        pass
            result["ok"] = True
        except OSError as e:
            result["ok"], result["error"] = False, str(e)
    th = threading.Thread(target=go, daemon=True)
    th.start()
    st.data["result"] = result
    st.data["thread"] = th
    return [run.truth(st.step, None, "decoy_touch", protocol=p.get("protocol"), host=host, port=port, area=area)]


def act_attacker_campaign(run: ScenarioRun, st: StepState, t: float, rng) -> list[tuple]:
    """D10: one attacker trajectory on the foothold's control-area graph; each hop emitted at its round time as a
    replayed X-IIoTID / IEC-104 flow on the destination plus ground truth (technique, hop, p)."""
    from . import attacker as A
    p = st.step.params
    e = run.engine
    if not st.started:
        foothold = run.devices(st.step.target)[0]
        area = e.lookup(foothold)["sldc_code"]
        cache = e.services.setdefault("attack_graphs", {})
        if area not in cache:
            rates = e.services.get("killchain") or A.KillChainRates.from_lake(e.lake)
            e.services["killchain"] = rates
            cache.clear()   # one area graph in memory at a time (RAM budget)
            cache[area] = A.load_graph(e.lake, area, rates=rates, techniques=e.services.get("techniques"))
            e.services["techniques"] = cache[area].techniques
        g = cache[area]
        iso_set = run.engine.scenarios.isolated()
        tr = A.simulate(g, foothold, rng, rounds=int(p.get("rounds", 8)), isolated=iso_set)
        st.data["hops"] = tr.hops[: int(p.get("max_hops", 40))]
        st.data["i"] = 0
        st.data["t0"] = t
        st.data["foothold"] = foothold
    hops = st.data["hops"]
    round_s = float(p.get("round_s", 30))
    ids = e.packs.get("ids_replay")
    flows, ev = [], []
    while st.data["i"] < len(hops) and st.data["t0"] + hops[st.data["i"]].round * round_s <= t:
        h = hops[st.data["i"]]
        st.data["i"] += 1
        info = e.lookup(h.dst)
        if info is None:
            continue
        ds, label = _hop_replay(h.kind, info["class"])
        f = ids.flow(ds, label, _Dev(info), e.wall())
        flows.append(f)
        ev.append(run.truth(st.step, h.dst, canonical(ds, label), h.technique, hop_from=h.src, edge=h.kind,
                            round=h.round, p=round(h.p, 4), source_dataset=ds))
    if st.data["i"] >= len(hops):
        st.done = True
    return e.flow_events(flows) + ev


def _hop_replay(kind: str, cls: str) -> tuple[str, str]:
    if cls in ("rtu", "ems_scada") and kind == "control":
        return "ml/ics_iec104/iec104_cic_15s", "injection_command"
    return {"exposure": ("ml/iot_xiiotid/x_iiotid", "brute_force"),
            "remote_access": ("ml/iot_xiiotid/x_iiotid", "brute_force"),
            "network": ("ml/iot_xiiotid/x_iiotid", "malware_backdoor_c2"),
            "control": ("ml/iot_xiiotid/x_iiotid", "protocol_abuse")}[kind]


def act_grid_trip(run: ScenarioRun, st: StepState, t: float, rng) -> list[tuple]:
    """Breaker trips at the target devices' substations. `cause: natural` replays the timing and size of a real
    NLDC grid event (ops__grid_events) in the target's region; `cause: cyber` is an injected trip (truth for CP-2)."""
    if not _once(st):
        return []
    p = st.step.params
    e = run.engine
    devs = run.devices(st.step.target)
    info = e.lookup(devs[0])
    if p.get("unless_isolated"):
        # the operator isolated the controlling device in time: the attacker's command never reaches the breakers
        guard = run.devices(p["unless_isolated"])
        if any(g in run.engine.scenarios.blocked() for g in guard):
            return [run.truth(st.step, devs[0], None, outcome="averted_by_isolation", breakers=len(devs),
                              substation=info.get("site_id"))]
    tmpl = None
    if p.get("cause") == "natural":
        rows = e.lake.rows("SELECT event_id, category, start_ts, restore_ts, elements_tripped, load_loss_mw, "
                           "gen_loss_mw, details FROM ops__grid_events WHERE region = ? AND category LIKE ? AND "
                           "load_loss_mw > 0 ORDER BY start_ts DESC LIMIT 25", [info["region"], p.get("category", "GD-1")])
        tmpl = rows[int(rng.integers(len(rows)))] if rows else None
    dur = float(p.get("duration_s", 600))
    if tmpl and tmpl.get("restore_ts") and tmpl.get("start_ts"):
        dur = min(dur, max(60.0, (tmpl["restore_ts"] - tmpl["start_ts"]).total_seconds() / max(1, p.get("compress", 10))))
    ev = []
    for i, dev_id in enumerate(devs):
        start = t + i * float(p.get("stagger_s", 0.2))
        e.effects.add(Effect("set", dev_id, dict(p.get("metrics") or {"breaker_open": 1.0, "current_a": 0.0, "load_pct": 0.0}), start,
                             start + dur, scenario=run.sc.id, step=st.step.id))
    ev.append(run.truth(st.step, devs[0], p.get("canonical_class"), cause=p.get("cause", "cyber"),
                        breakers=len(devs), substation=info.get("site_id"),
                        template_event=tmpl["event_id"] if tmpl else None,
                        template_load_loss_mw=tmpl["load_loss_mw"] if tmpl else None, duration_s=dur))
    return ev


def act_plant_trip(run: ScenarioRun, st: StepState, t: float, rng) -> list[tuple]:
    """D12: the largest real plant in the target area trips; PMUs/RTUs in the region see the frequency dip
    (Δf = −MW / FRC, FRC 12 GW/Hz — CERC reports ~10–15 GW/Hz for the Indian grid)."""
    if not _once(st):
        return []
    e = run.engine
    info = e.lookup(run.devices(st.step.target)[0])
    rows = e.lake.scoped("grid__plants", ["id", "name", "fuel", "capacity_mw", "region", "sldc_code"],
                         where="sldc_code = ? AND capacity_mw IS NOT NULL", params=[info["sldc_code"]],
                         order_by="capacity_mw DESC")
    plant = rows[0] if rows else {"id": None, "name": None, "capacity_mw": 1000.0}
    mw = float(plant["capacity_mw"] or 1000.0) * float(st.step.params.get("loss_share", 0.6))
    df = -mw / 12000.0
    devs = e.fleet.select(cls=["pmu", "rtu"], region=info["region"])
    for d in devs:
        e.effects.add(Effect("offset", d.device_id, {"hz": df}, t, t + float(st.step.params.get("duration_s", 120)),
                             scenario=run.sc.id, step=st.step.id))
    return [run.truth(st.step, run.devices(st.step.target)[0], None, plant_id=plant["id"], plant=plant["name"],
                      fuel=plant.get("fuel"), mw_lost=round(mw, 1), df_hz=round(df, 3), devices=len(devs))]


def act_weather(run: ScenarioRun, st: StepState, t: float, rng) -> list[tuple]:
    """D12: the target area's weather switches to its real hottest hour on record (weather__hourly)."""
    if not _once(st):
        return []
    e = run.engine
    grid = e.services["grid"]
    code = e.lookup(run.devices(st.step.target)[0])["sldc_code"]
    hot = grid.hottest_hour(code)
    w = grid.weather_at(hot["t"], code) if hot else None
    if w:
        grid.overrides[code] = w
    return [run.truth(st.step, None, None, area=code, temp_c=w and w["temp_c"], anchor_ts=hot and iso(hot["t"]))]


def act_audit_tamper(run: ScenarioRun, st: StepState, t: float, rng) -> list[tuple]:
    """D4 insider: a DB superuser rewrites who acknowledged an alert (drops the append-only trigger, updates the
    row, restores the trigger). The hash chain and the ledger anchor must expose the exact row. Reset undoes it."""
    if not _once(st):
        return []
    con = sqlite3.connect(get_settings().oltp_db, timeout=10, isolation_level=None)
    con.row_factory = sqlite3.Row
    try:
        row = con.execute("SELECT seq, actor, action FROM audit_log WHERE action LIKE ? ORDER BY seq DESC LIMIT 1",
                          [st.step.params.get("action_like", "%ack%")]).fetchone() or \
            con.execute("SELECT seq, actor, action FROM audit_log ORDER BY seq DESC LIMIT 1").fetchone()
        if row is None:
            return [run.truth(st.step, None, "integrity", note="audit log empty")]
        new_actor = st.step.params.get("new_actor", "insider.rewrite")
        _rewrite(con, row["seq"], new_actor)
        run.engine.scenarios.tamper_undo.append({"seq": row["seq"], "actor": row["actor"]})
        return [run.truth(st.step, None, "integrity", audit_seq=row["seq"], action=row["action"],
                          original_actor=row["actor"], new_actor=new_actor)]
    finally:
        con.close()


def _rewrite(con: sqlite3.Connection, seq: int, actor: str) -> None:
    trig = con.execute("SELECT sql FROM sqlite_master WHERE type='trigger' AND name='audit_log_no_update'").fetchone()
    con.execute("BEGIN IMMEDIATE")
    try:
        con.execute("DROP TRIGGER IF EXISTS audit_log_no_update")
        con.execute("UPDATE audit_log SET actor = ? WHERE seq = ?", [actor, seq])
        if trig:
            con.execute(trig[0])
        con.execute("COMMIT")
    except Exception:
        con.execute("ROLLBACK")
        raise


def _undo_tamper(undo: list[dict[str, Any]]) -> int:
    if not undo:
        return 0
    con = sqlite3.connect(get_settings().oltp_db, timeout=10, isolation_level=None)
    try:
        for u in reversed(undo):
            _rewrite(con, u["seq"], u["actor"])
    finally:
        con.close()
    return len(undo)


def act_kev_advisory(run: ScenarioRun, st: StepState, t: float, rng) -> list[tuple]:
    """D9: a real KEV entry that affects the fleet (fleet__device_vulnerability) arrives as a new advisory."""
    if not _once(st):
        return []
    e = run.engine
    kev = e.lake.rows("SELECT cve, vendor_project, product, vulnerability_name, date_added FROM cyber__kev "
                      "ORDER BY date_added DESC")
    cves = [k["cve"] for k in kev]
    best, best_n = None, 0
    for i in range(0, len(cves), 400):
        chunk = cves[i:i + 400]
        for r in e.lake.reader.sql_scoped("fleet__device_vulnerability", e.lake.reader and
                                          __import__("karna_sim.lake", fromlist=["NATIONAL"]).NATIONAL,
                                          "cve, count(DISTINCT device_id) AS n", chunk,
                                          tail=f"AND cve IN ({','.join('?' * len(chunk))}) GROUP BY cve"):
            if r["n"] > best_n:
                best, best_n = r["cve"], r["n"]
    e.lake.read_views.add("fleet__device_vulnerability")
    k = next((k for k in kev if k["cve"] == best), kev[0] if kev else {})
    data = {"kind": "kev_added", "cve": k.get("cve"), "vendor": k.get("vendor_project"), "product": k.get("product"),
            "name": k.get("vulnerability_name"), "date_added": str(k.get("date_added")), "affected_devices": best_n,
            "source": "cyber/kev (replayed arrival)", "ts": iso(e.wall())}
    return [("intel.ioc.kev", data, None, None),
            run.truth(st.step, None, None, cve=k.get("cve"), affected_devices=best_n)]


def act_wait_or_fail(run: ScenarioRun, st: StepState, t: float, rng) -> list[tuple]:
    """D11 countdown: unless the operator has isolated (quarantined in ingest) the foothold, the protected asset
    fails at this step (breaker opens, transformer trips)."""
    if not _once(st):
        return []
    p = st.step.params
    foothold = run.devices(p["unless_isolated"])
    if any(f in run.engine.scenarios.isolated() for f in foothold):
        run.engine.effects.clear(scenario=run.sc.id)
        return [run.truth(st.step, foothold[0], None, outcome="averted_by_isolation")]
    for dev_id in run.devices(st.step.target):
        run.engine.effects.add(Effect("set", dev_id, dict(p.get("metrics") or {"breaker_open": 1.0}), t, None,
                                      scenario=run.sc.id, step=st.step.id))
    return [run.truth(st.step, run.devices(st.step.target)[0], None, outcome="asset_failed")]


CORE_ACTIONS: dict[str, Callable] = {
    "replay_flows": act_replay_flows, "sec_event": act_sec_event, "effect": act_effect,
    "hmac_attack": act_hmac_attack, "decoy_touch": act_decoy_touch, "attacker_campaign": act_attacker_campaign,
    "grid_trip": act_grid_trip, "plant_trip": act_plant_trip, "weather": act_weather,
    "audit_tamper": act_audit_tamper, "kev_advisory": act_kev_advisory, "fail_unless_isolated": act_wait_or_fail,
}


def describe(sc: Scenario) -> dict[str, Any]:
    return {"id": sc.id, "title": sc.title, "attacks": sc.spec.get("attacks", []), "seed": sc.seed,
            "time_scale": sc.time_scale, "duration_s": sc.duration_s, "steps": [s.id for s in sc.steps],
            "expected_detections": sc.expected, "proactive": sc.spec.get("proactive"),
            "story": sc.spec.get("story")}


_ = json
