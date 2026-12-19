"""`attacker_sim`: Monte-Carlo attacker over the real topology + synthetic fleet, the noisy-OR
baseline and the breach-response environment (M32).

Graph: one control area's devices (`fleet__device`) and its cyber edges (`fleet__topology_edge` kinds network,
control, remote_access, exposure). Impact weights come from criticality and the essential sites the device's
substation supplies (`supply` edges → `grid__essential_sites`), and from the substation's real lines
(`grid__lines` degree).

Attacker model, per round (repeated attempts):
- every compromised node tries each cyber edge; base success per edge kind comes from **X-IIoTID kill-chain stage
  transitions** (`label_stage` order: P(progress | weaponization) for initial access, | exploitation for lateral,
  | lateral_movement for control/C2), measured from the real capture
- harder pivots into hardened devices: × (1 − hardening), hardening from credentials, insecure protocols, signed
  firmware, patch lag, logging, IEC 62443 certification
- credential reuse: ×1.8 when a compromised device at the same site has the same vendor
- IT→OT friction: ×0.35 when crossing from Purdue ≥ 3 to Purdue < 3
- eviction: compromised nodes are evicted with p 0.02 (0.08 with logging, ×3 under enhanced monitoring)
- each hop records an ATT&CK for ICS technique that **targets** the destination's asset type (STIX `targets`
  relationships, `cyber__attack_ics_relationship` + `cyber__attack_ics_asset`)

The same `Graph` / `simulate` code path drives scenario D10, the M31 ground-truth export and the M32 environment.
"""
from __future__ import annotations

import math
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any

import numpy as np

from .lake import NATIONAL, SimLake

CYBER_KINDS = ("network", "control", "remote_access", "exposure")
STAGES = ["reconnaissance", "weaponization", "exploitation", "lateral_movement", "command_and_control",
          "exfiltration", "tampering", "ransomware", "dos"]
# fleet class -> ATT&CK for ICS asset id (cyber__attack_ics_asset)
CLASS_ASSET = {"rtu": "A0004", "ied": "A0005", "pmu": "A0005", "hmi": "A0002", "historian": "A0006",
               "ems_scada": "A0007", "jump_host": "A0012", "vendor_vpn": "A0011", "water_plc": "A0003",
               "water_rtu": "A0004", "transformer_monitor": "A0013", "dt_meter": "A0013", "feeder_meter_agg": "A0013",
               "tower_iot": "A0013", "cloud_workload": "A0008", "ami_hes": "A0008", "iccc_server": "A0008",
               "telecom_controller": "A0014", "cctv_nvr": "A0009", "streetlight_ccms": "A0009",
               "iomt_gateway": "A0009", "transport_scada": "A0007"}
NODE_COLS = ["device_id", "class", "site_id", "vendor", "purdue_level", "criticality", "default_creds_changed",
             "insecure_protocol_count", "firmware_signed", "patch_lag_days", "logging_capable", "iec62443_certified",
             "internet_exposed", "vendor_remote_access", "region", "sldc_code"]


@dataclass
class KillChainRates:
    initial: float
    lateral: float
    control: float
    transitions: dict[str, dict[str, float]]
    source: str = "ml/iot_xiiotid/x_iiotid label_stage transitions"

    @classmethod
    def from_lake(cls, lake: SimLake) -> "KillChainRates":
        counts: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
        prev = None
        for batch in lake.batches("SELECT label_stage FROM ml__iot_xiiotid__x_iiotid WHERE label_stage <> 'normal' "
                                  "ORDER BY ts", size=20_000):
            for r in batch:
                s = r["label_stage"]
                if prev is not None:
                    counts[prev][s] += 1
                prev = s
        trans = {a: {b: n / sum(row.values()) for b, n in row.items()} for a, row in counts.items()}

        def progress(stage: str) -> float:
            row = counts.get(stage, {})
            tot = sum(row.values())
            if not tot:
                return 0.1
            i = STAGES.index(stage)
            moves = {b: n for b, n in row.items() if b != stage}      # self-loops = repeated attempts
            fwd = sum(n for b, n in moves.items() if b in STAGES and STAGES.index(b) > i)
            return max(0.05, min(0.9, fwd / max(1, sum(moves.values()))))

        return cls(progress("weaponization"), progress("exploitation"), progress("lateral_movement"), trans)


@dataclass
class Node:
    id: str
    cls: str
    site: str | None
    vendor: str | None
    purdue: float
    crit: int
    hardening: float
    exposed: bool
    remote: bool
    logging: bool
    impact: float = 1.0
    region: str | None = None
    sldc_code: str | None = None


@dataclass
class Graph:
    nodes: dict[str, Node]
    adj: dict[str, list[tuple[str, str, float]]]          # src -> [(dst, kind, direction factor)]
    techniques: dict[str, list[str]]                       # asset id -> technique ids
    rates: KillChainRates
    area: str | None = None

    def edge_p(self, u: str, v: str, kind: str, factor: float, compromised: set[str],
               monitored: set[str] | None = None) -> float:
        nv = self.nodes.get(v)
        if nv is None:
            return 0.0
        base = {"exposure": self.rates.initial, "remote_access": self.rates.initial,
                "network": self.rates.lateral, "control": self.rates.control}[kind]
        p = base * factor * (1 - nv.hardening)
        nu = self.nodes.get(u)
        if nu is not None and nu.purdue >= 3 and nv.purdue < 3:
            p *= 0.35
        if nv.site and nv.vendor and any(
                (n := self.nodes.get(c)) is not None and n.site == nv.site and n.vendor == nv.vendor and c != v
                for c in compromised):
            p *= 1.8
        return min(0.95, p)

    def technique_for(self, v: str, rng: np.random.Generator) -> str | None:
        n = self.nodes.get(v)
        ts = self.techniques.get(CLASS_ASSET.get(n.cls, ""), []) if n else []
        return ts[int(rng.integers(len(ts)))] if ts else None


def hardening(r: dict[str, Any]) -> float:
    h = 0.0
    h += 0.15 if r.get("default_creds_changed") else 0.0
    h += 0.15 if not (r.get("insecure_protocol_count") or 0) else 0.0
    h += 0.10 if r.get("firmware_signed") else 0.0
    h += 0.10 if (r.get("patch_lag_days") or 999) < 180 else 0.0
    h += 0.05 if r.get("logging_capable") else 0.0
    h += 0.10 if r.get("iec62443_certified") else 0.0
    return min(0.8, h)


def technique_map(lake: SimLake) -> dict[str, list[str]]:
    """ATT&CK asset id -> active technique ids that target it (STIX `targets` relationships)."""
    assets = {r["stix_id"]: r["asset_id"] for r in lake.rows("SELECT stix_id, asset_id FROM cyber__attack_ics_asset")}
    out: dict[str, list[str]] = defaultdict(list)
    for r in lake.rows("SELECT src_id, dst_stix_id FROM cyber__attack_ics_relationship WHERE relationship_type = "
                       "'targets' AND src_status = 'active' AND status = 'active' ORDER BY src_id"):
        a = assets.get(r["dst_stix_id"])
        if a and r["src_id"] not in out[a]:
            out[a].append(r["src_id"])
    return dict(out)


def load_graph(lake: SimLake, area: str, rates: KillChainRates | None = None,
               techniques: dict[str, list[str]] | None = None) -> Graph:
    rows = lake.scoped("fleet__device", NODE_COLS, where="sldc_code = ?", params=[area], order_by="device_id")
    edges = lake.scoped("fleet__topology_edge", ["kind", "src", "dst"],
                        where=f"sldc_code = ? AND kind IN ({','.join('?' * len(CYBER_KINDS))})",
                        params=[area, *CYBER_KINDS], order_by="edge_id")
    # control-centre devices outside the area that its edges reach (RLDC/NLDC EMS, jump hosts)
    ids = {r["device_id"] for r in rows}
    extra = sorted({e[k] for e in edges for k in ("src", "dst")} - ids - {"INTERNET"})
    for i in range(0, len(extra), 500):
        chunk = extra[i:i + 500]
        rows += lake.scoped("fleet__device", NODE_COLS, where=f"device_id IN ({','.join('?' * len(chunk))})",
                            params=chunk)
    supply = {r["src"]: r["n"] for r in lake.reader.sql_scoped(
        "fleet__topology_edge", NATIONAL, "src, count(*) AS n", [area], tail="AND kind = 'supply' AND sldc_code = ? "
        "GROUP BY src")}
    lake.read_views.add("fleet__topology_edge")
    degree = {r["sid"]: r["n"] for r in lake.reader.sql_scoped(
        "grid__lines", NATIONAL, "from_substation_id AS sid, count(*) AS n", [area],
        tail="AND sldc_code = ? AND from_substation_id IS NOT NULL GROUP BY from_substation_id")}
    lake.read_views.add("grid__lines")
    nodes: dict[str, Node] = {"INTERNET": Node("INTERNET", "internet", None, None, 5.0, 0, 0.0, True, False, False, 0.0)}
    for r in rows:
        site = r["site_id"]
        imp = float(r["criticality"] or 1) * (1 + 0.1 * supply.get(site, 0) + 0.05 * degree.get(site, 0))
        nodes[r["device_id"]] = Node(r["device_id"], r["class"], site, r["vendor"], float(r["purdue_level"] or 1),
                                     int(r["criticality"] or 1), hardening(r), bool(r["internet_exposed"]),
                                     bool(r["vendor_remote_access"]), bool(r["logging_capable"]), imp,
                                     r["region"], r["sldc_code"])
    adj: dict[str, list[tuple[str, str, float]]] = defaultdict(list)
    for e in edges:
        k = e["kind"]
        adj[e["src"]].append((e["dst"], k, 1.0))
        rev = {"network": 1.0, "control": 0.6, "remote_access": 0.3, "exposure": 0.0}[k]
        if rev:
            adj[e["dst"]].append((e["src"], k, rev))
    return Graph(nodes, dict(adj), techniques if techniques is not None else technique_map(lake),
                 rates or KillChainRates.from_lake(lake), area)


@dataclass
class Hop:
    round: int
    src: str
    dst: str
    kind: str
    technique: str | None
    p: float


@dataclass
class Trajectory:
    foothold: str
    hops: list[Hop] = field(default_factory=list)
    compromised_at: dict[str, int] = field(default_factory=dict)
    evicted: list[tuple[int, str]] = field(default_factory=list)


def simulate(g: Graph, foothold: str, rng: np.random.Generator, rounds: int = 12, monitored: set[str] | None = None,
             isolated: set[str] | None = None) -> Trajectory:
    tr = Trajectory(foothold)
    comp = {foothold}
    tr.compromised_at[foothold] = 0
    monitored, isolated = monitored or set(), isolated or set()
    for rd in range(1, rounds + 1):
        new: list[Hop] = []
        for u in sorted(comp):
            for v, kind, fac in g.adj.get(u, []):
                if v in comp or v in isolated or v == "INTERNET":
                    continue
                p = g.edge_p(u, v, kind, fac, comp, monitored)
                if p and rng.random() < p:
                    new.append(Hop(rd, u, v, kind, g.technique_for(v, rng), p))
        for h in new:
            if h.dst not in comp:
                comp.add(h.dst)
                tr.compromised_at[h.dst] = rd
                tr.hops.append(h)
        for u in sorted(comp - {foothold}):
            n = g.nodes.get(u)
            pe = (0.08 if n and n.logging else 0.02) * (3 if u in monitored else 1)
            if rng.random() < pe:
                comp.discard(u)
                tr.evicted.append((rd, u))
    return tr


def monte_carlo(g: Graph, foothold: str, runs: int, seed: int, rounds: int = 12) -> dict[str, dict[str, float]]:
    rng = np.random.default_rng(seed)
    hit: dict[str, int] = defaultdict(int)
    first: dict[str, list[int]] = defaultdict(list)
    for _ in range(runs):
        tr = simulate(g, foothold, rng, rounds)
        for v, rd in tr.compromised_at.items():
            hit[v] += 1
            first[v].append(rd)
    return {v: {"p": hit[v] / runs, "first_round": float(np.mean(first[v]))} for v in hit}


def noisy_or(g: Graph, foothold: str, iters: int = 12) -> dict[str, float]:
    """15 A2: L_inh(v) = 1 − Π(1 − p_edge × L_eff(u)); L_eff = 1 − (1 − L_own)(1 − L_inh), from the foothold."""
    L = {foothold: 1.0}
    for _ in range(iters):
        acc: dict[str, float] = defaultdict(lambda: 1.0)
        for u, lu in L.items():
            if lu <= 1e-4:
                continue
            for v, kind, fac in g.adj.get(u, []):
                if v == "INTERNET":
                    continue
                p = g.edge_p(u, v, kind, fac, {u})
                acc[v] *= 1 - p * lu
        newL = dict(L)
        for v, prod in acc.items():
            if v == foothold:
                continue
            n = g.nodes.get(v)
            own = g.rates.initial * 0.1 if n and (n.exposed or n.remote) else 0.0
            newL[v] = 1 - (1 - own) * prod
        L = newL
    return L


# ---------------------------------------------------------------- M32 breach-response environment
@dataclass
class BreachEnv:
    """Partial-visibility breach: each round the defender sees detected compromised nodes and may isolate some;
    then the attacker moves. Loss per round = Σ impact of compromised nodes + isolation cost (criticality-based
    downtime). Network isolation only: Karna never actuates grid equipment."""
    g: Graph
    foothold: str
    rng: np.random.Generator
    rounds: int = 10
    detect_p: float = 0.35
    comp: set[str] = field(default_factory=set)
    observed: set[str] = field(default_factory=set)
    isolated: set[str] = field(default_factory=set)
    rd: int = 0

    def reset(self) -> dict[str, Any]:
        self.comp, self.observed, self.isolated, self.rd = {self.foothold}, set(), set(), 0
        self._detect()
        return self.state()

    def _detect(self) -> None:
        for u in self.comp:
            n = self.g.nodes.get(u)
            p = self.detect_p + (0.3 if n and n.logging else 0.0)
            if u not in self.observed and self.rng.random() < p:
                self.observed.add(u)

    def isolation_cost(self, v: str) -> float:
        n = self.g.nodes.get(v)
        return 0.5 * (n.crit if n else 1)

    def candidates(self) -> list[str]:
        """Observed compromised nodes and their cyber neighbours (what a defender can act on)."""
        c = set(self.observed)
        for u in self.observed:
            c.update(v for v, _k, _f in self.g.adj.get(u, []) if v != "INTERNET")
        return sorted(c - self.isolated)

    def step(self, isolate: list[str]) -> tuple[dict[str, Any], float, bool]:
        cost = 0.0
        for v in isolate:
            if v not in self.isolated:
                self.isolated.add(v)
                cost += self.isolation_cost(v)
                self.comp.discard(v)
        tr_rng = self.rng
        new = set()
        for u in sorted(self.comp):
            for v, kind, fac in self.g.adj.get(u, []):
                if v in self.comp or v in self.isolated or v == "INTERNET":
                    continue
                if tr_rng.random() < self.g.edge_p(u, v, kind, fac, self.comp):
                    new.add(v)
        self.comp |= new
        self._detect()
        self.rd += 1
        loss = sum(self.g.nodes[v].impact for v in self.comp if v in self.g.nodes) + cost
        return self.state(), loss, self.rd >= self.rounds

    def state(self) -> dict[str, Any]:
        return {"round": self.rd, "compromised": len(self.comp), "observed": len(self.observed),
                "isolated": len(self.isolated)}


def policy_none(env: BreachEnv) -> list[str]:
    return []


def policy_quarantine(env: BreachEnv) -> list[str]:
    """Playbook: isolate every observed compromised node."""
    return sorted(env.observed & env.comp - env.isolated)


def policy_greedy(env: BreachEnv, budget: int = 3) -> list[str]:
    """Greedy risk-per-cost: expected impact the node can reach next round ÷ isolation cost."""
    scored = []
    for v in env.candidates():
        reach = sum(env.g.edge_p(v, w, k, f, env.comp) * env.g.nodes[w].impact
                    for w, k, f in env.g.adj.get(v, []) if w in env.g.nodes and w not in env.comp)
        own = env.g.nodes[v].impact if v in env.comp and v in env.g.nodes else 0.0
        scored.append(((reach + own) / max(0.1, env.isolation_cost(v)), v))
    scored.sort(reverse=True)
    return [v for s, v in scored[:budget] if s > 0]


POLICIES = {"none": policy_none, "quarantine": policy_quarantine, "greedy": policy_greedy}


def footholds(g: Graph, k: int = 5) -> list[str]:
    """Realistic initial-access points: internet-exposed devices and vendor VPN concentrators, by id order."""
    fs = sorted(v for v, n in g.nodes.items() if v != "INTERNET" and (n.exposed or n.cls == "vendor_vpn"))
    return fs[:k] if fs else sorted(v for v in g.nodes if v != "INTERNET")[:k]


def entropy_bits(p: float) -> float:
    return 0.0 if p <= 0 or p >= 1 else -(p * math.log2(p) + (1 - p) * math.log2(1 - p))
