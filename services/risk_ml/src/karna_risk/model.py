"""Risk model (05 risk formula; 15 A1–A4): likelihood (noisy-OR evidence, or M17 when loaded), noisy-OR spread
over the attack graph, impact (criticality, MW, consumers, essential sites with backup hours, N-1), chokepoints,
score = 100 × L × I × (1 + 0.25 × chokepoint), explanations, what-if (5 fix types), recommendations, attack paths
and blast radius. Vectorised with NumPy/SciPy over the full fleet (206k devices)."""
from __future__ import annotations

import math
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any, Iterable

import networkx as nx
import numpy as np
import scipy.sparse as sp

from karna_common.settings import load_toml

FIXES = ("patch", "segment", "rotate_creds", "monitor", "isolate")
CROWN = set(load_toml("risk")["paths"]["crown_jewel_classes"])
SOURCES = {"INTERNET"}


@dataclass
class Fleet:
    ids: list[str]
    idx: dict[str, int]
    cls: np.ndarray
    crit: np.ndarray
    region: np.ndarray
    sldc: np.ndarray
    site: np.ndarray
    exposed: np.ndarray
    kev: np.ndarray
    epss: np.ndarray
    cves: np.ndarray
    default_creds: np.ndarray
    insecure: np.ndarray
    remote: np.ndarray
    eol: np.ndarray
    logging: np.ndarray
    impact_inputs: dict[str, np.ndarray] = field(default_factory=dict)


@dataclass
class Graph:
    src: np.ndarray            # edge arrays (device index or -1 for INTERNET / external)
    dst: np.ndarray
    p: np.ndarray
    kind: np.ndarray
    vpn_src: np.ndarray        # vendor VPN device index for remote_access edges


class RiskModel:
    def __init__(self, fleet: Fleet, graph: Graph, cfg: dict[str, Any] | None = None):
        self.f, self.g = fleet, graph
        self.cfg = cfg or load_toml("risk")
        self.n = len(fleet.ids)
        self.overrides: dict[str, set[str]] = defaultdict(set)   # device -> applied fixes
        self.live_evidence = np.zeros(self.n)                      # sentinel alerts (max confidence)
        self.m17 = None                                            # optional calibrated model
        self._impact = self._compute_impact()
        self.chokepoint = np.zeros(self.n)
        self.recompute()

    # ---------------- likelihood ----------------
    def own_likelihood(self, fixes: dict[int, set[str]] | None = None) -> tuple[np.ndarray, dict[str, np.ndarray]]:
        c, f = self.cfg["likelihood"], self.f
        fixes = fixes or {}
        exposed, kev, cves = f.exposed.astype(float), f.kev.astype(float), f.cves.astype(float)
        default, insecure, remote = f.default_creds.astype(float), f.insecure.astype(float), f.remote.astype(float)
        monitor = np.zeros(self.n)
        for d, fx in list(self.overrides_idx().items()) + list(fixes.items()):
            if "patch" in fx:
                kev[d], cves[d] = 0, 0
            if "rotate_creds" in fx:
                default[d] = 0
            if "segment" in fx or "isolate" in fx:
                exposed[d], remote[d] = 0, 0
            if "monitor" in fx:
                monitor[d] = 1
        parts = {
            "internet_exposed": c["internet_exposed"] * exposed,
            "kev_cve": c["kev_cve"] * kev,
            "cves": 1 - (1 - c["per_cve"]) ** np.minimum(cves, c["max_cves"]),
            "epss": np.where(cves > 0, f.epss, 0.0),
            "default_creds": c["default_creds"] * default,
            "insecure_protocols": 1 - (1 - c["insecure_protocol"]) ** insecure,
            "vendor_remote_access": c["vendor_remote_access"] * remote,
            "eol": c["eol"] * f.eol,
            "no_logging": c["no_logging"] * (1 - f.logging),
            "live_alerts": c["live_alert_weight"] * self.live_evidence,
        }
        L = 1 - np.prod([1 - v for v in parts.values()], axis=0)
        if self.m17 is not None:
            try:
                L = np.clip(self.m17(self, L), 0, 1)
            except Exception:
                pass
        L = L * (1 - 0.15 * monitor)   # enhanced monitoring shortens dwell time
        return L, parts

    def overrides_idx(self) -> dict[int, set[str]]:
        return {self.f.idx[d]: fx for d, fx in self.overrides.items() if d in self.f.idx}

    def edge_p(self, fixes: dict[int, set[str]] | None = None) -> np.ndarray:
        p = self.g.p.copy()
        allfx = {**self.overrides_idx(), **(fixes or {})}
        for d, fx in allfx.items():
            touching = (self.g.dst == d) | (self.g.src == d)
            if "isolate" in fx:
                p[touching] = 0.0
            elif "segment" in fx:
                p[(self.g.dst == d) & np.isin(self.g.kind, ["exposure", "remote_access"])] = 0.0
                p[touching] *= 0.5
        return p

    def spread(self, L_own: np.ndarray, p_edge: np.ndarray) -> np.ndarray:
        """L_inherited(v) = 1 − Π_u (1 − p(u→v) × L(u)); iterate a few rounds."""
        g = self.g
        internal = (g.src >= 0) & (g.dst >= 0) & (p_edge > 0)
        s, d, p = g.src[internal], g.dst[internal], p_edge[internal]
        L = L_own.copy()
        for _ in range(int(self.cfg["likelihood"]["spread_rounds"])):
            # log(1 - p*L_u) summed into v
            contrib = np.log1p(-np.clip(p * L[s], 0, 0.999999))
            acc = np.bincount(d, weights=contrib, minlength=self.n)
            inherited = 1 - np.exp(acc)
            L = 1 - (1 - L_own) * (1 - inherited)
        return L

    # ---------------- impact ----------------
    def _compute_impact(self) -> np.ndarray:
        c, ii = self.cfg["impact"], self.f.impact_inputs
        mw = ii.get("mw", np.zeros(self.n))
        cons = ii.get("consumers", np.zeros(self.n))
        ess = ii.get("essential", np.zeros(self.n))
        n1 = ii.get("n1", np.zeros(self.n))
        norm = lambda x: np.log1p(x) / np.log1p(x.max()) if x.max() > 0 else x  # noqa: E731
        return np.clip(c["w_criticality"] * self.f.crit / 5 + c["w_mw"] * norm(mw) + c["w_consumers"] * norm(cons)
                       + c["w_essential"] * np.minimum(1, ess) + c["w_n1"] * n1, 0, 1)

    # ---------------- score ----------------
    def compute(self, fixes: dict[int, set[str]] | None = None) -> dict[str, np.ndarray]:
        L_own, parts = self.own_likelihood(fixes)
        L = self.spread(L_own, self.edge_p(fixes))
        score = np.minimum(100, 100 * L * self._impact * (1 + self.cfg["score"]["chokepoint_bonus"] * self.chokepoint))
        return {"L_own": L_own, "L": L, "I": self._impact, "score": score, "parts": parts}

    def recompute(self) -> None:
        self.cur = self.compute()

    def rag(self, i: int) -> str:
        s, c = self.cur["score"][i], self.cfg["score"]
        if s > c["red_above"] or (self.f.kev[i] and self.f.exposed[i] and not ({"patch", "segment", "isolate"} & self.overrides.get(self.f.ids[i], set()))):
            return "red"
        return "amber" if s >= c["green_below"] else "green"

    def set_chokepoints(self, values: dict[int, float]) -> None:
        self.chokepoint = np.zeros(self.n)
        if values:
            mx = max(values.values()) or 1
            for i, v in values.items():
                self.chokepoint[i] = v / mx
        self.recompute()

    def explain(self, i: int) -> dict[str, Any]:
        cur = self.cur
        parts = {k: float(v[i]) for k, v in cur["parts"].items() if v[i] > 0}
        # contribution of each factor to -log(1-L_own), so they add up
        total = -math.log(max(1e-9, 1 - cur["L_own"][i]))
        contrib = sorted(((k, -math.log(max(1e-9, 1 - v)) / total if total else 0) for k, v in parts.items()), key=lambda x: -x[1])
        words = {"internet_exposed": "reachable from the internet", "kev_cve": "has a CVE on CISA's Known Exploited list",
                 "cves": "has unpatched CVEs from vendor advisories", "epss": "EPSS exploit probability of its CVEs",
                 "default_creds": "default credentials not changed", "insecure_protocols": "uses unsecured OT/IoT protocols",
                 "vendor_remote_access": "has a vendor remote-access path", "eol": "firmware is end-of-life",
                 "no_logging": "cannot log security events", "live_alerts": "live cyber alerts on the device"}
        inherited = 1 - (1 - cur["L"][i]) / max(1e-9, 1 - cur["L_own"][i])
        return {"device_id": self.f.ids[i], "score": round(float(cur["score"][i]), 1), "rag": self.rag(i),
                "likelihood": round(float(cur["L"][i]), 4), "likelihood_own": round(float(cur["L_own"][i]), 4),
                "likelihood_inherited": round(float(max(0, inherited)), 4), "impact": round(float(cur["I"][i]), 4),
                "chokepoint": round(float(self.chokepoint[i]), 3),
                "factors": [{"factor": k, "share": round(s, 3), "p": round(parts[k], 4), "why": words.get(k, k)} for k, s in contrib],
                "method": "M17 calibrated" if self.m17 else "transparent noisy-OR formula (config/risk.toml); M17 not loaded"}

    # ---------------- what-if / apply / recommendations ----------------
    def what_if(self, device_ids: Iterable[str], fixes: Iterable[str], scope_mask: np.ndarray | None = None) -> dict[str, Any]:
        fx = set(fixes)
        bad = fx - set(FIXES)
        if bad:
            raise ValueError(f"unknown fix {sorted(bad)}")
        idxs = [self.f.idx[d] for d in device_ids if d in self.f.idx]
        after = self.compute({i: fx for i in idxs})
        before = self.cur
        mask = scope_mask if scope_mask is not None else np.ones(self.n, bool)
        delta = before["score"] - after["score"]
        changed = np.argsort(-delta)[:20]
        return {"fixes": sorted(fx), "devices": [self.f.ids[i] for i in idxs],
                "entity": [{"device_id": self.f.ids[i], "before": round(float(before["score"][i]), 1),
                            "after": round(float(after["score"][i]), 1)} for i in idxs],
                "risk_removed_entity": round(float(sum(delta[i] for i in idxs)), 2),
                "risk_removed_scope": round(float(delta[mask].sum()), 2),
                "risk_removed_total": round(float(delta.sum()), 2),
                "most_changed": [{"device_id": self.f.ids[i], "delta": round(float(delta[i]), 2)} for i in changed if delta[i] > 0.01]}

    def apply(self, device_id: str, fixes: Iterable[str]) -> None:
        self.overrides[device_id] |= set(fixes)
        self.recompute()

    def upstream(self, i: int, k: int = 3) -> list[int]:
        g = self.g
        ins = g.src[(g.dst == i) & (g.src >= 0)]
        ins = list(dict.fromkeys(int(x) for x in ins))
        ins.sort(key=lambda x: -(self.chokepoint[x] + self.cur["L"][x]))
        return ins[:k]

    def recommendations(self, device_id: str) -> list[dict[str, Any]]:
        i = self.f.idx[device_id]
        cost = self.cfg["fix_cost"]
        out = []
        for target in [i, *self.upstream(i)]:
            for fx in FIXES:
                r = self.what_if([self.f.ids[target]], [fx])
                if r["risk_removed_total"] <= 0.01:
                    continue
                out.append({"device_id": self.f.ids[target], "is_upstream_chokepoint": target != i, "fix": fx,
                            "risk_removed": r["risk_removed_total"], "risk_removed_on_entity": r["risk_removed_entity"],
                            "cost": cost[fx], "value": round(r["risk_removed_total"] / cost[fx], 3)})
        return sorted(out, key=lambda x: -x["value"])[:10]


# ---------------- attack graph / paths ----------------
def build_nx(fleet: Fleet, graph: Graph, p_edge: np.ndarray) -> nx.DiGraph:
    G = nx.DiGraph()
    for s, d, p, k in zip(graph.src, graph.dst, p_edge, graph.kind):
        if p <= 0:
            continue
        u = "INTERNET" if s < 0 else fleet.ids[s]
        v = fleet.ids[d]
        w = -math.log(max(1e-6, p))
        if not G.has_edge(u, v) or G[u][v]["weight"] > w:
            G.add_edge(u, v, weight=w, p=float(p), kind=str(k))
    return G


def attack_paths(G: nx.DiGraph, fleet: Fleet, targets: list[str], sources: list[str], k: int = 3,
                 max_targets: int = 20) -> list[dict[str, Any]]:
    out = []
    for t in targets[:max_targets]:
        if t not in G:
            continue
        for s in sources:
            if s not in G or s == t:
                continue
            try:
                for n, path in enumerate(nx.shortest_simple_paths(G, s, t, weight="weight")):
                    if n >= k:
                        break
                    edges = [{"src": a, "dst": b, "p": G[a][b]["p"], "kind": G[a][b]["kind"]} for a, b in zip(path, path[1:])]
                    prob = float(np.prod([e["p"] for e in edges]))
                    out.append({"source": s, "target": t, "nodes": path, "edges": edges, "probability": round(prob, 6)})
            except nx.NetworkXNoPath:
                continue
    return sorted(out, key=lambda x: -x["probability"])


def attack_paths_corridor(G: nx.DiGraph, targets: list[str], sources: list[str], k: int, slack: float,
                          from_src: dict[str, dict[str, float]], rev: nx.DiGraph | None = None) -> list[dict[str, Any]]:
    """Same answer as attack_paths for the best paths, much faster: Yen's k-shortest runs only on the corridor of
    nodes n with d(s, n) + d(n, t) <= d(s, t) + slack. `from_src` caches single-source Dijkstra distances per source
    (the graph is static between fixes), one reverse Dijkstra is run per target."""
    rev = rev if rev is not None else G.reverse(copy=False)
    out = []
    for s in sources:
        if s in G and s not in from_src:
            from_src[s] = nx.single_source_dijkstra_path_length(G, s, weight="weight")
    for t in targets:
        if t not in G:
            continue
        reach = [from_src[s][t] for s in sources if s in from_src and t in from_src[s]]
        if not reach:
            continue
        # no corridor node can be further from t than the worst best-path cost + slack: bound the reverse search
        to_t = nx.single_source_dijkstra_path_length(rev, t, cutoff=max(reach) + slack, weight="weight")
        for s in sources:
            ds = from_src.get(s)
            if not ds or s == t or t not in ds:
                continue
            best = ds[t] + slack
            nodes = [n for n, dn in to_t.items() if n in ds and ds[n] + dn <= best]
            H = G.subgraph(nodes)
            for n, path in enumerate(nx.shortest_simple_paths(H, s, t, weight="weight")):
                if n >= k:
                    break
                edges = [{"src": a, "dst": b, "p": G[a][b]["p"], "kind": G[a][b]["kind"]} for a, b in zip(path, path[1:])]
                out.append({"source": s, "target": t, "nodes": path, "edges": edges,
                            "probability": round(float(np.prod([e["p"] for e in edges])), 6)})
    return sorted(out, key=lambda x: -x["probability"])


def chokepoints(G: nx.DiGraph, fleet: Fleet, sample: int = 150, seed: int = 7) -> dict[int, float]:
    """Approximate betweenness on the attack-relevant core (nodes with in- and out-edges)."""
    core = [n for n in G.nodes if G.in_degree(n) and G.out_degree(n)] + ["INTERNET"]
    H = G.subgraph([n for n in core if n in G]).copy()
    if H.number_of_nodes() < 3:
        return {}
    bc = nx.betweenness_centrality(H, k=min(sample, H.number_of_nodes()), weight="weight", seed=seed)
    return {fleet.idx[n]: v for n, v in bc.items() if n in fleet.idx and v > 0}
