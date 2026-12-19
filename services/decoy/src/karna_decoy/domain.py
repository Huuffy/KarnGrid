"""Decoy inventory, honeytokens and touch recording (WP-S16).

Placement (data-driven): every SLDC control area gets one decoy FRTU placed at its highest-voltage real substation
(`grid__substations`), listening on its own loopback address 127.0.10.<n> (n = position of the SLDC code in
`ref__sldc` order). The national lab decoy listens on 127.0.0.1. Nothing binds outside 127.0.0.0/8.

Honeytokens: per SLDC a fake HES service credential and fake meter ids, planted as a lure config in
store/decoy/planted/. Any use of them (decoy MQTT/Telnet login, or a report from another service) is a touch.

Every touch → `decoy.touch.<protocol>` on the bus immediately (≤ 5 s SLA, measured), a `security_event` row
through the store service, and an audit-log entry. Decoys are visible only to admins.
"""
from __future__ import annotations

import json
import secrets
import threading
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from karna_common.oltp import Oltp

DDL = """
CREATE TABLE IF NOT EXISTS dcy_honeytoken (
  token_id TEXT PRIMARY KEY, sldc_code TEXT, kind TEXT NOT NULL, username TEXT, secret_ct TEXT, meter_ids TEXT,
  planted_at REAL NOT NULL, planted_path TEXT
);
CREATE TABLE IF NOT EXISTS dcy_touch (
  touch_id TEXT PRIMARY KEY, ts REAL NOT NULL, decoy_id TEXT NOT NULL, protocol TEXT NOT NULL, src TEXT,
  honeytoken TEXT, detail TEXT NOT NULL, published_at REAL, sla_ms REAL
);
CREATE INDEX IF NOT EXISTS dcy_touch_ts ON dcy_touch(ts);
"""


@dataclass
class Decoy:
    decoy_id: str
    kind: str
    host: str
    region: str | None
    sldc_code: str | None
    site_id: str | None
    site_name: str | None
    voltage_kv: float | None
    lon: float | None
    lat: float | None
    neighbours: list[str] = field(default_factory=list)
    ports: dict[str, int] = field(default_factory=dict)

    def public(self) -> dict[str, Any]:
        return {k: getattr(self, k) for k in ("decoy_id", "kind", "host", "region", "sldc_code", "site_id", "site_name",
                                              "voltage_kv", "lon", "lat", "neighbours", "ports")}


def decoy_host(index: int | None) -> str:
    return "127.0.0.1" if index is None else f"127.0.10.{index + 1}"


def build_inventory(lake, ports: dict[str, int]) -> list[Decoy]:
    from karna_common.lake import Query
    from karna_contracts import Scope
    nat = Scope(level="national", code="IN")
    sldcs = lake.public("ref__sldc", Query(columns=["code", "rldc"], order_by="code", limit=None))
    rldc_region = {r["id"]: r["region"] for r in lake.public("ref__rldc", Query(columns=["id", "region"]))}
    best = {}
    for r in lake.scoped("grid__substations", nat, Query(columns=["id", "name", "sldc_code", "region", "voltage_kv",
                                                                  "lon", "lat"], where="voltage_kv IS NOT NULL",
                                                         order_by="voltage_kv DESC, id", limit=None)):
        best.setdefault(r["sldc_code"], r)
    out = [Decoy("DECOY-LAB-NLDC", "lab_frtu", decoy_host(None), None, None, None, "Karna deception lab", None, None,
                 None, ports=dict(ports))]
    for i, s in enumerate(sldcs):
        sub = best.get(s["code"]) or {}
        nb = []
        if sub.get("id"):
            nb = [x["device_id"] for x in lake.scoped("fleet__device", nat, Query(
                columns=["device_id"], where="site_id = ? AND live", params=[sub["id"]], order_by="device_id",
                limit=20))]
        out.append(Decoy(f"DECOY-FRTU-{s['code']}", "frtu", decoy_host(i), rldc_region.get(s["rldc"]), s["code"],
                         sub.get("id"), sub.get("name"), sub.get("voltage_kv"), sub.get("lon"), sub.get("lat"), nb,
                         dict(ports)))
    return out


class Honeytokens:
    def __init__(self, oltp: Oltp, crypto, planted_dir: Path):
        self.oltp, self.crypto, self.dir = oltp, crypto, planted_dir
        oltp.migrate(DDL)
        self._by_user: dict[str, dict[str, Any]] = {}
        self._by_meter: dict[str, dict[str, Any]] = {}

    def ensure(self, decoys: list[Decoy]) -> int:
        have = {r["sldc_code"] for r in self.oltp.con().execute("SELECT sldc_code FROM dcy_honeytoken")}
        n = 0
        self.dir.mkdir(parents=True, exist_ok=True)
        for d in decoys:
            if not d.sldc_code or d.sldc_code in have:
                continue
            user = f"hes-svc-{d.sldc_code.lower()}"
            pw = secrets.token_urlsafe(12)
            meters = [f"MTR{d.sldc_code}{secrets.randbelow(10**9):09d}" for _ in range(5)]
            path = self.dir / f"hes_{d.sldc_code}.conf"
            path.write_text("# HES integration (do not commit)\n"
                            f"hes.url=mqtt://{d.host}:{d.ports.get('mqtt', 1884)}\nhes.user={user}\nhes.password={pw}\n"
                            f"meters={','.join(meters)}\n", encoding="utf-8")
            with self.oltp.tx() as c:
                c.execute("INSERT INTO dcy_honeytoken VALUES (?,?,?,?,?,?,?,?)",
                          (f"HT-{d.sldc_code}", d.sldc_code, "hes_service", user,
                           self.crypto.encrypt(pw, f"honeytoken:{user}"), json.dumps(meters), time.time(), str(path)))
            n += 1
        self._load()
        return n

    def _load(self) -> None:
        self._by_user, self._by_meter = {}, {}
        for r in self.oltp.con().execute("SELECT * FROM dcy_honeytoken"):
            t = dict(r)
            t["secret"] = self.crypto.decrypt(r["secret_ct"], f"honeytoken:{r['username']}")
            self._by_user[r["username"]] = t
            for m in json.loads(r["meter_ids"] or "[]"):
                self._by_meter[m] = t

    def match_credential(self, username: str | None, password: str | None = None) -> dict[str, Any] | None:
        t = self._by_user.get(username or "")
        if t is None:
            return None
        return t | {"password_matched": password is not None and secrets.compare_digest(password, t["secret"])}

    def match_text(self, text: str) -> dict[str, Any] | None:
        for u, t in self._by_user.items():
            if u in text:
                return t
        for m, t in self._by_meter.items():
            if m in text:
                return t
        return None

    def for_sldc(self, code: str) -> dict[str, Any] | None:
        return next((t for t in self._by_user.values() if t["sldc_code"] == code), None)

    def list(self) -> list[dict[str, Any]]:
        return [{k: v for k, v in t.items() if k not in ("secret", "secret_ct")} for t in self._by_user.values()]


class TouchRecorder:
    """Records a touch and publishes it immediately; measures the touch→event SLA."""

    def __init__(self, oltp: Oltp, publish: Callable[[str, dict, str | None, str | None], None], audit,
                 store_row: Callable[[dict], None] | None = None, clock=time.time):
        self.oltp, self.publish, self.audit, self.store_row, self.clock = oltp, publish, audit, store_row, clock
        oltp.migrate(DDL)
        self._lock = threading.Lock()
        self.count = 0
        self.max_sla_ms = 0.0

    def touch(self, decoy: Decoy, protocol: str, src: str, detail: dict[str, Any],
              honeytoken: dict[str, Any] | None = None, t0: float | None = None) -> dict[str, Any]:
        t0 = t0 or self.clock()
        tid = uuid.uuid4().hex
        subject_kind = "honeytoken" if honeytoken else protocol
        data = {"touch_id": tid, "ts": _iso(t0), "decoy_id": decoy.decoy_id, "protocol": protocol, "src": src,
                "sldc_code": decoy.sldc_code, "region": decoy.region, "site_id": decoy.site_id,
                "neighbours": decoy.neighbours, "honeytoken": honeytoken and honeytoken.get("token_id"),
                "detail": detail, "confidence": 0.99,
                "techniques": detail.get("techniques", []), "canonical_class": "decoy_touch"}
        self.publish(f"decoy.touch.{subject_kind}", data, decoy.region, decoy.sldc_code)
        pub = self.clock()
        sla = (pub - t0) * 1000
        with self._lock:
            self.count += 1
            self.max_sla_ms = max(self.max_sla_ms, sla)
        with self.oltp.tx() as c:
            c.execute("INSERT INTO dcy_touch VALUES (?,?,?,?,?,?,?,?,?)",
                      (tid, t0, decoy.decoy_id, protocol, src, data["honeytoken"], json.dumps(detail, default=str),
                       pub, sla))
        self.audit.append(f"attacker:{src}", "decoy.touch", target=decoy.decoy_id,
                          detail={"protocol": protocol, "honeytoken": data["honeytoken"], "touch_id": tid})
        if self.store_row:
            self.store_row({"ts": t0, "device_id": decoy.decoy_id, "region": decoy.region,
                            "sldc_code": decoy.sldc_code, "kind": f"decoy_touch:{subject_kind}", "src": src,
                            "dst": decoy.host, "protocol": protocol, "details": json.dumps(detail, default=str),
                            "ml_score": 1.0})
        return data

    def recent(self, limit: int = 200, decoys: set[str] | None = None) -> list[dict[str, Any]]:
        rows = self.oltp.con().execute("SELECT * FROM dcy_touch ORDER BY ts DESC LIMIT ?", (limit,)).fetchall()
        return [dict(r) | {"detail": json.loads(r["detail"])} for r in rows if decoys is None or r["decoy_id"] in decoys]


def _iso(t: float) -> str:
    from datetime import datetime, timezone
    return datetime.fromtimestamp(t, tz=timezone.utc).isoformat()
