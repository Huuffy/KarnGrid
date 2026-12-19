"""decoy service (port 8015, WP-S16): native asyncio decoys + honeytokens.

Run: .venv/Scripts/python -m uvicorn karna_decoy.main:build_app --factory --host 127.0.0.1 --port 8015

Ports (env KARNA_DECOY_PORTS, default "telnet=2323,modbus=5020,mqtt=1884,iec104=2404"); every SLDC decoy listens on
its own loopback address 127.0.10.<n>, the lab decoy on 127.0.0.1. Decoys and touches are visible to admins only
(everyone else gets 404, as for any out-of-scope object).
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import math
import os
import time
from contextlib import asynccontextmanager
from typing import Any

from fastapi import Depends, HTTPException
from pydantic import Field

from karna_common.app import create_app
from karna_common.audit import AuditLog
from karna_common.auth import Principal, require
from karna_common.bus import Bus
from karna_common.oltp import Oltp
from karna_common.service_auth import require_service
from karna_common.settings import get_settings, load_toml
from karna_contracts.common import Strict
from karna_security.fieldcrypto import FieldCrypto

from .domain import Decoy, Honeytokens, TouchRecorder, build_inventory
from .listeners import start_listeners

DEFAULT_PORTS = "telnet=2323,modbus=5020,mqtt=1884,iec104=2404"


class HoneytokenReport(Strict):
    value: str = Field(max_length=256)
    context: str = Field(default="", max_length=500)
    src: str = Field(default="", max_length=128)


class DeployIn(Strict):
    device_id: str = Field(min_length=3, max_length=64)


def ports_from_env() -> dict[str, int]:
    raw = os.environ.get("KARNA_DECOY_PORTS", DEFAULT_PORTS)
    return {k: int(v) for k, v in (p.split("=") for p in raw.split(",") if "=" in p)}


def build_app(*, lake: Any = None, oltp: Oltp | None = None, bus: Any = None, decoys: list[Decoy] | None = None,
              listen: bool = True, store_post: Any = "auto") -> Any:
    s = get_settings()
    oltp = oltp or Oltp()
    ports = ports_from_env()
    if lake is None and decoys is None:
        from karna_common.lake import LakeReader
        lake = LakeReader()
    decoys = decoys if decoys is not None else build_inventory(lake, ports)
    by_id = {d.decoy_id: d for d in decoys}
    real_bus = bus is None
    bus = bus if bus is not None else Bus(oltp, "decoy")
    audit = AuditLog(oltp, "decoy")
    tokens = Honeytokens(oltp, FieldCrypto.from_dir(s.keys_dir), s.root / "store" / "decoy" / "planted")
    tokens.ensure(decoys)
    sla_s = float(load_toml("thresholds").get("decoy", {}).get("touch_event_sla_s", 5))

    def publish(subject: str, data: dict, region: str | None, area: str | None) -> None:
        if isinstance(bus, Bus):
            with oltp.tx() as con:
                bus.publish(subject, data, region=region, sldc_code=area, con=con)
            relay_kick.set()
        else:
            bus.publish(subject, data, region=region, sldc_code=area)

    store_rows: list[dict] = []

    def store_row(row: dict) -> None:
        store_rows.append(row)

    rec = TouchRecorder(oltp, publish, audit, store_row if store_post else None)
    relay_kick = asyncio.Event()
    freq_cache: dict[str, Any] = {"t": 0.0, "hz": 50.0}

    def frequency() -> float:
        """Live-looking frequency for the decoy's registers: the real 10 s trace, aligned to now."""
        if lake is None or time.time() - freq_cache["t"] < 30:
            return freq_cache["hz"]
        try:
            r = lake.sql_public("SELECT hz FROM ops__frequency_10s WHERE ts <= now() - INTERVAL 364 DAY "
                                "ORDER BY ts DESC LIMIT 1")
            if r:
                freq_cache["hz"] = float(r[0]["hz"])
        except Exception:
            pass
        freq_cache["t"] = time.time()
        return freq_cache["hz"]

    def register(addr: int) -> int:
        if addr == 0:
            return int(round(frequency() * 100))
        if addr == 1:
            return 4000 + int(5 * math.sin(time.time() / 60))        # 400.0 kV ×10
        if addr in (2, 3, 4):
            return 1                                                  # breakers closed
        h = hashlib.blake2b(f"reg{addr}".encode(), digest_size=2).digest()
        return int.from_bytes(h, "big") % 1000

    def meter_reading(meter: str) -> float:
        base = int.from_bytes(hashlib.blake2b(meter.encode(), digest_size=2).digest(), "big")
        return base + (time.time() % 86400) / 3600 * 0.8

    state: dict[str, Any] = {"servers": []}

    @asynccontextmanager
    async def lifespan(app):
        tasks = []
        if listen:
            state["servers"] = await start_listeners(decoys, rec, tokens, register, meter_reading)
        if real_bus:
            async def relay():
                while True:
                    try:
                        await bus.relay_once()
                    except Exception:
                        pass
                    try:
                        await asyncio.wait_for(relay_kick.wait(), timeout=0.25)
                    except asyncio.TimeoutError:
                        pass
                    relay_kick.clear()
            tasks.append(asyncio.create_task(relay()))
        if store_post:
            async def flush_store():
                import httpx
                from karna_common.service_auth import service_headers
                async with httpx.AsyncClient(timeout=10) as client:
                    while True:
                        await asyncio.sleep(1.0)
                        if not store_rows:
                            continue
                        rows = store_rows[:]
                        del store_rows[:len(rows)]
                        try:
                            await client.post("http://127.0.0.1:8016/store/append/security_event", json={"rows": rows},
                                              headers=service_headers("decoy", "store"))
                        except Exception:
                            pass
            tasks.append(asyncio.create_task(flush_store()))
        yield
        for srv in state["servers"]:
            srv.close()
        for t in tasks:
            t.cancel()

    app = create_app("decoy", lifespan=lifespan, ready_checks={"listeners": lambda: not listen or bool(state["servers"])})
    app.state.decoys, app.state.recorder, app.state.tokens, app.state.servers = decoys, rec, tokens, state

    def admin_only(p: Principal) -> None:
        if p.group != "admin":
            raise HTTPException(404, detail="not_found")   # decoys are invisible to non-admins

    @app.get("/decoys")
    def list_decoys(p: Principal = Depends(require("security:read"))) -> list[dict[str, Any]]:
        admin_only(p)
        return [d.public() for d in decoys if p.sees_area(d.sldc_code, d.region) or d.sldc_code is None]

    @app.get("/decoys/touches")
    def touches(limit: int = 200, p: Principal = Depends(require("security:read"))) -> list[dict[str, Any]]:
        admin_only(p)
        return rec.recent(min(max(limit, 1), 1000))

    @app.get("/decoys/stats")
    def stats(p: Principal = Depends(require("security:read"))) -> dict[str, Any]:
        admin_only(p)
        bound = [f"{srv.sockets[0].getsockname()[0]}:{srv.sockets[0].getsockname()[1]}" for srv in state["servers"]
                 if srv.sockets]
        return {"decoys": len(decoys), "listeners": len(bound), "touches": rec.count,
                "max_touch_to_event_ms": round(rec.max_sla_ms, 2), "sla_s": sla_s,
                "honeytokens": len(tokens.list()), "loopback_only": all(b.startswith("127.") for b in bound)}

    @app.get("/decoys/honeytokens")
    def honeytokens(p: Principal = Depends(require("security:read"))) -> list[dict[str, Any]]:
        admin_only(p)
        return tokens.list()

    @app.post("/decoy/internal/honeytoken")
    def report(body: HoneytokenReport, caller: str = Depends(require_service("decoy"))) -> dict[str, Any]:
        """Another service saw a value (login name, meter id, API key) — is it a honeytoken? If so it's a touch."""
        ht = tokens.match_credential(body.value) or tokens.match_text(body.value)
        if not ht:
            return {"honeytoken": False}
        d = by_id.get(f"DECOY-FRTU-{ht['sldc_code']}") or decoys[0]
        rec.touch(d, "honeytoken", body.src or f"svc:{caller}", {"phase": "reported", "reporter": caller,
                                                                  "context": body.context, "techniques": ["T0859"]},
                  honeytoken=ht)
        return {"honeytoken": True, "decoy_id": d.decoy_id}

    # ---------------- decoy twin of an attacked device (Live attack demo, Mitigate: divert)
    oltp.migrate("""
    CREATE TABLE IF NOT EXISTS dcy_deploy (
      device_id TEXT PRIMARY KEY, decoy_id TEXT NOT NULL, host TEXT NOT NULL, protocol TEXT NOT NULL, port INTEGER NOT NULL,
      persona TEXT NOT NULL, deployed_by TEXT NOT NULL, deployed_at REAL NOT NULL
    );""")
    proto_by_class = {"rtu": "iec104", "ied": "iec104", "pmu": "iec104", "ems_scada": "iec104", "water_plc": "modbus",
                      "water_rtu": "modbus", "transport_scada": "modbus", "dt_meter": "mqtt", "ami_hes": "mqtt"}

    def _deployment(device_id: str) -> dict[str, Any] | None:
        r = oltp.con().execute("SELECT * FROM dcy_deploy WHERE device_id=?", (device_id,)).fetchone()
        return dict(r) | {"persona": json.loads(r["persona"])} if r else None

    def _profile(dep: dict[str, Any]) -> dict[str, Any]:
        """What the decoy has recorded about whoever talked to it since it was deployed for this device."""
        rows = oltp.con().execute("SELECT ts, protocol, src, detail FROM dcy_touch WHERE decoy_id=? AND ts >= ? ORDER BY ts",
                                  (dep["decoy_id"], dep["deployed_at"])).fetchall()
        touches = [{"ts": r["ts"], "protocol": r["protocol"], "src": r["src"], "detail": json.loads(r["detail"])} for r in rows]
        tech: dict[str, int] = {}
        cmds: list[str] = []
        for t in touches:
            for x in t["detail"].get("techniques", []):
                tech[x] = tech.get(x, 0) + 1
            d = t["detail"]
            if d.get("phase") == "control_command":
                cmds.append(f"{d.get('asdu')} (IEC-104 type {d.get('type_id')})")
            elif d.get("phase") == "write":
                cmds.append(f"Modbus FC{d.get('fc')} write addr {d.get('addr')} = {d.get('value', d.get('qty'))}")
            elif d.get("phase") in ("honeytoken_login", "honeytoken_in_command"):
                cmds.append(f"used a planted credential ({d.get('user') or 'token'})")
        srcs = sorted({t["src"].rsplit(":", 1)[0] for t in touches if t.get("src")})
        return {"touches": len(touches), "sources": srcs, "protocols": sorted({t["protocol"] for t in touches}),
                "commands": cmds[-12:], "command_count": len(cmds), "techniques": sorted(tech, key=lambda k: -tech[k]),
                "first": touches[0]["ts"] if touches else None, "last": touches[-1]["ts"] if touches else None,
                "recent": touches[-8:]}

    @app.post("/decoy/deploy")
    def deploy(body: DeployIn, p: Principal = Depends(require("device:isolate"))) -> dict[str, Any]:
        """Stand up a decoy twin for an attacked (isolated) device: the state's decoy listener takes the device's
        persona (class, vendor, model) so the attacker can be diverted to it while the real device is cut off."""
        if lake is None:
            raise HTTPException(503, detail="lake_unavailable")
        from karna_common.lake import Query as LQ
        rows = lake.scoped("fleet__device", p.scope, LQ(columns=["device_id", "class", "vendor", "model", "firmware_version",
                                                                "sldc_code", "region", "name"], where="device_id = ?",
                                                       params=[body.device_id], limit=1))
        if not rows:
            raise HTTPException(404, detail="not_found")
        d = rows[0]
        decoy = by_id.get(f"DECOY-FRTU-{d['sldc_code']}") or by_id.get("DECOY-LAB-NLDC")
        proto = proto_by_class.get(d["class"], "telnet")
        port = decoy.ports.get(proto) or decoy.ports.get("telnet")
        persona = {k: d.get(k) for k in ("class", "vendor", "model", "firmware_version", "name")}
        with oltp.tx() as c:
            c.execute("INSERT OR REPLACE INTO dcy_deploy VALUES (?,?,?,?,?,?,?,?)",
                      (body.device_id, decoy.decoy_id, decoy.host, proto, port, json.dumps(persona), p.username, time.time()))
        audit.append(p.username, "decoy.deploy", target=body.device_id,
                     detail={"decoy": decoy.decoy_id, "host": decoy.host, "port": port, "protocol": proto})
        return _deployment(body.device_id) | {"profile": _profile(_deployment(body.device_id))}

    @app.delete("/decoy/deploy/{device_id}")
    def undeploy(device_id: str, p: Principal = Depends(require("device:isolate"))) -> dict[str, Any]:
        """Take the decoy twin down (the real device is back in service). Its captures stay in the touch log."""
        dep = _deployment(device_id)
        if dep is None:
            return {"removed": False}
        with oltp.tx() as c:
            c.execute("DELETE FROM dcy_deploy WHERE device_id=?", (device_id,))
        audit.append(p.username, "decoy.undeploy", target=device_id, detail={"decoy": dep["decoy_id"]})
        return {"removed": True}

    @app.get("/decoy/deployment/{device_id}")
    def deployment(device_id: str, p: Principal = Depends(require("device:isolate"))) -> dict[str, Any]:
        """The decoy twin for this device (if any) and what it has captured about the attacker."""
        dep = _deployment(device_id)
        if dep is None:
            return {"deployed": False}
        return dep | {"deployed": True, "profile": _profile(dep)}

    @app.get("/decoy/internal/deployment/{device_id}")
    def deployment_internal(device_id: str, caller: str = Depends(require_service("decoy"))) -> dict[str, Any]:
        """For the attack console: where an isolated device's traffic is diverted (demo replay only)."""
        if caller != "redteam":
            raise HTTPException(403, detail="caller_not_allowed")
        dep = _deployment(device_id)
        return {"deployed": dep is not None, **({k: dep[k] for k in ("host", "port", "protocol", "decoy_id", "persona")} if dep else {})}

    @app.get("/decoy/internal/ids")
    def decoy_ids(caller: str = Depends(require_service("decoy"))) -> dict[str, Any]:
        """Decoy ids so inventory/attack-graph services can hide them from non-admins."""
        return {"decoy_ids": sorted(by_id)}

    return app
