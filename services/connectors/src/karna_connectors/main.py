"""connectors service (port 8012): scheduled, polite public-data fetchers (Grid-India PSP / frequency / grid
events, CERT-In CIAD, CISA KEV, FIRST EPSS, Open-Meteo) reusing the tools/data parsers, DV checks on every load,
`connector.loaded` events and an admin `POST /connectors/{name}/run`.

Run: .venv/Scripts/python -m uvicorn karna_connectors.main:build_app --factory --host 127.0.0.1 --port 8012
Set KARNA_CONNECTORS_SCHEDULE=0 to keep the scheduler off (manual runs only).
"""
from __future__ import annotations

import asyncio
import json
import os
import threading
import traceback
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

import structlog
import yaml
from fastapi import Depends, HTTPException, Query as Q

from karna_common.app import create_app
from karna_common.audit import AuditLog
from karna_common.auth import Principal, require
from karna_common.bus import Bus
from karna_common.lake import LakeReader
from karna_common.oltp import Oltp
from karna_common.settings import ROOT

from .http import Http, HttpError, Pushback
from .runners import IST, RUNNERS, Ctx

log = structlog.get_logger("connectors")
CONFIG = ROOT / "config" / "connectors" / "connectors.yaml"

DDL = """
CREATE TABLE IF NOT EXISTS cn_run (
  id TEXT PRIMARY KEY, connector TEXT NOT NULL, trigger TEXT NOT NULL, actor TEXT NOT NULL, started_at REAL NOT NULL,
  finished_at REAL, status TEXT NOT NULL CHECK (status IN ('running','ok','no_new_data','dv_failed','pushback','error')),
  rows INTEGER, requests INTEGER, files TEXT, outputs TEXT, dv TEXT, notes TEXT, error TEXT
);
CREATE INDEX IF NOT EXISTS cn_run_conn ON cn_run(connector, started_at);
CREATE TABLE IF NOT EXISTS cn_seen (connector TEXT NOT NULL, key TEXT NOT NULL, seen_at REAL NOT NULL,
  PRIMARY KEY (connector, key));
"""


def load_config(path: Path = CONFIG) -> dict[str, Any]:
    return yaml.safe_load(path.read_text(encoding="utf-8"))


class ConnectorService:
    def __init__(self, oltp: Oltp, bus: Any, lake: LakeReader | None, cfg: dict[str, Any], http: Any, out_dir: Path,
                 now: Callable[[], datetime], anchors: list[dict[str, Any]] | None = None):
        self.oltp, self.bus, self.lake, self.cfg, self.http, self.out_dir = oltp, bus, lake, cfg, http, out_dir
        self.now, self.anchors = now, anchors
        self.audit = AuditLog(oltp, "connectors")
        self._lock = threading.Lock()
        oltp.migrate(DDL)

    def _seen(self, name: str) -> Callable[[str], bool]:
        def f(key: str) -> bool:
            return self.oltp.con().execute("SELECT 1 FROM cn_seen WHERE connector=? AND key=?", (name, key)).fetchone() is not None
        return f

    def _known_ciad(self) -> set[str]:
        if self.lake is None:
            return set()
        try:
            return {r["code"] for r in self.lake.sql_public("SELECT code FROM cyber__certin_ciad")}
        except Exception:
            return set()

    def _lake_count(self, view: str) -> int | None:
        if self.lake is None:
            return None
        try:
            return self.lake.sql_public(f"SELECT count(*) AS n FROM {view}")[0]["n"]
        except Exception:
            return None

    def status(self) -> list[dict[str, Any]]:
        out = []
        for name, c in self.cfg["connectors"].items():
            last = self.oltp.con().execute("SELECT * FROM cn_run WHERE connector=? ORDER BY started_at DESC, rowid DESC LIMIT 1",
                                           (name,)).fetchone()
            ok = self.oltp.con().execute("SELECT max(finished_at) FROM cn_run WHERE connector=? AND status IN ('ok','no_new_data')",
                                         (name,)).fetchone()[0]
            out.append({"name": name, "kind": c["kind"], "enabled": c.get("enabled", True), "schedule": c["schedule"],
                        "last_run": _run(last), "last_success_at": ok, "due": self.is_due(name)})
        return out

    def runs(self, name: str, limit: int) -> list[dict[str, Any]]:
        return [_run(r) for r in self.oltp.con().execute(
            "SELECT * FROM cn_run WHERE connector=? ORDER BY started_at DESC, rowid DESC LIMIT ?", (name, limit))]

    def is_due(self, name: str) -> bool:
        c = self.cfg["connectors"][name]
        if not c.get("enabled", True):
            return False
        now = self.now()
        last = self.oltp.con().execute("SELECT max(started_at) FROM cn_run WHERE connector=?", (name,)).fetchone()[0]
        if last is not None and now.timestamp() - last < c["schedule"]["every_h"] * 3600 * 0.95:
            return False
        hh, mm = map(int, c["schedule"]["at_ist"].split(":"))
        local = now.astimezone(IST)
        return (local.hour, local.minute) >= (hh, mm)

    def run(self, name: str, trigger: str, actor: str) -> dict[str, Any]:
        if name not in self.cfg["connectors"]:
            raise KeyError(name)
        if not self._lock.acquire(blocking=False):  # one connector at a time (politeness)
            raise RuntimeError("another connector run is in progress")
        try:
            return self._run(name, trigger, actor)
        finally:
            self._lock.release()

    def _run(self, name: str, trigger: str, actor: str) -> dict[str, Any]:
        c = self.cfg["connectors"][name]
        rid = f"CN-{uuid.uuid4().hex[:10]}"
        started = self.now().timestamp()
        with self.oltp.tx() as con:
            con.execute("INSERT INTO cn_run (id, connector, trigger, actor, started_at, status) VALUES (?,?,?,?,?, 'running')",
                        (rid, name, trigger, actor, started))
        ctx = Ctx(name=name, cfg=c, http=self.http, out_dir=self.out_dir, now=self.now(), seen=self._seen(name),
                  known_ciad=self._known_ciad, lake_count=self._lake_count, anchors=self.anchors)
        req0 = getattr(self.http, "requests", 0)
        res, err, status = None, None, "error"
        try:
            res = RUNNERS[c["kind"]](ctx)
            if not res.ok:
                status = "dv_failed"
            elif res.rows == 0 and not res.outputs:
                status = "no_new_data"
            else:
                status = "ok"
        except Pushback as e:
            status, err = "pushback", str(e)
        except HttpError as e:
            err = str(e)
        except Exception as e:  # parser failure on new data: record, never crash the scheduler
            err = f"{type(e).__name__}: {e}"
            log.error("connector_failed", connector=name, error=err, tb=traceback.format_exc(limit=5))
        fin = self.now().timestamp()
        with self.oltp.tx() as con:
            con.execute("UPDATE cn_run SET finished_at=?, status=?, rows=?, requests=?, files=?, outputs=?, dv=?, notes=?, error=? "
                        "WHERE id=?", (fin, status, res.rows if res else 0, getattr(self.http, "requests", 0) - req0,
                                       json.dumps(res.files if res else []), json.dumps(res.outputs if res else []),
                                       json.dumps(res.dv if res else [], default=str), json.dumps(res.notes if res else []),
                                       err, rid))
            if res and status in ("ok", "no_new_data"):
                for k in res.seen_keys:
                    con.execute("INSERT OR IGNORE INTO cn_seen VALUES (?,?,?)", (name, k, fin))
            if status == "ok":
                self.bus.publish("connector.loaded", {
                    "connector": name, "kind": c["kind"], "run_id": rid, "rows": res.rows, "ok": True,
                    "outputs": res.outputs, "files": [f["name"] for f in res.files],
                    "dv_checks": [{k: d[k] for k in ("check", "ok", "level")} for d in res.dv]}, con=con)
        self.audit.append(actor, "connector.run", target=name, outcome=status,
                          detail={"run_id": rid, "rows": res.rows if res else 0, "error": err,
                                  "dv_failed": [d["check"] for d in (res.dv if res else []) if not d["ok"]]})
        return _run(self.oltp.con().execute("SELECT * FROM cn_run WHERE id=?", (rid,)).fetchone())


def _run(r: Any) -> dict[str, Any] | None:
    if r is None:
        return None
    d = dict(r)
    for k in ("files", "outputs", "dv", "notes"):
        if isinstance(d.get(k), str):
            d[k] = json.loads(d[k])
    return d


def build_app(oltp: Oltp | None = None, lake: LakeReader | None = None, bus: Any | None = None, http: Any | None = None,
              out_dir: Path | None = None, now: Callable[[], datetime] | None = None, config: dict[str, Any] | None = None,
              anchors: list[dict[str, Any]] | None = None, jobs: bool = True) -> Any:
    cfg = config or load_config()
    oltp = oltp or Oltp()
    bus = bus if bus is not None else Bus(oltp, "connectors")
    if lake is None:
        try:
            lake = LakeReader()
        except Exception:
            lake = None
    http = http or Http(cfg["user_agent"], cfg["delay_s"], cfg["timeout_s"])
    svc = ConnectorService(oltp, bus, lake, cfg, http, out_dir or (ROOT / cfg["out_dir"]),
                           now or (lambda: datetime.now(timezone.utc)), anchors)
    schedule_on = os.environ.get("KARNA_CONNECTORS_SCHEDULE", "1") != "0"

    async def _scheduler(stop: asyncio.Event) -> None:
        while not stop.is_set():
            for name in cfg["connectors"]:
                if stop.is_set():
                    break
                try:
                    if svc.is_due(name):
                        await asyncio.to_thread(svc.run, name, "schedule", "system")
                except Exception:
                    log.exception("schedule_failed", connector=name)
            try:
                await asyncio.wait_for(stop.wait(), timeout=60)
            except asyncio.TimeoutError:
                pass

    @asynccontextmanager
    async def lifespan(app: Any):
        stop, tasks = asyncio.Event(), []
        if jobs:
            tasks.append(asyncio.create_task(bus.relay_forever()))
            if schedule_on:
                tasks.append(asyncio.create_task(_scheduler(stop)))
        yield
        stop.set()
        for t in tasks:
            t.cancel()

    app = create_app("connectors", ready_checks={"oltp": lambda: oltp.con().execute("SELECT 1").fetchone() is not None},
                     lifespan=lifespan)
    app.state.svc = svc

    @app.get("/connectors")
    def connectors(_: Principal = Depends(require("connector:read"))) -> list[dict[str, Any]]:
        return svc.status()

    @app.get("/connectors/{name}/runs")
    def runs(name: str, limit: int = Q(default=20, le=200), _: Principal = Depends(require("connector:read"))) -> list[dict[str, Any]]:
        if name not in cfg["connectors"]:
            raise HTTPException(404, detail="not_found")
        return svc.runs(name, limit)

    @app.post("/connectors/{name}/run")
    async def run(name: str, p: Principal = Depends(require("connector:run"))) -> dict[str, Any]:
        """Admin: run a connector now (still polite: one at a time, delays, stop on push-back)."""
        if name not in cfg["connectors"]:
            raise HTTPException(404, detail="not_found")
        try:
            return await asyncio.to_thread(svc.run, name, "manual", p.username)
        except RuntimeError as e:
            raise HTTPException(409, detail=str(e)) from None

    return app
