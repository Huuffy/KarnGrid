"""Karna CLI: install | seed | start | stop | status | test | openapi | attack | ledger.

Always run through the project venv:  .venv\\Scripts\\python karna.py <command>
Native Windows processes only (no Docker). Services bind 127.0.0.1; logs in store/run/logs/.
"""
from __future__ import annotations

import argparse
import json
import os
import signal
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent
PY = ROOT / ".venv" / "Scripts" / "python.exe"
RUN = ROOT / "store" / "run"
PIDS = RUN / "pids.json"

# Services that exist so far, in start order (gateway last). Ports: karna_common.settings.SERVICE_PORTS.
SERVICES = {"identity": 8001, "assets": 8002, "store": 8016, "alerts": 8004, "sentinel": 8017, "risk_ml": 8008, "realtime": 8010, "incidents": 8005, "maintenance": 8006,
            "compliance": 8009, "connectors": 8012, "ledger": 8011, "cyber": 8007, "intel": 8014,
            "ingest": 8003, "decoy": 8015, "simulator": 8088, "judge": 8018, "gateway": 8000}
MODULES = {"store": "karna_store", "alerts": "karna_alerts", "sentinel": "karna_sentinel", "risk_ml": "karna_risk", "realtime": "karna_realtime", "incidents": "karna_incidents",
           "maintenance": "karna_maintenance", "compliance": "karna_compliance", "connectors": "karna_connectors",
           "ledger": "ledger", "cyber": "karna_cyber", "intel": "karna_intel", "ingest": "karna_ingest",
           "decoy": "karna_decoy", "simulator": "karna_sim", "judge": "karna_judge"}  # service name -> python package when they differ (avoids the store/ data dir)
PACKAGES = ["libs/security", "libs/contracts", "libs/common", "libs/testing", "ml", "simulator"] + [f"services/{s}" for s in SERVICES if s != "simulator"]


def _venv_guard() -> None:
    if Path(sys.executable).resolve() != PY.resolve():
        sys.exit(f"run with the project venv: {PY} karna.py ...")


def _pids() -> dict[str, int]:
    return json.loads(PIDS.read_text()) if PIDS.exists() else {}


def _alive(pid: int) -> bool:
    """A recorded pid is ours only if it is still a python (uvicorn) process: after a reboot Windows reuses pids."""
    try:
        import psutil
        if not psutil.pid_exists(pid):
            return False
        pr = psutil.Process(pid)
        return pr.status() != psutil.STATUS_ZOMBIE and "python" in pr.name().lower() and             any("uvicorn" in x for x in pr.cmdline())
    except Exception:
        return False


def _health(port: int) -> bool:
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/healthz", timeout=2) as r:
            return r.status == 200
    except Exception:
        return False


def cmd_install(_: argparse.Namespace) -> int:
    args = [str(PY), "-m", "uv", "pip", "install", "--python", str(PY)]
    for p in PACKAGES:
        args += ["-e", str(ROOT / p)]
    return subprocess.call(args)


def cmd_seed(_: argparse.Namespace) -> int:
    return subprocess.call([str(PY), "-m", "identity.seed"], cwd=ROOT)


def infra(action: str, names: list[str] | None = None) -> int:
    """Native infrastructure (Redis, NATS, Mosquitto, Qdrant, Caddy; Besu/GraphHopper on request) via scripts/infra.ps1."""
    ps1 = ROOT / "scripts" / "infra.ps1"
    if not ps1.exists():
        print("infra: scripts/infra.ps1 not found (run scripts/install-infra.ps1)")
        return 1
    return subprocess.call(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(ps1), action, *(names or [])], cwd=ROOT)


def cmd_start(a: argparse.Namespace) -> int:
    RUN.mkdir(parents=True, exist_ok=True)
    if not a.only and not getattr(a, "no_infra", False):
        infra("start")  # brokers first, so services connect to NATS/Redis/MQTT on boot
    (RUN / "logs").mkdir(exist_ok=True)
    pids = {k: v for k, v in _pids().items() if _alive(v)}
    flags = subprocess.CREATE_NEW_PROCESS_GROUP if os.name == "nt" else 0
    for name, port in SERVICES.items():
        if a.only and name not in a.only:
            continue
        if name in pids:
            print(f"{name:10s} already running (pid {pids[name]})")
            continue
        log = open(RUN / "logs" / f"{name}.log", "ab")
        env = {**os.environ, "KARNA_SERVICE": name}
        p = subprocess.Popen([str(PY), "-m", "uvicorn", f"{MODULES.get(name, name)}.main:build_app", "--factory", "--host", "127.0.0.1",
                              "--port", str(port), "--no-access-log"], cwd=ROOT, stdout=log, stderr=subprocess.STDOUT,
                             creationflags=flags, env=env)
        pids[name] = p.pid
        print(f"{name:10s} started pid {p.pid} on 127.0.0.1:{port}")
    PIDS.write_text(json.dumps(pids, indent=1))
    deadline = time.time() + 30
    pending = {n for n in pids if (not a.only or n in a.only)}
    while pending and time.time() < deadline:
        pending = {n for n in pending if not _health(SERVICES[n])}
        time.sleep(0.5)
    return cmd_status(a)


def cmd_stop(a: argparse.Namespace) -> int:
    import psutil
    only = set(getattr(a, "names", None) or [])
    for name, pid in _pids().items():
        if only and name not in only:
            continue
        if _alive(pid):
            try:
                proc = psutil.Process(pid)
                for ch in proc.children(recursive=True):
                    ch.terminate()
                proc.terminate()
                proc.wait(10)
            except psutil.Error:
                os.kill(pid, signal.SIGTERM)
            print(f"{name:10s} stopped")
    if not only:
        PIDS.unlink(missing_ok=True)
    return 0


def cmd_restart(a: argparse.Namespace) -> int:
    """Stop the named services (not the infrastructure) and start them again."""
    import psutil
    pids = _pids()
    for name in a.names:
        if name not in SERVICES:
            print(f"unknown service {name!r}")
            return 2
        pid = pids.get(name)
        if pid and _alive(pid):
            try:
                proc = psutil.Process(pid)
                for ch in proc.children(recursive=True):
                    ch.terminate()
                proc.terminate()
                proc.wait(10)
            except psutil.Error:
                pass
            print(f"{name:10s} stopped")
    return cmd_start(argparse.Namespace(only=a.names, no_infra=True))


def cmd_status(_: argparse.Namespace) -> int:
    pids, bad = _pids(), 0
    for name, port in SERVICES.items():
        ok = _health(port)
        bad += not ok
        print(f"{name:10s} :{port}  {'UP  ' if ok else 'DOWN'}  pid {pids.get(name, '-')}")
    lake = ROOT / "store" / "karna.duckdb"
    print(f"{'lake':10s} {'OK  ' if lake.exists() else 'MISSING'}  {lake.relative_to(ROOT)}")
    return 1 if bad else 0


def cmd_test(a: argparse.Namespace) -> int:
    paths = {"unit": ["libs"], "security": ["libs/security", "services/identity"],
             "api": [f"services/{s}" for s in SERVICES], "all": ["libs", "services"]}[a.suite]
    args = [str(PY), "-m", "pytest", *paths, "-p", "no:cacheprovider", "-W", "ignore::DeprecationWarning"]
    if a.no_lake:
        args += ["-m", "not lake"]
    return subprocess.call(args, cwd=ROOT)


def cmd_openapi(_: argparse.Namespace) -> int:
    from karna_common.app import export_openapi
    import importlib
    for name in SERVICES:
        if name == "gateway":
            continue
        export_openapi(importlib.import_module(f"{MODULES.get(name, name)}.main").build_app())
        print(f"docs/api/{name}.json")
    return 0


def cmd_attack(a: argparse.Namespace) -> int:
    """Run the attack console (simulator/src/karna_sim/attack_cli.py) in this terminal."""
    return subprocess.call([str(PY), "-m", "karna_sim.attack_cli", a.scenario, *a.rest], cwd=ROOT)


def cmd_ledger(a: argparse.Namespace) -> int:
    """The 4-validator Besu QBFT network behind the ledger service (scripts/besu-4node.ps1)."""
    return subprocess.call(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File",
                            str(ROOT / "scripts" / "besu-4node.ps1"), a.action], cwd=ROOT)


def main() -> int:
    _venv_guard()
    ap = argparse.ArgumentParser(prog="karna")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("install").set_defaults(fn=cmd_install)
    sub.add_parser("seed").set_defaults(fn=cmd_seed)
    s = sub.add_parser("start")
    s.add_argument("only", nargs="*")
    s.add_argument("--no-infra", action="store_true", help="do not start Redis/NATS/Mosquitto/Qdrant/Caddy")
    i = sub.add_parser("infra", help="start|stop|status|restart native infrastructure (scripts/infra.ps1)")
    i.add_argument("action", choices=["start", "stop", "status", "restart"])
    i.add_argument("names", nargs="*")
    i.set_defaults(fn=lambda a: infra(a.action, a.names))
    s.set_defaults(fn=cmd_start)
    sp = sub.add_parser("stop", help="stop all services, or only the named ones")
    sp.add_argument("names", nargs="*")
    sp.set_defaults(fn=cmd_stop)
    r = sub.add_parser("restart", help="restart the named services")
    r.add_argument("names", nargs="+")
    r.set_defaults(fn=cmd_restart)
    sub.add_parser("status").set_defaults(fn=cmd_status)
    t = sub.add_parser("test")
    t.add_argument("suite", nargs="?", default="all", choices=["unit", "security", "api", "all"])
    t.add_argument("--no-lake", action="store_true", help="skip tests that read the real data lake")
    t.set_defaults(fn=cmd_test)
    sub.add_parser("openapi").set_defaults(fn=cmd_openapi)
    at = sub.add_parser("attack", help="attack console: run <scenario> replays a scenario and explains each step")
    at.add_argument("verb", choices=["run"])
    at.add_argument("scenario")
    at.add_argument("rest", nargs=argparse.REMAINDER)
    at.set_defaults(fn=cmd_attack)
    lg = sub.add_parser("ledger", help="start|stop|status the 4-node Besu ledger network")
    lg.add_argument("action", choices=["start", "stop", "status"])
    lg.set_defaults(fn=cmd_ledger)
    a = ap.parse_args()
    return a.fn(a)


if __name__ == "__main__":
    sys.exit(main())
