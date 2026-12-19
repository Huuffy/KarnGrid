"""Karñ attack console: `karna.py attack run <scenario>` (also launched by the Launch button on the Cyber demo page).

It plays the attacker's side of a scenario against the digital twin of the real fleet and explains every step as it
goes: which live devices are targeted, the ATT&CK technique, a few fields of each replayed frame (real labelled attack
captures, never live malware) and whether ingest accepted the frame or refused it because Karñ isolated the device.
Detection is not printed here on purpose: the defender's side is the Karñ UI.

Lines start with a tag the UI colours: [*] info, [>] step, [+] frame delivered, [x] refused by isolation, [!] problem,
[=] summary. Output is plain text (no ANSI codes) so it reads the same in a terminal and on the page.
"""
from __future__ import annotations

import argparse
import sys
import time
from typing import Any

import httpx
import yaml

from karna_common.service_auth import service_headers
from karna_common.settings import ROOT

SIM = "http://127.0.0.1:8088"
RULE = "-" * 78


def out(line: str = "") -> None:
    print(line, flush=True)


def mmss(s: float) -> str:
    s = max(0, int(s))
    return f"{s // 60:02d}:{s % 60:02d}"


def narration(scenario: str) -> dict[str, Any]:
    p = ROOT / "config" / "scenario_narration.yaml"
    data = yaml.safe_load(p.read_text(encoding="utf-8")) if p.exists() else {}
    key = scenario[0] + str(int(scenario[1:])) if scenario[1:].isdigit() else scenario   # D02 -> D2
    return data.get(scenario) or data.get(key) or {}


def frame_text(fr: dict[str, Any]) -> str:
    parts = []
    for k, v in [(k, v) for k, v in fr.items() if not k.lower().startswith(("ts", "time", "date"))][:5]:
        if isinstance(v, float):
            v = round(v, 3)
        parts.append(f"{k}={v}")
    return " ".join(parts)


DECOY_API = "http://127.0.0.1:8015"
ATTACKER_SRC = "127.66.6.6"   # the demo attacker's own loopback address, so the decoy sees a distinct source


def decoy_for(device_id: str) -> dict[str, Any]:
    try:
        r = httpx.get(f"{DECOY_API}/decoy/internal/deployment/{device_id}", headers=service_headers("redteam", "decoy"), timeout=5)
        return r.json() if r.status_code == 200 else {"deployed": False}
    except httpx.HTTPError:
        return {"deployed": False}


def _connect(host: str, port: int):
    import socket
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(3)
    try:
        s.bind((ATTACKER_SRC, 0))
    except OSError:
        pass   # fall back to the default source address
    s.connect((host, port))
    return s


def send_to_decoy(dep: dict[str, Any], n: int, seq: int) -> str:
    """The attacker's next commands, sent over a real TCP session to the decoy twin (which records them)."""
    import struct
    host, port, proto = dep["host"], int(dep["port"]), dep["protocol"]
    with _connect(host, port) as s:
        if proto == "iec104":
            s.sendall(b"\x68\x04\x07\x00\x00\x00")          # STARTDT act
            s.recv(6)
            for i in range(n):                                   # C_SC_NA_1 single command: open breaker, IOA 1001+i
                ns = ((seq + i) << 1) & 0xFFFF
                asdu = bytes([45, 1, 6, 0, 1, 0]) + struct.pack("<I", 1001 + i)[:3] + bytes([0x00])
                s.sendall(bytes([0x68, 4 + len(asdu)]) + struct.pack("<HH", ns, 0) + asdu)
                s.recv(6)
            return f"IEC-104 STARTDT + {n} x C_SC_NA_1 'open breaker' commands"
        if proto == "modbus":
            for i in range(n):                                   # FC6 write single register (setpoint)
                s.sendall(struct.pack(">HHHBBHH", seq + i, 0, 6, 1, 6, 40001 % 65536, 999))
                s.recv(12)
            return f"{n} x Modbus FC6 setpoint writes (value 999)"
        s.sendall(b"admin\r\nadmin\r\n")
        return f"{proto} login attempt with default credentials"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="karna.py attack run", description=__doc__.splitlines()[0])
    ap.add_argument("scenario", help="scenario id, e.g. T2 (config/scenarios)")
    ap.add_argument("--actor", default="console", help="who launched it (recorded in the audit log)")
    ap.add_argument("--seed", type=int, default=None)
    ap.add_argument("--max-minutes", type=float, default=12.0)
    ap.add_argument("--per-step", type=int, default=4, help="frames printed in full per step (the rest are counted)")
    a = ap.parse_args(argv)
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sc = a.scenario.upper()

    def h() -> dict[str, str]:
        return service_headers("redteam", "simulator")

    out(f"karna-attack v1  ·  attack replay on the digital twin of the real fleet")
    out(RULE)
    out(f"[*] {time.strftime('%H:%M:%S')}  signing a service token as svc:redteam (Ed25519, 5 min) for the simulator")
    try:
        r = httpx.post(f"{SIM}/internal/redteam/start", json={"scenario": sc, "actor": a.actor, "seed": a.seed},
                       headers=h(), timeout=60)
    except httpx.HTTPError as e:
        out(f"[!] simulator not reachable at {SIM}: {e}")
        return 2
    if r.status_code != 200:
        out(f"[!] the simulator refused to start {sc}: HTTP {r.status_code} {r.text[:200]}")
        return 2
    run = r.json()
    nar = narration(sc)
    names = run.get("technique_names") or {}
    out(f"[*] scenario  {sc}  {run.get('title', '')}")
    if nar.get("intro") or run.get("story"):
        out(f"[*] story     {nar.get('intro') or run.get('story')}")
    out("[*] payloads  real labelled attack captures, replayed as telemetry and flows (not live malware)")
    out("[*] targets   picked from the live fleet:")
    for role, ids in run["targets"].items():
        for d in ids:
            i = (run.get("target_info") or {}).get(d) or {}
            out(f"      {role:<14} {d}  {i.get('class', '?')}  {i.get('vendor') or ''}  area {i.get('sldc_code') or '?'}")
    out(RULE)
    steps = {s["id"]: s for s in run["steps"]}
    announced: set[str] = set()
    shown: dict[str, int] = {}
    counts = {"sent": 0, "delivered": 0, "refused": 0}
    decoys: dict[str, tuple[dict[str, Any], float]] = {}
    diverted: dict[str, int] = {}
    per_step: dict[str, dict[str, int]] = {}
    after, t0, last_note = 0, time.time(), 0.0
    while True:
        try:
            p = httpx.get(f"{SIM}/internal/redteam/progress", params={"scenario": sc, "after": after}, headers=h(),
                          timeout=30).json()
        except (httpx.HTTPError, ValueError) as e:
            out(f"[!] lost the simulator ({e}); retrying")
            time.sleep(2)
            continue
        el = p.get("elapsed_s", 0)
        for st in p.get("steps", []):
            if st["started"] and st["id"] not in announced:
                announced.add(st["id"])
                spec = steps.get(st["id"], {})
                tech = ", ".join(f"{t} {names.get(t, '')}".strip() for t in spec.get("techniques", [])) or "no technique"
                out("")
                out(f"[>] {mmss(el)}  step {st['id']}  ·  {tech}")
                n = (nar.get("steps") or {}).get(st["id"]) or {}
                if n.get("attacker"):
                    out(f"      attacker: {n['attacker']}")
                prm = spec.get("params", {})
                if prm.get("dataset"):
                    out(f"      replaying {prm.get('count', '?')} rows labelled '{prm.get('label')}' from {prm['dataset']}"
                        f" at {prm.get('rate_per_s', 1)}/s")
                elif spec.get("action"):
                    out(f"      action: {spec['action']} on {spec.get('target') or 'targets'}")
        for t in p.get("truths", []):
            ex = t.get("extra") or {}
            sid = t.get("step", "?")
            c = per_step.setdefault(sid, {"delivered": 0, "refused": 0})
            counts["sent"] += 1
            refused = bool(ex.get("blocked"))
            counts["refused" if refused else "delivered"] += 1
            c["refused" if refused else "delivered"] += 1
            k = shown.get(sid, 0)
            if ex.get("outcome") == "averted_by_isolation":
                out(f"[x] {mmss(el)}  TRIP AVERTED: {t.get('device_id')} was isolated in time; the breaker-open command never "
                    "reached the substation. Hospitals and pumps keep mains power.")
                continue
            if ex.get("cause") == "cyber" and ex.get("breakers"):   # the grid_trip step went through
                out(f"[!] {mmss(el)}  BREAKERS OPEN at substation {ex.get('substation')}: {ex.get('breakers')} breaker(s) tripped; "
                    "everything it supplies is now on backup power or dark")
                continue
            if refused:
                d = t.get("device_id")
                now_t = time.time()
                if d not in decoys or now_t - decoys[d][1] > 5:
                    decoys[d] = (decoy_for(d), now_t)
                dep = decoys[d][0]
                if dep.get("deployed"):
                    diverted[d] = diverted.get(d, 0) + 1
                    if diverted[d] == 1 or diverted[d] % 10 == 0:
                        try:
                            what = send_to_decoy(dep, 3, diverted[d])
                            per = dep.get("persona") or {}
                            out(f"[~] {mmss(el)}  DIVERTED to the decoy twin of {d} at {dep['host']}:{dep['port']} "
                                f"(looks like a {per.get('vendor') or ''} {per.get('class') or ''}): sent {what}; captured, "
                                "the real device is untouched")
                        except OSError as e:
                            out(f"[!] {mmss(el)}  could not reach the decoy at {dep['host']}:{dep['port']} ({e})")
                    continue
            if refused and c["refused"] <= 3:
                out(f"[x] {mmss(el)}  {t.get('device_id')}  REFUSED: the device is isolated by Karñ; the frame never "
                    "reached it")
            elif not refused and k < a.per_step:
                shown[sid] = k + 1
                fr = frame_text(ex.get("frame") or {})
                surf = ex.get("surface") or t.get("technique") or ""
                out(f"[+] {mmss(el)}  -> {t.get('device_id')}  {surf}  {fr}".rstrip() + "  (sent to ingest)")
            elif not refused and k == a.per_step:
                shown[sid] = k + 1
                out(f"      … more frames on this step are counted, not printed")
        after = p.get("next", after)
        if time.time() - last_note > 30 and p.get("status") == "running":
            last_note = time.time()
            out(f"[*] {mmss(el)}  frames so far: {counts['delivered']} sent to ingest, {counts['refused']} refused by isolation")
        if p.get("status") != "running":
            out("")
            out(RULE)
            out(f"[=] scenario {p.get('status')} after {mmss(el)}")
            for sid, c in per_step.items():
                out(f"[=]   {sid:<16} {c['delivered']:>4} sent       {c['refused']:>4} refused by isolation")
            out(f"[=] total {counts['sent']} frames: {counts['delivered']} reached their target, "
                f"{counts['refused']} were stopped by isolation")
            if diverted:
                out(f"[=] {sum(diverted.values())} frames diverted to decoy twins ({', '.join(diverted)})")
            for e in p.get("errors") or []:
                out(f"[!] {e}")
            return 0
        if time.time() - t0 > a.max_minutes * 60:
            out("[!] stopping the console (time limit); the scenario keeps its own timer")
            return 1
        time.sleep(1.0)


if __name__ == "__main__":
    sys.exit(main())
