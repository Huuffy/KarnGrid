"""Low-interaction protocol decoys on asyncio. Conpot/Cowrie are Linux-first and Docker is not allowed, so
these are Karna's own, native and small:

- Telnet (2323): BusyBox-style login (the Mirai lure). Default credentials "work" and land in a fake shell that
  answers the commands botnet loaders run; every credential and command is recorded.
- Modbus/TCP (5020): MBAP parser; FC 1/2/3/4 return a plausible FRTU register map, FC 5/6/15/16 writes are
  acknowledged and recorded (FrostyGoop-style setpoint writes), anything else gets exception 01.
- MQTT (1884): a fake meter broker (MQTT 3.1.1 CONNECT/CONNACK, SUBSCRIBE/SUBACK, PUBLISH, PINGREQ). It publishes
  `meter/<honeytoken meter id>/kwh` to subscribers. A CONNECT with a honeytoken HES credential is a honeytoken touch.
- IEC 60870-5-104 (2404): STARTDT/TESTFR handshakes; I-frame ASDU type ids are recorded (45 C_SC_NA_1, 46 C_DC,
  48–50 C_SE setpoints, 100 interrogation …) and acknowledged with S-frames.

Every connection is a touch on first contact (published immediately), honeytoken use is a second touch, and the
session summary is published when it closes. Listeners bind 127.0.0.0/8 only and cap input per session.
"""
from __future__ import annotations

import asyncio
import struct
import time
from typing import Any, Callable

import structlog

from .domain import Decoy, Honeytokens, TouchRecorder

log = structlog.get_logger("decoy")
MAX_BYTES = 16_384
IDLE_S = 60
MIRAI_CREDS = {("root", "xc3511"), ("root", "vizxv"), ("admin", "admin"), ("root", "admin"), ("root", "888888"),
               ("root", "default"), ("support", "support"), ("root", "root"), ("admin", "password"), ("root", "12345")}
BUSYBOX = {"enable": "", "system": "", "shell": "", "sh": "", "linuxshell": "",
           "cat /proc/cpuinfo": "processor\t: 0\nmodel name\t: ARMv7 Processor rev 5 (v7l)\nHardware\t: Generic AM33XX",
           "uname -a": "Linux frtu 3.10.14 #1 PREEMPT armv7l GNU/Linux",
           "/bin/busybox": "BusyBox v1.22.1 (2019-03-11 10:13:45 IST) multi-call binary.",
           "ps": "  PID USER       VSZ STAT COMMAND\n    1 root      1640 S    init\n  412 root      2780 S    iec104d",
           "id": "uid=0(root) gid=0(root)", "ls": "bin  dev  etc  lib  proc  tmp  usr  var", "pwd": "/"}
ASDU_NAMES = {45: "C_SC_NA_1", 46: "C_DC_NA_1", 47: "C_RC_NA_1", 48: "C_SE_NA_1", 49: "C_SE_NB_1", 50: "C_SE_NC_1",
              58: "C_SC_TA_1", 100: "C_IC_NA_1", 101: "C_CI_NA_1", 102: "C_RD_NA_1", 103: "C_CS_NA_1",
              105: "C_RP_NA_1"}


class Session:
    def __init__(self, decoy: Decoy, protocol: str, peer: str, rec: TouchRecorder):
        self.decoy, self.protocol, self.peer, self.rec = decoy, protocol, peer, rec
        self.t0 = time.time()
        self.bytes = 0
        self.detail: dict[str, Any] = {"events": []}

    def first(self, techniques: list[str]) -> None:
        self.rec.touch(self.decoy, self.protocol, self.peer, {"phase": "connect", "techniques": techniques}, t0=self.t0)

    def note(self, **kv: Any) -> None:
        if len(self.detail["events"]) < 200:
            self.detail["events"].append(kv)

    def close(self) -> None:
        self.detail |= {"duration_s": round(time.time() - self.t0, 2), "bytes": self.bytes}
        self.rec.publish(f"decoy.session.{self.protocol}", {"decoy_id": self.decoy.decoy_id, "protocol": self.protocol,
                                                            "src": self.peer, "detail": self.detail},
                         self.decoy.region, self.decoy.sldc_code)


async def _read(reader: asyncio.StreamReader, n: int, s: Session) -> bytes:
    data = await asyncio.wait_for(reader.read(n), timeout=IDLE_S)
    s.bytes += len(data)
    if s.bytes > MAX_BYTES:
        raise ConnectionError("input cap")
    return data


async def _readline(reader: asyncio.StreamReader, s: Session) -> str:
    data = await asyncio.wait_for(reader.readline(), timeout=IDLE_S)
    s.bytes += len(data)
    if not data or s.bytes > MAX_BYTES:
        raise ConnectionError("closed")
    return data.decode(errors="replace").strip()


# ---------------------------------------------------------------- telnet
def telnet_handler(decoy: Decoy, rec: TouchRecorder, tokens: Honeytokens):
    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = "%s:%s" % writer.get_extra_info("peername")[:2]
        s = Session(decoy, "telnet", peer, rec)
        s.first(["T0886", "T0883"])
        try:
            writer.write(b"\r\nfrtu login: ")
            await writer.drain()
            for attempt in range(3):
                user = await _readline(reader, s)
                writer.write(b"Password: ")
                await writer.drain()
                pw = await _readline(reader, s)
                s.note(kind="login", user=user[:64], password=pw[:64])
                ht = tokens.match_credential(user, pw)
                if ht:
                    rec.touch(decoy, "telnet", peer, {"phase": "honeytoken_login", "user": user,
                                                      "password_matched": ht["password_matched"],
                                                      "techniques": ["T0859"]}, honeytoken=ht)
                if (user, pw) in MIRAI_CREDS or ht:
                    s.note(kind="login_ok", user=user, default_credential=(user, pw) in MIRAI_CREDS)
                    break
                writer.write(b"Login incorrect\r\n\r\nfrtu login: ")
                await writer.drain()
            else:
                return
            writer.write(b"\r\n\r\nBusyBox v1.22.1 built-in shell (ash)\r\n# ")
            await writer.drain()
            for _ in range(50):
                cmd = await _readline(reader, s)
                s.note(kind="cmd", cmd=cmd[:200])
                ht = tokens.match_text(cmd)
                if ht:
                    rec.touch(decoy, "telnet", peer, {"phase": "honeytoken_in_command", "techniques": ["T0859"]},
                              honeytoken=ht)
                out = BUSYBOX.get(cmd.split(";")[0].strip(), f"sh: {cmd.split(' ')[0][:32]}: not found")
                writer.write((out + "\r\n# ").encode())
                await writer.drain()
        except (ConnectionError, asyncio.TimeoutError, asyncio.IncompleteReadError, OSError):
            pass
        finally:
            s.close()
            writer.close()
    return handle


# ---------------------------------------------------------------- modbus
def modbus_handler(decoy: Decoy, rec: TouchRecorder, tokens: Honeytokens, register: Callable[[int], int]):
    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = "%s:%s" % writer.get_extra_info("peername")[:2]
        s = Session(decoy, "modbus", peer, rec)
        s.first(["T0861", "T0888"])
        try:
            for _ in range(200):
                hdr = await reader.readexactly(7)
                tid, pid, length, unit = struct.unpack(">HHHB", hdr)
                body = await reader.readexactly(max(0, min(length - 1, 260)))
                s.bytes += 7 + len(body)
                if s.bytes > MAX_BYTES or not body:
                    break
                fc = body[0]
                if fc in (1, 2, 3, 4) and len(body) >= 5:
                    addr, qty = struct.unpack(">HH", body[1:5])
                    qty = max(1, min(qty, 125))
                    s.note(kind="read", fc=fc, addr=addr, qty=qty)
                    if fc in (3, 4):
                        payload = b"".join(struct.pack(">H", register(addr + i) & 0xFFFF) for i in range(qty))
                    else:
                        payload = bytes((qty + 7) // 8)
                    pdu = bytes([fc, len(payload)]) + payload
                elif fc in (5, 6) and len(body) >= 5:
                    addr, val = struct.unpack(">HH", body[1:5])
                    s.note(kind="write", fc=fc, addr=addr, value=val)
                    rec.touch(decoy, "modbus", peer, {"phase": "write", "fc": fc, "addr": addr, "value": val,
                                                      "techniques": ["T0836", "T1692.001"]})
                    pdu = body[:5]
                elif fc in (15, 16) and len(body) >= 5:
                    addr, qty = struct.unpack(">HH", body[1:5])
                    s.note(kind="write_multiple", fc=fc, addr=addr, qty=qty)
                    rec.touch(decoy, "modbus", peer, {"phase": "write", "fc": fc, "addr": addr, "qty": qty,
                                                      "techniques": ["T0836", "T1692.001"]})
                    pdu = body[:5]
                else:
                    s.note(kind="unsupported", fc=fc)
                    pdu = bytes([fc | 0x80, 0x01])
                writer.write(struct.pack(">HHHB", tid, pid, len(pdu) + 1, unit) + pdu)
                await writer.drain()
        except (asyncio.IncompleteReadError, ConnectionError, asyncio.TimeoutError, OSError):
            pass
        finally:
            s.close()
            writer.close()
    return handle


# ---------------------------------------------------------------- mqtt (fake meter broker)
def _remaining_length(buf: bytes, i: int) -> tuple[int, int]:
    mult, val = 1, 0
    for _ in range(4):
        b = buf[i]
        i += 1
        val += (b & 127) * mult
        if not b & 128:
            break
        mult *= 128
    return val, i


def _mqtt_str(b: bytes, i: int) -> tuple[str, int]:
    n = struct.unpack(">H", b[i:i + 2])[0]
    return b[i + 2:i + 2 + n].decode(errors="replace"), i + 2 + n


def parse_connect(body: bytes) -> dict[str, Any]:
    proto, i = _mqtt_str(body, 0)
    level, flags = body[i], body[i + 1]
    i += 4  # level, flags, keepalive
    client_id, i = _mqtt_str(body, i)
    out = {"protocol": proto, "level": level, "client_id": client_id}
    if flags & 0x04:
        _t, i = _mqtt_str(body, i)
        _m, i = _mqtt_str(body, i)
    if flags & 0x80:
        out["username"], i = _mqtt_str(body, i)
    if flags & 0x40:
        out["password"], i = _mqtt_str(body, i)
    return out


def mqtt_connect_packet(client_id: str, username: str | None = None, password: str | None = None) -> bytes:
    def s(x: str) -> bytes:
        b = x.encode()
        return struct.pack(">H", len(b)) + b
    flags = 0x02 | (0x80 if username else 0) | (0x40 if password else 0)
    vh = s("MQTT") + bytes([4, flags]) + struct.pack(">H", 60)
    pl = s(client_id) + (s(username) if username else b"") + (s(password) if password else b"")
    body = vh + pl
    return bytes([0x10, len(body)]) + body


def mqtt_handler(decoy: Decoy, rec: TouchRecorder, tokens: Honeytokens, meter_reading: Callable[[str], float]):
    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = "%s:%s" % writer.get_extra_info("peername")[:2]
        s = Session(decoy, "mqtt", peer, rec)
        s.first(["T0869", "T0883"])
        ht_meters: list[str] = []
        t = tokens.for_sldc(decoy.sldc_code) if decoy.sldc_code else None
        if t:
            import json
            ht_meters = json.loads(t["meter_ids"] or "[]")
        try:
            subscribed = False
            for _ in range(200):
                h = await reader.readexactly(1)
                lenbytes = b""
                while True:
                    b = await reader.readexactly(1)
                    lenbytes += b
                    if not b[0] & 128 or len(lenbytes) == 4:
                        break
                n, _ = _remaining_length(lenbytes, 0)
                body = await reader.readexactly(min(n, 4096))
                s.bytes += 1 + len(lenbytes) + len(body)
                if s.bytes > MAX_BYTES:
                    break
                ptype = h[0] >> 4
                if ptype == 1:
                    c = parse_connect(body)
                    s.note(kind="connect", client_id=c.get("client_id"), username=c.get("username"))
                    ht = tokens.match_credential(c.get("username"), c.get("password"))
                    if ht:
                        rec.touch(decoy, "mqtt", peer, {"phase": "honeytoken_login", "user": c.get("username"),
                                                        "password_matched": ht["password_matched"],
                                                        "techniques": ["T0859"]}, honeytoken=ht)
                    writer.write(b"\x20\x02\x00\x00")
                elif ptype == 8:
                    pid = body[:2]
                    topic, _ = _mqtt_str(body, 2)
                    s.note(kind="subscribe", topic=topic[:128])
                    writer.write(b"\x90\x03" + pid + b"\x00")
                    subscribed = True
                elif ptype == 3:
                    topic, i = _mqtt_str(body, 0)
                    s.note(kind="publish", topic=topic[:128], size=len(body) - i)
                    ht = tokens.match_text(topic + body[i:].decode(errors="replace"))
                    if ht:
                        rec.touch(decoy, "mqtt", peer, {"phase": "honeytoken_meter_id", "topic": topic,
                                                        "techniques": ["T0859"]}, honeytoken=ht)
                elif ptype == 12:
                    writer.write(b"\xd0\x00")
                elif ptype == 14:
                    break
                if subscribed:
                    for m in ht_meters:
                        topic = f"meter/{m}/kwh".encode()
                        payload = f"{meter_reading(m):.3f}".encode()
                        vh = struct.pack(">H", len(topic)) + topic
                        writer.write(bytes([0x30, len(vh) + len(payload)]) + vh + payload)
                await writer.drain()
        except (asyncio.IncompleteReadError, ConnectionError, asyncio.TimeoutError, OSError, IndexError,
                struct.error):
            pass
        finally:
            s.close()
            writer.close()
    return handle


# ---------------------------------------------------------------- IEC 60870-5-104
def iec104_handler(decoy: Decoy, rec: TouchRecorder, tokens: Honeytokens):
    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = "%s:%s" % writer.get_extra_info("peername")[:2]
        s = Session(decoy, "iec104", peer, rec)
        s.first(["T0846", "T0888"])
        recv_seq = 0
        try:
            for _ in range(500):
                start = await reader.readexactly(1)
                if start != b"\x68":
                    break
                ln = (await reader.readexactly(1))[0]
                apdu = await reader.readexactly(ln)
                s.bytes += 2 + ln
                if s.bytes > MAX_BYTES or ln < 4:
                    break
                c1 = apdu[0]
                if c1 & 0x01 == 0:                       # I-frame
                    recv_seq += 1
                    tid = apdu[4] if ln > 4 else None
                    name = ASDU_NAMES.get(tid or -1, str(tid))
                    s.note(kind="asdu", type_id=tid, name=name)
                    if tid in (45, 46, 47, 48, 49, 50, 58, 105):
                        rec.touch(decoy, "iec104", peer, {"phase": "control_command", "type_id": tid, "asdu": name,
                                                          "techniques": ["T1692.001", "T0831"]})
                    writer.write(b"\x68\x04\x01\x00" + struct.pack("<H", (recv_seq << 1) & 0xFFFF))
                elif c1 & 0x03 == 0x03:                  # U-frame
                    if c1 & 0x04:                        # STARTDT act
                        writer.write(b"\x68\x04\x0b\x00\x00\x00")
                    elif c1 & 0x40:                      # TESTFR act
                        writer.write(b"\x68\x04\x83\x00\x00\x00")
                    elif c1 & 0x10:                      # STOPDT act
                        writer.write(b"\x68\x04\x23\x00\x00\x00")
                    s.note(kind="u_frame", ctrl=c1)
                await writer.drain()
        except (asyncio.IncompleteReadError, ConnectionError, asyncio.TimeoutError, OSError):
            pass
        finally:
            s.close()
            writer.close()
    return handle


async def start_listeners(decoys: list[Decoy], rec: TouchRecorder, tokens: Honeytokens,
                          register: Callable[[int], int], meter_reading: Callable[[str], float]) -> list[asyncio.Server]:
    servers = []
    for d in decoys:
        if not d.host.startswith("127."):
            raise RuntimeError(f"decoy {d.decoy_id} would bind {d.host}: loopback only")
        for proto, factory in (("telnet", lambda d=d: telnet_handler(d, rec, tokens)),
                               ("modbus", lambda d=d: modbus_handler(d, rec, tokens, register)),
                               ("mqtt", lambda d=d: mqtt_handler(d, rec, tokens, meter_reading)),
                               ("iec104", lambda d=d: iec104_handler(d, rec, tokens))):
            port = d.ports.get(proto)
            if not port:
                continue
            try:
                servers.append(await asyncio.start_server(factory(), host=d.host, port=port, limit=MAX_BYTES))
            except OSError as e:
                log.warning("decoy_bind_failed", decoy=d.decoy_id, proto=proto, host=d.host, port=port, error=str(e))
    return servers
