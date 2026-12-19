"""Minimal MQTT 3.1.1 wire helpers for the decoy-touch attack step (no client library: one CONNECT packet)."""
from __future__ import annotations

import struct


def _s(x: str) -> bytes:
    b = x.encode()
    return struct.pack(">H", len(b)) + b


def connect_packet(client_id: str, username: str | None = None, password: str | None = None) -> bytes:
    flags = 0x02 | (0x80 if username else 0) | (0x40 if password else 0)
    body = _s("MQTT") + bytes([4, flags]) + struct.pack(">H", 60) + _s(client_id)
    body += (_s(username) if username else b"") + (_s(password) if password else b"")
    return bytes([0x10, len(body)]) + body
