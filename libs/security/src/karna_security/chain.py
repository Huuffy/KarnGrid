"""Hash chain for the append-only audit log and Merkle roots for evidence.

entry_hash = SHA-256( prev_hash || canonical_json(entry) ), genesis prev_hash = 64 zeros.
"""
from __future__ import annotations

import hashlib
import json
from typing import Any, Iterable

GENESIS = "0" * 64


def canonical(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str).encode()


def link(prev_hash: str, entry: dict[str, Any]) -> str:
    return hashlib.sha256(prev_hash.encode() + canonical(entry)).hexdigest()


def verify_chain(rows: Iterable[tuple[dict[str, Any], str, str]]) -> tuple[bool, int | None]:
    """rows: (entry, prev_hash, hash) in sequence order. Returns (ok, index of first broken row)."""
    prev = GENESIS
    for i, (entry, prev_hash, h) in enumerate(rows):
        if prev_hash != prev or link(prev_hash, entry) != h:
            return False, i
        prev = h
    return True, None


def merkle_root(leaves_hex: list[str]) -> str:
    """Bitcoin-style Merkle root over hex SHA-256 leaves (odd node duplicated). Empty -> GENESIS."""
    if not leaves_hex:
        return GENESIS
    level = [bytes.fromhex(h) for h in leaves_hex]
    while len(level) > 1:
        if len(level) % 2:
            level.append(level[-1])
        level = [hashlib.sha256(level[i] + level[i + 1]).digest() for i in range(0, len(level), 2)]
    return level[0].hex()
