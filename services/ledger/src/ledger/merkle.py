"""Merkle proofs compatible with karna_security.chain.merkle_root (SHA-256, odd node duplicated)."""
from __future__ import annotations

import hashlib

from karna_security.chain import merkle_root

__all__ = ["merkle_root", "proof", "verify_proof"]


def proof(leaves_hex: list[str], index: int) -> list[tuple[str, str]]:
    """Sibling path for leaf `index`: [(side, sibling_hex)] with side 'L' or 'R' (the sibling's side)."""
    if not 0 <= index < len(leaves_hex):
        raise IndexError(index)
    level = [bytes.fromhex(h) for h in leaves_hex]
    path: list[tuple[str, str]] = []
    i = index
    while len(level) > 1:
        if len(level) % 2:
            level.append(level[-1])
        sib = i ^ 1
        path.append(("L" if sib < i else "R", level[sib].hex()))
        level = [hashlib.sha256(level[k] + level[k + 1]).digest() for k in range(0, len(level), 2)]
        i //= 2
    return path


def verify_proof(leaf_hex: str, path: list[tuple[str, str]], root_hex: str) -> bool:
    h = bytes.fromhex(leaf_hex)
    for side, sib in path:
        s = bytes.fromhex(sib)
        h = hashlib.sha256(s + h if side == "L" else h + s).digest()
    return h.hex() == root_hex.removeprefix("0x").lower()
