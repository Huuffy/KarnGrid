"""AES-256-GCM field encryption with a blind index (crew PII, TOTP secrets).

Ciphertext format: base64url( nonce(12) || ciphertext+tag ), with the field name as associated data so a
value cannot be moved between columns. The blind index is HMAC-SHA256 under a separate key.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import os
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


class FieldCrypto:
    def __init__(self, enc_key: bytes, index_key: bytes):
        if len(enc_key) != 32 or len(index_key) != 32:
            raise ValueError("keys must be 32 bytes")
        self._aead = AESGCM(enc_key)
        self._index_key = index_key

    @classmethod
    def from_dir(cls, directory: Path) -> "FieldCrypto":
        """Load or create store/keys/field.key (64 random bytes: enc || index)."""
        directory.mkdir(parents=True, exist_ok=True)
        p = directory / "field.key"
        if not p.exists():
            p.write_bytes(os.urandom(64))
            try:
                os.chmod(p, 0o600)
            except OSError:
                pass
        raw = p.read_bytes()
        return cls(raw[:32], raw[32:64])

    def encrypt(self, plaintext: str, field: str) -> str:
        nonce = os.urandom(12)
        ct = self._aead.encrypt(nonce, plaintext.encode(), field.encode())
        return base64.urlsafe_b64encode(nonce + ct).decode()

    def decrypt(self, token: str, field: str) -> str:
        raw = base64.urlsafe_b64decode(token)
        return self._aead.decrypt(raw[:12], raw[12:], field.encode()).decode()

    def blind_index(self, value: str, field: str) -> str:
        return hmac.new(self._index_key, f"{field}:{value.strip().lower()}".encode(), hashlib.sha256).hexdigest()


def mask_phone(phone: str) -> str:
    digits = [c for c in phone if c.isdigit()]
    return "•" * max(0, len(digits) - 3) + "".join(digits[-3:]) if digits else ""
