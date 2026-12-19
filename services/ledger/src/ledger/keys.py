"""Per-org ledger signing keys (secp256k1) and the Ed25519 audit-checkpoint key.

Org and vendor keys are stored AES-256-GCM encrypted with karna_security.fieldcrypto under store/keys
(git-ignored); the field name binds each ciphertext to its org. Keys never leave this service, and nothing
personal is ever signed onto the chain.
"""
from __future__ import annotations

import json
import os
import threading
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from eth_account import Account
from eth_account.signers.local import LocalAccount

from karna_security.fieldcrypto import FieldCrypto


class OrgKeys:
    def __init__(self, keys_dir: Path):
        self.dir = keys_dir / "ledger"
        self.dir.mkdir(parents=True, exist_ok=True)
        self.path = self.dir / "org_keys.json"
        self.crypto = FieldCrypto.from_dir(keys_dir)
        self._lock = threading.Lock()
        self._cache: dict[str, LocalAccount] = {}

    def _load(self) -> dict[str, str]:
        return json.loads(self.path.read_text()) if self.path.exists() else {}

    def account(self, org: str) -> LocalAccount:
        """Org (or vendor) account; created on first use."""
        with self._lock:
            if org in self._cache:
                return self._cache[org]
            data = self._load()
            if org in data:
                key = self.crypto.decrypt(data[org], f"ledger-key:{org}")
            else:
                key = "0x" + os.urandom(32).hex()
                data[org] = self.crypto.encrypt(key, f"ledger-key:{org}")
                tmp = self.path.with_suffix(".tmp")
                tmp.write_text(json.dumps(data, indent=1))
                os.replace(tmp, self.path)
            acct = Account.from_key(key)
            self._cache[org] = acct
            return acct

    def known(self) -> list[str]:
        return sorted(self._load())


class CheckpointSigner:
    """Ed25519 key that signs audit checkpoints; SHA-256(signature) goes on chain as sigHash."""

    def __init__(self, keys_dir: Path):
        p = keys_dir / "ledger" / "checkpoint_ed25519.pem"
        p.parent.mkdir(parents=True, exist_ok=True)
        if not p.exists():
            k = Ed25519PrivateKey.generate()
            p.write_bytes(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                          serialization.NoEncryption()))
        loaded = serialization.load_pem_private_key(p.read_bytes(), password=None)
        assert isinstance(loaded, Ed25519PrivateKey)
        self._key: Ed25519PrivateKey = loaded

    def sign(self, message: bytes) -> bytes:
        return self._key.sign(message)

    def public_hex(self) -> str:
        return self._key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()

    def verify(self, sig: bytes, message: bytes) -> bool:
        try:
            self._key.public_key().verify(sig, message)
            return True
        except Exception:
            return False
