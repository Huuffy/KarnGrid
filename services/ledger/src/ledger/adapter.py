"""LedgerAdapter: one interface over the permissioned chain.

`Web3Adapter` drives both backends through web3.py 8:
- **besu**: the 4-validator QBFT network (NLDC, RLDC-WR, RLDC-SR, CERT-In). Each org sends its transactions
  through its own validator's RPC; health counts the validators that answer and agree on the chain.
- **anvil**: Foundry Anvil, a single node with no BFT. Used for fast tests and as the disclosed on-stage
  fallback (fallback order).

Every write is simulated first with eth_call so custom-error reverts (e.g. AuditAnchor.NotContiguous) come
back by name, then signed with the org's key and sent with gas price 0 (no coin).
"""
from __future__ import annotations

import json
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

from eth_utils import keccak
from web3 import Web3
from web3.middleware import ExtraDataToPOAMiddleware
from web3.exceptions import ContractCustomError, ContractLogicError, TimeExhausted, Web3Exception

from .config import ORGS, LedgerSettings
from .keys import OrgKeys

CONTRACTS = ("OrgRegistry", "AuditAnchor", "FirmwareRegistry", "IncidentNotary", "ScanAttestation")


class LedgerOffline(Exception):
    """The chain (or the org's validator) cannot be reached."""


class LedgerRevert(Exception):
    def __init__(self, error: str, detail: str = ""):
        super().__init__(f"{error}{(': ' + detail) if detail else ''}")
        self.error = error


@dataclass
class TxResult:
    tx_hash: str
    status: str                 # final | failed | pending
    block: int | None = None
    logs: list[dict[str, Any]] = field(default_factory=list)


@dataclass
class ChainHealth:
    backend: str
    online: bool
    block: int | None
    validators_up: int
    validators_total: int
    validators: list[dict[str, Any]]
    last_block_ts: int | None
    chain_id: int | None
    bft: bool


class LedgerAdapter(Protocol):
    backend: str

    def health(self) -> ChainHealth: ...
    def chain_id(self) -> int: ...
    def genesis_hash(self) -> str: ...
    def deploy(self, org: str, name: str, *args: Any) -> str: ...
    def transact(self, org: str, name: str, address: str, fn: str, *args: Any, wait: bool = True) -> TxResult: ...
    def receipt(self, tx_hash: str, name: str | None = None, address: str | None = None) -> TxResult | None: ...
    def call(self, name: str, address: str, fn: str, *args: Any) -> Any: ...
    def address_of(self, org: str) -> str: ...
    def qbft_seals(self, number: int) -> dict[str, Any] | None: ...


class Artifacts:
    """ABIs and bytecode from `forge build` (ledger/out)."""

    def __init__(self, out_dir: Path):
        self.out = out_dir
        self._cache: dict[str, dict[str, Any]] = {}
        self._errors: dict[str, str] = {}

    def get(self, name: str) -> dict[str, Any]:
        if name not in self._cache:
            p = self.out / f"{name}.sol" / f"{name}.json"
            if not p.exists():
                raise FileNotFoundError(f"{p} missing: run `forge build` in ledger/")
            j = json.loads(p.read_text())
            self._cache[name] = {"abi": j["abi"], "bytecode": j["bytecode"]["object"]}
            for item in j["abi"]:
                if item.get("type") == "error":
                    sig = f"{item['name']}({','.join(i['type'] for i in item['inputs'])})"
                    self._errors["0x" + keccak(text=sig)[:4].hex()] = item["name"]
        return self._cache[name]

    def error_name(self, data: str) -> str:
        for n in CONTRACTS:
            self.get(n)
        return self._errors.get(data[:10].lower(), data[:10])


class Web3Adapter:
    def __init__(self, settings: LedgerSettings, keys: OrgKeys, artifacts: Artifacts | None = None):
        self.s = settings
        self.backend = settings.backend
        self.keys = keys
        self.art = artifacts or Artifacts(settings.artifacts_dir)
        self._w3: dict[str, Web3] = {}
        self._locks: dict[str, threading.Lock] = {}
        self._nonce: dict[str, int] = {}
        self._chain_id: int | None = None

    # ---------------- connections ----------------
    def w3(self, url: str | None = None) -> Web3:
        url = url or self.s.rpc_urls[0]
        if url not in self._w3:
            w = Web3(Web3.HTTPProvider(url, request_kwargs={"timeout": self.s.rpc_timeout_s}))
            # QBFT/IBFT blocks carry the validator set and commit seals in extraData (> 32 bytes)
            w.middleware_onion.inject(ExtraDataToPOAMiddleware, layer=0)
            self._w3[url] = w
        return self._w3[url]

    def _org_w3(self, org: str) -> Web3:
        """The org's own validator; if it is down, any validator that answers (QBFT gossips the tx)."""
        primary = self.s.rpc_for(org)
        for url in [primary, *[u for u in self.s.rpc_urls if u != primary]]:
            w = self.w3(url)
            try:
                w.eth.block_number
                return w
            except Exception:
                continue
        raise LedgerOffline("no validator RPC answers")

    def chain_id(self) -> int:
        if self._chain_id is None:
            try:
                self._chain_id = self._org_w3("NLDC").eth.chain_id
            except LedgerOffline:
                raise
            except Exception as e:
                raise LedgerOffline(str(e)) from None
        return self._chain_id

    def genesis_hash(self) -> str:
        try:
            return self._org_w3("NLDC").eth.get_block(0)["hash"].to_0x_hex()
        except LedgerOffline:
            raise
        except Exception as e:
            raise LedgerOffline(str(e)) from None

    def address_of(self, org: str) -> str:
        return self.keys.account(org).address

    # ---------------- health ----------------
    def health(self) -> ChainHealth:
        urls = self.s.rpc_urls[:1] if self.backend == "anvil" else self.s.rpc_urls
        vals: list[dict[str, Any]] = []
        heights: list[int] = []
        last_ts = None
        cid = None
        for i, url in enumerate(urls):
            org = ORGS[i] if self.backend != "anvil" and i < len(ORGS) else "ANVIL"
            try:
                w = self.w3(url)
                b = w.eth.get_block("latest")
                heights.append(b["number"])
                last_ts = max(last_ts or 0, b["timestamp"])
                cid = cid or w.eth.chain_id
                vals.append({"org": org, "rpc": url, "up": True, "block": b["number"]})
            except Exception:
                vals.append({"org": org, "rpc": url, "up": False, "block": None})
        up = sum(v["up"] for v in vals)
        return ChainHealth(backend=self.backend, online=up > 0, block=max(heights) if heights else None,
                           validators_up=up, validators_total=len(urls), validators=vals, last_block_ts=last_ts,
                           chain_id=cid, bft=self.backend == "besu")

    # ---------------- writes ----------------
    def _lock(self, org: str) -> threading.Lock:
        return self._locks.setdefault(org, threading.Lock())

    def _decode_revert(self, e: Exception) -> LedgerRevert:
        data = getattr(e, "data", None) or (e.args[1] if len(e.args) > 1 else None) or str(e)
        if isinstance(data, dict):
            data = data.get("data") or data.get("message") or str(data)
        data = str(data)
        if data.startswith("0x") and len(data) >= 10:
            return LedgerRevert(self.art.error_name(data), data)
        return LedgerRevert("reverted", data)

    def _send(self, org: str, w: Web3, tx: dict[str, Any]) -> str:
        acct = self.keys.account(org)
        with self._lock(org):
            pending = w.eth.get_transaction_count(acct.address, "pending")
            nonce = max(pending, self._nonce.get(org, 0))
            tx = {**tx, "from": acct.address, "nonce": nonce, "gasPrice": 0, "chainId": self.chain_id()}
            signed = acct.sign_transaction(tx)
            h = w.eth.send_raw_transaction(signed.raw_transaction)
            self._nonce[org] = nonce + 1
        return h.to_0x_hex()

    def deploy(self, org: str, name: str, *args: Any) -> str:
        a = self.art.get(name)
        w = self._org_w3(org)
        c = w.eth.contract(abi=a["abi"], bytecode=a["bytecode"])
        data = c.constructor(*args).data_in_transaction
        try:
            gas = int(w.eth.estimate_gas({"from": self.address_of(org), "data": data, "gasPrice": 0}) * 1.3)
        except (ContractLogicError, ContractCustomError) as e:
            raise self._decode_revert(e) from None
        h = self._send(org, w, {"data": data, "gas": gas})
        r = w.eth.wait_for_transaction_receipt(h, timeout=self.s.receipt_timeout_s)
        if r["status"] != 1:
            raise LedgerRevert("deploy_failed", name)
        return r["contractAddress"]

    def contract(self, name: str, address: str, w: Web3 | None = None) -> Any:
        return (w or self.w3()).eth.contract(address=Web3.to_checksum_address(address), abi=self.art.get(name)["abi"])

    def transact(self, org: str, name: str, address: str, fn: str, *args: Any, wait: bool = True) -> TxResult:
        try:
            w = self._org_w3(org)
            c = self.contract(name, address, w)
            f = getattr(c.functions, fn)(*args)
            sender = self.address_of(org)
            try:
                f.call({"from": sender})                       # simulate: reverts come back by name
                gas = int(f.estimate_gas({"from": sender, "gasPrice": 0}) * 1.3) + 10_000
            except (ContractLogicError, ContractCustomError) as e:
                raise self._decode_revert(e) from None
            h = self._send(org, w, {"to": c.address, "data": f._encode_transaction_data(), "gas": gas})
        except (LedgerRevert, LedgerOffline):
            raise
        except (Web3Exception, OSError, ValueError) as e:
            if isinstance(e, ValueError) and "revert" in str(e).lower():
                raise self._decode_revert(e) from None
            raise LedgerOffline(str(e)) from None
        except Exception as e:  # requests ConnectionError etc.
            if "connect" in type(e).__name__.lower() or "timeout" in type(e).__name__.lower():
                raise LedgerOffline(str(e)) from None
            raise
        if not wait:
            return TxResult(tx_hash=h, status="pending")
        return self.receipt(h, name, address, wait_s=self.s.receipt_timeout_s) or TxResult(tx_hash=h, status="pending")

    def receipt(self, tx_hash: str, name: str | None = None, address: str | None = None,
                wait_s: float = 0) -> TxResult | None:
        w = self._org_w3("NLDC")
        try:
            r = w.eth.wait_for_transaction_receipt(tx_hash, timeout=wait_s) if wait_s else w.eth.get_transaction_receipt(tx_hash)
        except (TimeExhausted, Web3Exception):
            return None
        except Exception:
            return None
        logs: list[dict[str, Any]] = []
        if name and address and r["status"] == 1:
            c = self.contract(name, address, w)
            for ev in c.abi:
                if ev.get("type") != "event":
                    continue
                for d in getattr(c.events, ev["name"])().process_receipt(r, errors=_DISCARD):
                    logs.append({"event": d["event"], "args": _plain(dict(d["args"]))})
        return TxResult(tx_hash=tx_hash, status="final" if r["status"] == 1 else "failed", block=r["blockNumber"],
                        logs=logs)

    def call(self, name: str, address: str, fn: str, *args: Any) -> Any:
        try:
            w = self._org_w3("NLDC")
            return getattr(self.contract(name, address, w).functions, fn)(*args).call()
        except LedgerOffline:
            raise
        except (ContractLogicError, ContractCustomError) as e:
            raise self._decode_revert(e) from None
        except Exception as e:
            raise LedgerOffline(str(e)) from None

    def qbft_seals(self, number: int) -> dict[str, Any] | None:
        """QBFT extraData = RLP[vanity, validators, vote, round, commit_seals]: the badge popover shows them."""
        if self.backend != "besu":
            return None
        try:
            import rlp
            b = self._org_w3("NLDC").eth.get_block(number)
            items = rlp.decode(bytes(b.get("proofOfAuthorityData") or b["extraData"]))
            return {"validators": ["0x" + bytes(v).hex() for v in items[1]], "round": int.from_bytes(items[3], "big"),
                    "commit_seals": len(items[4]), "block_hash": b["hash"].to_0x_hex()}
        except Exception:
            return None

    def block_hash(self, number: int, url: str | None = None) -> str | None:
        try:
            return self.w3(url).eth.get_block(number)["hash"].to_0x_hex()
        except Exception:
            return None


def _plain(v: Any) -> Any:
    if isinstance(v, (bytes, bytearray)):
        return "0x" + bytes(v).hex()
    if isinstance(v, dict):
        return {k: _plain(x) for k, x in v.items()}
    if isinstance(v, (list, tuple)):
        return [_plain(x) for x in v]
    return v


try:  # web3 log-processing error mode
    from web3.logs import DISCARD as _DISCARD
except Exception:  # pragma: no cover
    _DISCARD = None  # type: ignore[assignment]


def wait_for_block(adapter: Web3Adapter, min_height: int, timeout: float = 30) -> int:
    t = time.time() + timeout
    while time.time() < t:
        h = adapter.health()
        if h.block is not None and h.block >= min_height:
            return h.block
        time.sleep(0.5)
    raise TimeoutError(f"chain did not reach block {min_height}")
