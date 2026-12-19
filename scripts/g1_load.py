"""Gate G1 load: deploy the Karna contracts on the 4-node Besu network and send 1 tx/s for N minutes,
sampling every Besu JVM's RSS (working set) once a minute. Writes store/run/g1_samples.json.

Run: .venv\\Scripts\\python -I scripts\\g1_load.py --minutes 30 [--rpc http://127.0.0.1:8545]
"""
from __future__ import annotations

import argparse
import json
import os
import time
from pathlib import Path

import psutil
from eth_account import Account
from web3 import Web3

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "ledger" / "out"


def artifact(name: str) -> tuple[list, str]:
    j = json.loads((OUT / f"{name}.sol" / f"{name}.json").read_text())
    return j["abi"], j["bytecode"]["object"]


def besu_rss() -> dict[str, int]:
    res: dict[str, int] = {}
    for p in psutil.process_iter(["name", "cmdline", "memory_info"]):
        try:
            if (p.info["name"] or "").lower() != "java.exe":
                continue
            cmd = " ".join(p.info["cmdline"] or [])
            for org in ("NLDC", "RLDC-WR", "RLDC-SR", "CERT-IN"):
                if f"store\\besu\\{org}\\data" in cmd or f"store/besu/{org}/data" in cmd:
                    res[org] = p.info["memory_info"].rss
        except (psutil.Error, TypeError):
            continue
    return res


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--minutes", type=float, default=30)
    ap.add_argument("--rpc", default="http://127.0.0.1:8545")
    a = ap.parse_args()
    w3 = Web3(Web3.HTTPProvider(a.rpc, request_kwargs={"timeout": 10}))
    acct = Account.from_key(os.urandom(32))
    chain_id = w3.eth.chain_id
    nonce = 0

    def send(tx: dict) -> str:
        nonlocal nonce
        tx |= {"from": acct.address, "nonce": nonce, "gasPrice": 0, "chainId": chain_id}
        tx.setdefault("gas", 3_000_000)
        h = w3.eth.send_raw_transaction(acct.sign_transaction(tx).raw_transaction)
        nonce += 1
        return h

    def deploy(name: str, *args) -> str:
        abi, code = artifact(name)
        tx = w3.eth.contract(abi=abi, bytecode=code).constructor(*args).build_transaction(
            {"from": acct.address, "nonce": nonce, "gasPrice": 0, "gas": 6_000_000})
        h = send({k: tx[k] for k in ("data", "gas")})
        r = w3.eth.wait_for_transaction_receipt(h, timeout=60)
        assert r.status == 1, name
        return r.contractAddress

    reg = deploy("OrgRegistry", [acct.address], [b"G1-LOAD".ljust(32, b"\0")], [1])
    anchor_addr = deploy("AuditAnchor", reg)
    anchor = w3.eth.contract(address=anchor_addr, abi=artifact("AuditAnchor")[0])
    log_id = b"g1-load".ljust(32, b"\0")
    samples, seq, sent, t0 = [], 0, 0, time.time()
    end = t0 + a.minutes * 60
    next_sample = t0
    last_hash = None
    while time.time() < end:
        tick = time.time()
        tx = anchor.functions.anchor(log_id, seq + 1, seq + 10, os.urandom(32), os.urandom(32), os.urandom(32)).build_transaction(
            {"from": acct.address, "nonce": nonce, "gasPrice": 0, "gas": 400_000})
        last_hash = send({k: tx[k] for k in ("data", "gas", "to")})
        seq += 10
        sent += 1
        if tick >= next_sample:
            rss = besu_rss()
            s = {"t_min": round((tick - t0) / 60, 2), "block": w3.eth.block_number, "sent": sent,
                 "rss_mb": {k: round(v / 2**20) for k, v in rss.items()}, "total_mb": round(sum(rss.values()) / 2**20)}
            samples.append(s)
            print(json.dumps(s), flush=True)
            next_sample += 60
        time.sleep(max(0.0, 1.0 - (time.time() - tick)))
    r = w3.eth.wait_for_transaction_receipt(last_hash, timeout=60)
    mined = anchor.functions.countFor(log_id).call()
    rss = besu_rss()
    final = {"minutes": a.minutes, "sent": sent, "mined_anchors": mined, "last_status": r.status,
             "block": w3.eth.block_number, "rss_mb": {k: round(v / 2**20) for k, v in rss.items()},
             "total_mb": round(sum(rss.values()) / 2**20),
             "peak_total_mb": max([s["total_mb"] for s in samples] + [round(sum(rss.values()) / 2**20)])}
    print(json.dumps(final), flush=True)
    (ROOT / "store" / "run").mkdir(parents=True, exist_ok=True)
    (ROOT / "store" / "run" / "g1_samples.json").write_text(json.dumps({"samples": samples, "final": final}, indent=1))
    return 0 if mined == sent and final["total_mb"] <= 2560 else 1


if __name__ == "__main__":
    raise SystemExit(main())
