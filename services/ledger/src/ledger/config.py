"""Ledger settings (env prefix KARNA_LEDGER_). The backend is chosen by config; the rest of Karna never changes."""
from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict

from karna_common.settings import ROOT

# The four validator orgs, in founder order. Their RPC endpoints follow scripts/besu-4node.ps1.
ORGS: tuple[str, ...] = ("NLDC", "RLDC-WR", "RLDC-SR", "CERT-IN")
ORG_ROLE = {"NLDC": 1, "RLDC-WR": 2, "RLDC-SR": 2, "CERT-IN": 4}   # OrgRegistry.Role
LOG_ID = "karna-oltp"                                               # AuditAnchor logId of store/oltp.sqlite


class LedgerSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="KARNA_LEDGER_", env_file=ROOT / ".env", extra="ignore")

    backend: str = "besu"                    # besu | anvil
    # one RPC per org (Besu: each org writes through its own validator). Anvil: one URL used for all.
    rpc_urls: list[str] = ["http://127.0.0.1:8545", "http://127.0.0.1:8546", "http://127.0.0.1:8547",
                           "http://127.0.0.1:8548"]
    artifacts_dir: Path = ROOT / "ledger" / "out"
    checkpoint_interval_s: int = 300         # 5 min for the demo; 3600 in a quiet deployment
    jobs_enabled: bool = True                # audit checkpoint + reconcile loops
    nats_url: str = "nats://127.0.0.1:4222"
    nats_enabled: bool = True
    receipt_timeout_s: float = 30.0
    rpc_timeout_s: float = 5.0

    def rpc_for(self, org: str) -> str:
        if self.backend == "anvil" or len(self.rpc_urls) == 1:
            return self.rpc_urls[0]
        return self.rpc_urls[ORGS.index(org)] if org in ORGS else self.rpc_urls[0]


@lru_cache
def get_ledger_settings() -> LedgerSettings:
    return LedgerSettings()
