"""Settings shared by every service. Environment variables use the KARNA_ prefix."""
from __future__ import annotations

import tomllib
from functools import lru_cache
from pathlib import Path
from typing import Any

from pydantic_settings import BaseSettings, SettingsConfigDict

ROOT = Path(__file__).resolve().parents[4]  # libs/common/src/karna_common -> repo root

SERVICE_PORTS = {
    "gateway": 8000, "identity": 8001, "assets": 8002, "ingest": 8003, "alerts": 8004, "incidents": 8005,
    "maintenance": 8006, "cyber": 8007, "risk_ml": 8008, "compliance": 8009, "realtime": 8010, "ledger": 8011,
    "connectors": 8012, "devsecops": 8013, "intel": 8014, "decoy": 8015, "store": 8016,
    "sentinel": 8017, "judge": 8018, "simulator": 8088,
}


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="KARNA_", env_file=ROOT / ".env", extra="ignore")

    env: str = "dev"                       # dev | test | prod
    demo_accounts_enabled: bool = True
    root: Path = ROOT
    lake_db: Path = ROOT / "store" / "karna.duckdb"
    # Under karna.py each service gets its own SQLite file (KARNA_SERVICE=<name>) so services never contend for one
    # write lock; the hash-chained audit log is shared in audit_db. Tests set KARNA_OLTP_DB / pass explicit paths.
    oltp_db: Path = ROOT / "store" / "oltp" / f"{__import__('os').environ.get('KARNA_SERVICE', 'shared')}.sqlite"
    audit_db: Path = ROOT / "store" / "audit.sqlite"
    snapshots_dir: Path = ROOT / "store" / "snapshots"   # CURRENT -> karna_<ts>.duckdb (read-only views)
    live_dir: Path = ROOT / "store" / "live"             # live partitions written only by the store service
    keys_dir: Path = ROOT / "store" / "keys"
    identity_url: str = "http://127.0.0.1:8001"
    rt_cookie_path: str = "/api/identity/auth"  # browser-visible path of identity's /auth routes via the gateway
    # paths older builds used for the refresh cookie; a browser that kept one sends it too and it must be cleared
    rt_cookie_stale_paths: list[str] = ["/", "/api", "/auth", "/api/identity", "/identity/auth"]
    allowed_origins: list[str] = ["http://localhost:8081", "http://127.0.0.1:8081", "http://localhost:8000",
                                  "http://127.0.0.1:8000", "https://localhost:8443"]
    duckdb_memory_limit: str = "1GB"
    duckdb_threads: int = 2

    @property
    def is_prod(self) -> bool:
        return self.env == "prod"


@lru_cache
def get_settings() -> Settings:
    return Settings()


def load_toml(name: str) -> dict[str, Any]:
    """Load config/<name>.toml (thresholds, rbac, backup_hours …). Config, never code, holds these values."""
    with open(ROOT / "config" / f"{name}.toml", "rb") as f:
        return tomllib.load(f)
