"""Identity tables in the shared SQLite OLTP store (prefix id_)."""
from __future__ import annotations

import sqlite3
from typing import Any

from karna_common.oltp import Oltp

DDL = """
CREATE TABLE IF NOT EXISTS id_user (
  username       TEXT PRIMARY KEY,
  display_name   TEXT NOT NULL,
  grp            TEXT NOT NULL CHECK (grp IN ('admin','act','field','audit')),
  scope_level    TEXT NOT NULL CHECK (scope_level IN ('national','region','area')),
  scope_code     TEXT NOT NULL,
  scope_region   TEXT,
  pw_hash        TEXT NOT NULL,
  mfa_secret_enc TEXT,
  totp_last_step INTEGER,
  is_demo        INTEGER NOT NULL DEFAULT 0,
  disabled       INTEGER NOT NULL DEFAULT 0,
  failed_count   INTEGER NOT NULL DEFAULT 0,
  locked_until   REAL NOT NULL DEFAULT 0,
  created_by     TEXT,
  created_at     REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS id_demo_card (      -- dev/demo only: plaintext shown on picker cards
  username TEXT PRIMARY KEY REFERENCES id_user(username) ON DELETE CASCADE,
  password TEXT NOT NULL,
  totp_uri TEXT
);
CREATE TABLE IF NOT EXISTS id_recovery_code (
  username  TEXT NOT NULL REFERENCES id_user(username) ON DELETE CASCADE,
  code_hash TEXT NOT NULL,
  used_at   REAL,
  PRIMARY KEY (username, code_hash)
);
CREATE TABLE IF NOT EXISTS id_session (
  sid            TEXT PRIMARY KEY,
  username       TEXT NOT NULL REFERENCES id_user(username) ON DELETE CASCADE,
  created_at     REAL NOT NULL,
  last_seen      REAL NOT NULL,
  abs_expiry     REAL NOT NULL,
  idle_s         REAL NOT NULL,
  client         TEXT NOT NULL,
  device_id      TEXT,
  user_agent     TEXT,
  ip             TEXT,
  amr            TEXT NOT NULL,
  revoked_at     REAL,
  revoked_reason TEXT
);
CREATE INDEX IF NOT EXISTS id_session_user ON id_session(username);
CREATE TABLE IF NOT EXISTS id_refresh (
  token_hash  TEXT PRIMARY KEY,
  sid         TEXT NOT NULL REFERENCES id_session(sid) ON DELETE CASCADE,
  parent_hash TEXT,
  issued_at   REAL NOT NULL,
  used_at     REAL
);
CREATE INDEX IF NOT EXISTS id_refresh_sid ON id_refresh(sid);
CREATE TABLE IF NOT EXISTS id_ws_ticket (
  ticket_hash TEXT PRIMARY KEY,
  username    TEXT NOT NULL,
  claims      TEXT NOT NULL,
  expires_at  REAL NOT NULL,
  used_at     REAL
);
"""


class IdentityRepo:
    def __init__(self, oltp: Oltp):
        self.oltp = oltp
        oltp.migrate(DDL)

    @property
    def c(self) -> sqlite3.Connection:
        return self.oltp.con()

    def user(self, username: str) -> dict[str, Any] | None:
        r = self.c.execute("SELECT * FROM id_user WHERE username = ?", (username,)).fetchone()
        return dict(r) if r else None

    def users(self) -> list[dict[str, Any]]:
        return [dict(r) for r in self.c.execute("SELECT * FROM id_user ORDER BY username")]

    def upsert_user(self, u: dict[str, Any]) -> None:
        cols = list(u)
        self.c.execute(
            f"INSERT INTO id_user ({','.join(cols)}) VALUES ({','.join('?' * len(cols))}) "
            f"ON CONFLICT(username) DO UPDATE SET {','.join(f'{k}=excluded.{k}' for k in cols if k != 'username')}",
            [u[k] for k in cols])

    def demo_cards(self) -> list[dict[str, Any]]:
        return [dict(r) for r in self.c.execute(
            "SELECT u.*, d.password, d.totp_uri FROM id_demo_card d JOIN id_user u USING (username) "
            "WHERE u.is_demo = 1 AND u.disabled = 0 ORDER BY u.username")]

    def session(self, sid: str) -> dict[str, Any] | None:
        r = self.c.execute("SELECT * FROM id_session WHERE sid = ?", (sid,)).fetchone()
        return dict(r) if r else None
