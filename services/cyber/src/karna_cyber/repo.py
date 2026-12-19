"""SQLite workflow state for cyber (tables prefixed cy_)."""
from __future__ import annotations

import json
import time
import uuid
from typing import Any

from karna_common.oltp import Oltp

DDL = """
CREATE TABLE IF NOT EXISTS cy_firmware_check (
  id TEXT PRIMARY KEY, ts REAL NOT NULL, actor TEXT NOT NULL, device_id TEXT NOT NULL, sha256 TEXT NOT NULL,
  region TEXT, sldc_code TEXT, decision TEXT NOT NULL, install_allowed INTEGER NOT NULL, reasons TEXT NOT NULL,
  ledger TEXT
);
CREATE INDEX IF NOT EXISTS cy_firmware_check_dev ON cy_firmware_check(device_id, ts);
CREATE INDEX IF NOT EXISTS cy_firmware_check_scope ON cy_firmware_check(region, sldc_code, ts);
"""


class CyberRepo:
    def __init__(self, oltp: Oltp):
        self.oltp = oltp
        oltp.migrate(DDL)

    def add_check(self, *, actor: str, device: dict[str, Any], sha256: str, result: dict[str, Any],
                  ledger: dict[str, Any] | None, con: Any = None) -> str:
        cid = "FWC-" + uuid.uuid4().hex[:12]
        (con or self.oltp.con()).execute(
            "INSERT INTO cy_firmware_check VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (cid, time.time(), actor, device["device_id"], sha256, device.get("region"), device.get("sldc_code"),
             result["decision"], int(bool(result["install_allowed"])), json.dumps(result["reasons"]),
             json.dumps(ledger, default=str) if ledger is not None else None))
        return cid

    def checks(self, *, region: str | None, area: str | None, device_id: str | None, limit: int) -> list[dict[str, Any]]:
        sql, p = "SELECT * FROM cy_firmware_check WHERE 1=1", []
        if region:
            sql += " AND region = ?"
            p.append(region)
        if area:
            sql += " AND sldc_code = ?"
            p.append(area)
        if device_id:
            sql += " AND device_id = ?"
            p.append(device_id)
        rows = self.oltp.con().execute(sql + " ORDER BY ts DESC LIMIT ?", [*p, limit]).fetchall()
        return [dict(r) | {"reasons": json.loads(r["reasons"]), "install_allowed": bool(r["install_allowed"]),
                           "ledger": json.loads(r["ledger"]) if r["ledger"] else None} for r in rows]
