"""Ledger service tables in the shared SQLite OLTP (prefix lg_). The chain is the source of truth; these are
an index (lg_tx), the deployment record, and the anchored leaves needed to name the first diverging row or
build a Merkle proof. Cached leaves are themselves checked against the on-chain root before use."""
from __future__ import annotations

import json
import time
from typing import Any

from karna_common.oltp import Oltp

DDL = """
CREATE TABLE IF NOT EXISTS lg_deployment (
  chain_key   TEXT PRIMARY KEY,          -- backend:chain_id:genesis_hash
  backend     TEXT NOT NULL,
  chain_id    INTEGER NOT NULL,
  addresses   TEXT NOT NULL,             -- {"OrgRegistry": "0x..", ...}
  orgs        TEXT NOT NULL,             -- {"NLDC": "0x..", ...}
  deployed_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS lg_tx (
  id           INTEGER PRIMARY KEY AUTOINCREMENT,
  chain_key    TEXT NOT NULL,
  kind         TEXT NOT NULL,            -- audit | attest | firmware | firmware_revoke | incident | incident_evidence | scan | scan_fix | evidence | vendor
  ref          TEXT NOT NULL,            -- e.g. audit:1-40, firmware:<sha256>, incident:<id>
  org          TEXT NOT NULL,
  tx_hash      TEXT,
  status       TEXT NOT NULL,            -- pending | final | failed | reverted
  block        INTEGER,
  error        TEXT,
  payload      TEXT NOT NULL,            -- hashes and metadata only (never PII)
  created_at   REAL NOT NULL,
  confirmed_at REAL
);
CREATE INDEX IF NOT EXISTS lg_tx_ref ON lg_tx(chain_key, ref);
CREATE INDEX IF NOT EXISTS lg_tx_status ON lg_tx(status);
CREATE TABLE IF NOT EXISTS lg_anchor_leaf (
  chain_key  TEXT NOT NULL,
  anchor_id  INTEGER NOT NULL,
  seq        INTEGER NOT NULL,
  hash       TEXT NOT NULL,
  PRIMARY KEY (chain_key, seq)
);
CREATE TABLE IF NOT EXISTS lg_checkpoint (
  chain_key  TEXT NOT NULL,
  anchor_id  INTEGER NOT NULL,
  from_seq   INTEGER NOT NULL,
  to_seq     INTEGER NOT NULL,
  head_hash  TEXT NOT NULL,
  rows_root  TEXT NOT NULL,
  signature  TEXT NOT NULL,              -- Ed25519 over the canonical checkpoint
  pubkey     TEXT NOT NULL,
  created_at REAL NOT NULL,
  PRIMARY KEY (chain_key, anchor_id)
);
CREATE TABLE IF NOT EXISTS lg_evidence_leaf (
  chain_key  TEXT NOT NULL,
  batch_id   TEXT NOT NULL,
  root_index INTEGER NOT NULL,           -- index into IncidentNotary evidenceRoots
  idx        INTEGER NOT NULL,
  item       TEXT NOT NULL,              -- e.g. ANPR image file name
  path       TEXT NOT NULL,              -- repo-relative path of the evidence object
  sha256     TEXT NOT NULL,
  PRIMARY KEY (chain_key, batch_id, root_index, idx)
);
CREATE INDEX IF NOT EXISTS lg_evidence_item ON lg_evidence_leaf(chain_key, batch_id, item);
"""


class LedgerRepo:
    def __init__(self, oltp: Oltp):
        self.oltp = oltp
        oltp.migrate(DDL)

    # deployment
    def deployment(self, chain_key: str) -> dict[str, Any] | None:
        r = self.oltp.con().execute("SELECT * FROM lg_deployment WHERE chain_key=?", (chain_key,)).fetchone()
        if not r:
            return None
        return dict(r) | {"addresses": json.loads(r["addresses"]), "orgs": json.loads(r["orgs"])}

    def save_deployment(self, chain_key: str, backend: str, chain_id: int, addresses: dict[str, str],
                        orgs: dict[str, str]) -> None:
        with self.oltp.tx() as c:
            c.execute("INSERT OR REPLACE INTO lg_deployment VALUES (?,?,?,?,?,?)",
                      (chain_key, backend, chain_id, json.dumps(addresses), json.dumps(orgs), time.time()))

    # tx index
    def add_tx(self, chain_key: str, kind: str, ref: str, org: str, payload: dict[str, Any]) -> int:
        with self.oltp.tx() as c:
            cur = c.execute("INSERT INTO lg_tx (chain_key, kind, ref, org, status, payload, created_at) "
                            "VALUES (?,?,?,?, 'pending', ?, ?)",
                            (chain_key, kind, ref, org, json.dumps(payload, sort_keys=True), time.time()))
            return int(cur.lastrowid or 0)

    def update_tx(self, tx_id: int, *, status: str, tx_hash: str | None = None, block: int | None = None,
                  error: str | None = None) -> None:
        with self.oltp.tx() as c:
            c.execute("UPDATE lg_tx SET status=?, tx_hash=COALESCE(?, tx_hash), block=COALESCE(?, block), error=?, "
                      "confirmed_at=CASE WHEN ? IN ('final','failed','reverted') THEN ? ELSE confirmed_at END WHERE id=?",
                      (status, tx_hash, block, error, status, time.time(), tx_id))

    def tx_for(self, chain_key: str, ref: str) -> dict[str, Any] | None:
        r = self.oltp.con().execute("SELECT * FROM lg_tx WHERE chain_key=? AND ref=? ORDER BY "
                                    "CASE status WHEN 'final' THEN 0 WHEN 'pending' THEN 1 ELSE 2 END, id DESC LIMIT 1",
                                    (chain_key, ref)).fetchone()
        return _tx(r) if r else None

    def pending(self, chain_key: str) -> list[dict[str, Any]]:
        rows = self.oltp.con().execute("SELECT * FROM lg_tx WHERE chain_key=? AND status='pending' AND tx_hash IS NOT NULL",
                                       (chain_key,)).fetchall()
        return [_tx(r) for r in rows]

    def recent(self, chain_key: str, limit: int, kind: str | None = None) -> list[dict[str, Any]]:
        sql, p = "SELECT * FROM lg_tx WHERE chain_key=?", [chain_key]
        if kind:
            sql += " AND kind=?"
            p.append(kind)
        rows = self.oltp.con().execute(sql + " ORDER BY id DESC LIMIT ?", [*p, limit]).fetchall()
        return [_tx(r) for r in rows]

    def counts(self, chain_key: str) -> dict[str, int]:
        rows = self.oltp.con().execute("SELECT status, COUNT(*) n FROM lg_tx WHERE chain_key=? GROUP BY status",
                                       (chain_key,)).fetchall()
        return {r["status"]: r["n"] for r in rows}

    # audit anchors
    def save_anchor(self, chain_key: str, anchor_id: int, leaves: list[tuple[int, str]], cp: dict[str, Any]) -> None:
        with self.oltp.tx() as c:
            c.executemany("INSERT OR REPLACE INTO lg_anchor_leaf VALUES (?,?,?,?)",
                          [(chain_key, anchor_id, s, h) for s, h in leaves])
            c.execute("INSERT OR REPLACE INTO lg_checkpoint VALUES (?,?,?,?,?,?,?,?,?)",
                      (chain_key, anchor_id, cp["from_seq"], cp["to_seq"], cp["head_hash"], cp["rows_root"],
                       cp["signature"], cp["pubkey"], time.time()))

    def anchor_leaves(self, chain_key: str, from_seq: int, to_seq: int) -> list[tuple[int, str]]:
        rows = self.oltp.con().execute("SELECT seq, hash FROM lg_anchor_leaf WHERE chain_key=? AND seq BETWEEN ? AND ? "
                                       "ORDER BY seq", (chain_key, from_seq, to_seq)).fetchall()
        return [(r["seq"], r["hash"]) for r in rows]

    def checkpoint(self, chain_key: str, anchor_id: int) -> dict[str, Any] | None:
        r = self.oltp.con().execute("SELECT * FROM lg_checkpoint WHERE chain_key=? AND anchor_id=?",
                                    (chain_key, anchor_id)).fetchone()
        return dict(r) if r else None

    # evidence batches
    def save_evidence(self, chain_key: str, batch_id: str, root_index: int, leaves: list[dict[str, Any]]) -> None:
        with self.oltp.tx() as c:
            c.executemany("INSERT OR REPLACE INTO lg_evidence_leaf VALUES (?,?,?,?,?,?,?)",
                          [(chain_key, batch_id, root_index, i, l["item"], l["path"], l["sha256"])
                           for i, l in enumerate(leaves)])

    def evidence_item(self, chain_key: str, batch_id: str, item: str) -> dict[str, Any] | None:
        r = self.oltp.con().execute("SELECT * FROM lg_evidence_leaf WHERE chain_key=? AND batch_id=? AND item=? "
                                    "ORDER BY root_index DESC LIMIT 1", (chain_key, batch_id, item)).fetchone()
        return dict(r) if r else None

    def evidence_leaves(self, chain_key: str, batch_id: str, root_index: int) -> list[str]:
        rows = self.oltp.con().execute("SELECT sha256 FROM lg_evidence_leaf WHERE chain_key=? AND batch_id=? AND "
                                       "root_index=? ORDER BY idx", (chain_key, batch_id, root_index)).fetchall()
        return [r["sha256"] for r in rows]


def _tx(r: Any) -> dict[str, Any]:
    d = dict(r)
    d["payload"] = json.loads(d["payload"])
    return d
