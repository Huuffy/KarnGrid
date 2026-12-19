"""SQLite tables owned by compliance (prefix cp_). Idempotent."""
from __future__ import annotations

DDL = """
CREATE TABLE IF NOT EXISTS cp_run (
  id TEXT PRIMARY KEY, started_at REAL NOT NULL, finished_at REAL, trigger TEXT NOT NULL, scopes INTEGER, notes TEXT
);
CREATE TABLE IF NOT EXISTS cp_evaluation (
  run_id TEXT NOT NULL REFERENCES cp_run(id), scope_type TEXT NOT NULL CHECK (scope_type IN ('nldc','rldc','sldc')),
  scope_id TEXT NOT NULL, control_id TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('pass','partial','fail','not_evaluated')),
  score REAL, evidence TEXT NOT NULL, ts REAL NOT NULL, PRIMARY KEY (run_id, scope_id, control_id)
);
CREATE INDEX IF NOT EXISTS cp_eval_scope ON cp_evaluation(scope_id, control_id, ts);
CREATE TABLE IF NOT EXISTS cp_attestation (
  id TEXT PRIMARY KEY, control_id TEXT NOT NULL, scope_type TEXT NOT NULL CHECK (scope_type IN ('nldc','rldc','sldc')),
  scope_id TEXT NOT NULL, statement TEXT NOT NULL, valid_until REAL NOT NULL, doc_name TEXT, doc_sha256 TEXT,
  doc_size INTEGER, attested_by TEXT NOT NULL, attested_at REAL NOT NULL, revoked_at REAL, revoked_by TEXT
);
CREATE INDEX IF NOT EXISTS cp_att_ctl ON cp_attestation(control_id, scope_id);
CREATE TABLE IF NOT EXISTS cp_ntp_drift_sample (
  id INTEGER PRIMARY KEY, ts REAL NOT NULL, host TEXT NOT NULL, server TEXT NOT NULL, offset_ms REAL,
  stratum INTEGER, method TEXT NOT NULL CHECK (method IN ('w32tm','ntplib')), ok INTEGER NOT NULL, error TEXT
);
CREATE TABLE IF NOT EXISTS cp_feed_status (
  name TEXT PRIMARY KEY, last_loaded_at REAL NOT NULL, rows INTEGER, ok INTEGER NOT NULL, detail TEXT
);
"""
