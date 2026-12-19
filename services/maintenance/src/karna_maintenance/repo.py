"""SQLite tables owned by maintenance (prefix mt_). Idempotent."""
from __future__ import annotations

DDL = """
CREATE TABLE IF NOT EXISTS mt_work_order (
  id TEXT PRIMARY KEY, kind TEXT NOT NULL CHECK (kind IN ('scheduled','predictive','incident')),
  title TEXT NOT NULL, description TEXT NOT NULL DEFAULT '', plan_id TEXT,
  asset_id TEXT, device_id TEXT, device_class TEXT, site_id TEXT, region TEXT, sldc_code TEXT, lon REAL, lat REAL,
  crew_id TEXT, priority TEXT NOT NULL CHECK (priority IN ('critical','high','medium','low')),
  start REAL, end REAL, due REAL, depends_on TEXT NOT NULL DEFAULT '[]',
  status TEXT NOT NULL CHECK (status IN ('proposed','open','assigned','in_progress','done','cancelled')),
  source TEXT, source_ref TEXT, request_id TEXT, alert_id TEXT, incident_id TEXT, reason TEXT NOT NULL DEFAULT '{}',
  checklist TEXT NOT NULL DEFAULT '[]', readings TEXT NOT NULL DEFAULT '{}', route TEXT,
  photo_sha256 TEXT, closed_signature TEXT, closed_by TEXT, closed_at REAL, started_at REAL, window_id TEXT,
  created_by TEXT NOT NULL, created_at REAL NOT NULL, updated_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS mt_wo_scope ON mt_work_order(region, sldc_code, status);
CREATE INDEX IF NOT EXISTS mt_wo_crew ON mt_work_order(crew_id, status);
CREATE UNIQUE INDEX IF NOT EXISTS mt_wo_request ON mt_work_order(request_id) WHERE request_id IS NOT NULL;
CREATE TABLE IF NOT EXISTS mt_task_event (
  id INTEGER PRIMARY KEY, wo_id TEXT NOT NULL REFERENCES mt_work_order(id), ts REAL NOT NULL, actor TEXT NOT NULL,
  action TEXT NOT NULL, detail TEXT NOT NULL DEFAULT '{}'
);
CREATE TABLE IF NOT EXISTS mt_window (
  id TEXT PRIMARY KEY, region TEXT, sldc_code TEXT, site_id TEXT, device_id TEXT, start REAL NOT NULL, end REAL NOT NULL,
  reason TEXT NOT NULL, wo_id TEXT, status TEXT NOT NULL CHECK (status IN ('open','closed')),
  created_by TEXT NOT NULL, created_at REAL NOT NULL, closed_at REAL
);
CREATE TABLE IF NOT EXISTS mt_crew_member (
  username TEXT PRIMARY KEY, crew_id TEXT NOT NULL, bound_by TEXT NOT NULL, bound_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS mt_predictive_signal (
  id INTEGER PRIMARY KEY, ts REAL NOT NULL, entity TEXT NOT NULL, device_id TEXT, region TEXT, sldc_code TEXT,
  kind TEXT NOT NULL, value REAL NOT NULL, threshold REAL NOT NULL, fired INTEGER NOT NULL, wo_id TEXT, event_id TEXT UNIQUE
);
"""
