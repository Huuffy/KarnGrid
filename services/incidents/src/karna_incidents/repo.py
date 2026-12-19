"""SQLite tables owned by incidents (prefix inc_). Idempotent, append-only migrations."""
from __future__ import annotations

DDL = """
CREATE TABLE IF NOT EXISTS inc_incident (
  id TEXT PRIMARY KEY, title TEXT NOT NULL, summary TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL CHECK (status IN ('new','triage','contained','eradicated','recovered','closed')),
  certin_category INTEGER CHECK (certin_category BETWEEN 1 AND 20), category_reason TEXT,
  severity TEXT NOT NULL, region TEXT, sldc_code TEXT, owner TEXT,
  is_reportable INTEGER NOT NULL DEFAULT 1, is_cyber_crisis INTEGER NOT NULL DEFAULT 0, crisis_declared_by TEXT,
  is_sabotage INTEGER NOT NULL DEFAULT 0, on_critical_system INTEGER NOT NULL DEFAULT 0,
  on_protected_system INTEGER NOT NULL DEFAULT 0, is_drill INTEGER NOT NULL DEFAULT 0,
  occurred_at REAL, detected_at REAL, noticed_at REAL NOT NULL,
  certin_due_at REAL, certin_reported_at REAL, certin_ref TEXT, csirt_power_reported_at REAL,
  sabotage_due_at REAL, sectoral_cert_reported_at REAL, nciipc_reported_at REAL,
  recovered_at REAL, closed_at REAL, isac_power_uploaded_at REAL,
  source_kind TEXT NOT NULL, source_id TEXT, techniques TEXT NOT NULL DEFAULT '[]',
  warn_sent TEXT NOT NULL DEFAULT '[]', evidence_root TEXT, ledger_requested_at REAL,
  created_by TEXT NOT NULL, created_at REAL NOT NULL, updated_at REAL NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS inc_incident_source ON inc_incident(source_kind, source_id) WHERE source_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS inc_incident_scope ON inc_incident(region, sldc_code, status);
CREATE TABLE IF NOT EXISTS inc_asset (
  incident_id TEXT NOT NULL REFERENCES inc_incident(id), device_id TEXT NOT NULL,
  role TEXT NOT NULL CHECK (role IN ('affected','source','pivot')), PRIMARY KEY (incident_id, device_id)
);
CREATE TABLE IF NOT EXISTS inc_event (
  id INTEGER PRIMARY KEY, incident_id TEXT NOT NULL REFERENCES inc_incident(id), ts REAL NOT NULL,
  actor TEXT NOT NULL, phase TEXT NOT NULL, note TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS inc_rca (
  incident_id TEXT PRIMARY KEY REFERENCES inc_incident(id), root_cause TEXT NOT NULL,
  attack_techniques TEXT NOT NULL DEFAULT '[]', corrective_actions TEXT NOT NULL,
  approved_by TEXT, approved_at REAL, updated_by TEXT NOT NULL, updated_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS inc_lessons (
  incident_id TEXT PRIMARY KEY REFERENCES inc_incident(id), summary TEXT NOT NULL,
  control_changes TEXT NOT NULL DEFAULT '', shared_with TEXT NOT NULL DEFAULT '[]', shared_at REAL,
  updated_by TEXT NOT NULL, updated_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS inc_evidence (
  id TEXT PRIMARY KEY, incident_id TEXT NOT NULL REFERENCES inc_incident(id), device_id TEXT, kind TEXT NOT NULL,
  filename TEXT NOT NULL, sha256 TEXT NOT NULL, size INTEGER NOT NULL, collected_at REAL NOT NULL,
  collected_by TEXT NOT NULL, retain_until REAL, legal_hold INTEGER NOT NULL DEFAULT 0,
  storage_region TEXT NOT NULL DEFAULT 'IN' CHECK (storage_region = 'IN'), note TEXT
);
CREATE INDEX IF NOT EXISTS inc_evidence_inc ON inc_evidence(incident_id);
CREATE TABLE IF NOT EXISTS inc_custody (
  id INTEGER PRIMARY KEY, evidence_id TEXT NOT NULL REFERENCES inc_evidence(id), from_actor TEXT,
  to_actor TEXT NOT NULL, ts REAL NOT NULL, reason TEXT NOT NULL, prev_hash TEXT NOT NULL, hash TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS inc_playbook_run (
  incident_id TEXT NOT NULL REFERENCES inc_incident(id), playbook_id TEXT NOT NULL, step_no INTEGER NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('done','skipped','in_progress')), done_by TEXT NOT NULL,
  done_at REAL NOT NULL, note TEXT, task_request_id TEXT, PRIMARY KEY (incident_id, playbook_id, step_no)
);
CREATE TABLE IF NOT EXISTS inc_ccmp_version (
  id TEXT PRIMARY KEY, version TEXT NOT NULL UNIQUE, sectoral_cert_reviewed_at REAL, certin_vetted_at REAL,
  board_approved_at REAL, next_review_due REAL, doc_sha256 TEXT, notes TEXT, drill_id TEXT,
  created_by TEXT NOT NULL, created_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS inc_ccmp_contact (
  role TEXT PRIMARY KEY CHECK (role IN ('CISO','alt_CISO','crisis_officer','standby','certin_poc')),
  name TEXT NOT NULL, designation TEXT NOT NULL, organisation TEXT NOT NULL, address TEXT NOT NULL,
  email TEXT NOT NULL, phone_enc TEXT NOT NULL, phone_masked TEXT NOT NULL, synthetic INTEGER NOT NULL DEFAULT 1,
  updated_by TEXT NOT NULL, updated_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS inc_drill (
  id TEXT PRIMARY KEY, type TEXT NOT NULL CHECK (type IN ('tabletop','mock','functional')), scenario TEXT NOT NULL,
  grid_event_id TEXT, incident_id TEXT, held_on REAL NOT NULL, participants TEXT NOT NULL DEFAULT '[]',
  with_certin INTEGER NOT NULL DEFAULT 0, with_sectoral_cert INTEGER NOT NULL DEFAULT 0, ccmp_version_id TEXT,
  status TEXT NOT NULL CHECK (status IN ('planned','held','closed')), report_sha256 TEXT, region TEXT, sldc_code TEXT,
  created_by TEXT NOT NULL, created_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS inc_drill_finding (
  id TEXT PRIMARY KEY, drill_id TEXT NOT NULL REFERENCES inc_drill(id), gap TEXT NOT NULL, owner TEXT NOT NULL,
  due REAL NOT NULL, closed_at REAL
);
CREATE TABLE IF NOT EXISTS inc_certin_field (
  incident_id TEXT NOT NULL, key TEXT NOT NULL, value TEXT NOT NULL, updated_by TEXT NOT NULL, updated_at REAL NOT NULL,
  PRIMARY KEY (incident_id, key)
);
CREATE TABLE IF NOT EXISTS inc_certin_report (
  id TEXT PRIMARY KEY, incident_id TEXT NOT NULL REFERENCES inc_incident(id), version INTEGER NOT NULL,
  payload TEXT NOT NULL, pdf_sha256 TEXT NOT NULL, pdf_path TEXT NOT NULL, generated_at REAL NOT NULL,
  generated_by TEXT NOT NULL, email_draft TEXT NOT NULL, sent_via TEXT NOT NULL DEFAULT 'draft_only',
  UNIQUE (incident_id, version)
);
"""
