-- GLOW Automation Host — D1 Schema (Metadata Only, Zero Media/Binary, 100% Indexed)

CREATE TABLE IF NOT EXISTS licenses (
  key_sha256 TEXT PRIMARY KEY,
  key_prefix TEXT NOT NULL,
  label TEXT NOT NULL,
  tier TEXT NOT NULL DEFAULT 'demo',
  machine_id TEXT,
  max_machines INTEGER NOT NULL DEFAULT 1,
  status TEXT NOT NULL DEFAULT 'active',
  created_at TEXT NOT NULL,
  expires_at TEXT,
  revoked_at TEXT,
  last_seen_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_licenses_prefix ON licenses(key_prefix);
CREATE INDEX IF NOT EXISTS idx_licenses_created ON licenses(created_at DESC);

CREATE TABLE IF NOT EXISTS audit_log (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts_utc TEXT NOT NULL,
  event_type TEXT NOT NULL,
  key_prefix TEXT,
  machine_id TEXT,
  allow INTEGER NOT NULL,
  reason TEXT NOT NULL,
  client_version TEXT,
  client_ip_hash TEXT
);

CREATE INDEX IF NOT EXISTS idx_audit_log_key_ts ON audit_log(key_prefix, ts_utc DESC);
CREATE INDEX IF NOT EXISTS idx_audit_log_ts ON audit_log(ts_utc DESC);

CREATE TABLE IF NOT EXISTS global_kill_switch (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  enabled INTEGER NOT NULL DEFAULT 0,
  reason TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL
);

INSERT OR IGNORE INTO global_kill_switch (id, enabled, reason, updated_at)
VALUES (1, 0, 'initialized', '2026-12-02T00:00:00Z');

CREATE TABLE IF NOT EXISTS jobs (
  job_id TEXT PRIMARY KEY,
  idempotency_key TEXT UNIQUE,
  key_prefix TEXT NOT NULL,
  status TEXT NOT NULL,
  payload_json TEXT NOT NULL,
  claimed_by TEXT,
  receipt_json TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_jobs_status_created ON jobs(status, created_at);
