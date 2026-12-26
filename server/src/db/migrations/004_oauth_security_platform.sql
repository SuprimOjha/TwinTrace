-- OAuth security platform tables (Phase 4).
-- Note: written in SQLite dialect; see docs/DEPLOYMENT.md for the
-- PostgreSQL migration path (types map: TEXT->TEXT, INTEGER->BIGINT).

CREATE TABLE IF NOT EXISTS oauth_scans (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  url_sanitized TEXT NOT NULL,
  url_host TEXT,
  url_path TEXT,
  provider TEXT,
  endpoint_known INTEGER NOT NULL DEFAULT 0,
  overall_level TEXT NOT NULL,
  summary TEXT,
  params_json TEXT NOT NULL,
  findings_json TEXT NOT NULL,
  warnings_json TEXT NOT NULL,
  limitations_json TEXT NOT NULL,
  counts_json TEXT NOT NULL,
  source TEXT NOT NULL DEFAULT 'web',
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_oauth_scans_user ON oauth_scans(user_id, created_at DESC);

CREATE TABLE IF NOT EXISTS connected_apps (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  developer TEXT,
  homepage TEXT,
  connection_type TEXT NOT NULL DEFAULT 'unknown', -- sign_in_only | data_access | unknown
  granted_scopes_json TEXT NOT NULL DEFAULT '[]',
  risk_level TEXT,
  status TEXT NOT NULL DEFAULT 'unreviewed',       -- unreviewed | reviewed | flagged | revoked
  source TEXT NOT NULL DEFAULT 'manual',           -- manual | extension | google_connections
  notes TEXT,
  last_reviewed_at INTEGER,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_connected_apps_user ON connected_apps(user_id, updated_at DESC);

CREATE TABLE IF NOT EXISTS subscriptions (
  user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
  plan TEXT NOT NULL DEFAULT 'free',               -- free | premium
  status TEXT NOT NULL DEFAULT 'active',           -- active | past_due | canceled
  provider TEXT,                                    -- stripe (when configured)
  provider_customer_id TEXT,
  provider_subscription_id TEXT,
  current_period_end INTEGER,
  updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS billing_history (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  type TEXT NOT NULL,                              -- payment | refund | subscription_change
  description TEXT NOT NULL,
  amount_cents INTEGER,
  currency TEXT,
  provider TEXT,
  provider_ref TEXT,
  occurred_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_billing_history_user ON billing_history(user_id, occurred_at DESC);

CREATE TABLE IF NOT EXISTS api_keys (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  name TEXT NOT NULL DEFAULT 'Browser extension',
  key_hash TEXT NOT NULL UNIQUE,
  key_prefix TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  last_used_at INTEGER,
  revoked_at INTEGER
);
CREATE INDEX IF NOT EXISTS idx_api_keys_user ON api_keys(user_id);
