ALTER TABLE oauth_scans ADD COLUMN event_id TEXT;
ALTER TABLE oauth_scans ADD COLUMN event_key TEXT;
ALTER TABLE oauth_scans ADD COLUMN client_id TEXT;
ALTER TABLE oauth_scans ADD COLUMN redirect_host TEXT;
ALTER TABLE oauth_scans ADD COLUMN response_type TEXT;
ALTER TABLE oauth_scans ADD COLUMN scopes_json TEXT NOT NULL DEFAULT '[]';
ALTER TABLE oauth_scans ADD COLUMN risk_assessment_json TEXT NOT NULL DEFAULT '{}';
ALTER TABLE oauth_scans ADD COLUMN protection_mode TEXT NOT NULL DEFAULT 'unknown';
ALTER TABLE oauth_scans ADD COLUMN paused INTEGER NOT NULL DEFAULT 0;
ALTER TABLE oauth_scans ADD COLUMN interaction_status TEXT NOT NULL DEFAULT 'detected';
ALTER TABLE oauth_scans ADD COLUMN user_decision TEXT;
ALTER TABLE oauth_scans ADD COLUMN detection_explanation TEXT;
ALTER TABLE oauth_scans ADD COLUMN destination_external INTEGER NOT NULL DEFAULT 0;

CREATE UNIQUE INDEX IF NOT EXISTS idx_oauth_scans_event_key
  ON oauth_scans(user_id, event_key)
  WHERE event_key IS NOT NULL;

ALTER TABLE connected_apps ADD COLUMN client_id TEXT;
ALTER TABLE connected_apps ADD COLUMN redirect_host TEXT;
CREATE UNIQUE INDEX IF NOT EXISTS idx_connected_apps_extension_client
  ON connected_apps(user_id, client_id)
  WHERE source = 'extension' AND client_id IS NOT NULL;
