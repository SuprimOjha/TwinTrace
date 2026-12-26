ALTER TABLE privacy_guard_settings ADD COLUMN rules_json TEXT NOT NULL DEFAULT '{}';

ALTER TABLE privacy_guard_scans ADD COLUMN decision_code TEXT NOT NULL DEFAULT 'ALLOW';
ALTER TABLE privacy_guard_scans ADD COLUMN analysis_source TEXT NOT NULL DEFAULT 'submitted_evidence';
ALTER TABLE privacy_guard_scans ADD COLUMN evidence_json TEXT NOT NULL DEFAULT '[]';
ALTER TABLE privacy_guard_scans ADD COLUMN limitations_json TEXT NOT NULL DEFAULT '[]';
ALTER TABLE privacy_guard_scans ADD COLUMN matched_rules_json TEXT NOT NULL DEFAULT '[]';
ALTER TABLE privacy_guard_scans ADD COLUMN unverified INTEGER NOT NULL DEFAULT 0;
ALTER TABLE privacy_guard_scans ADD COLUMN user_acknowledgement TEXT;
ALTER TABLE privacy_guard_scans ADD COLUMN acknowledged_at INTEGER;

ALTER TABLE validation_entries ADD COLUMN evidence_class TEXT NOT NULL DEFAULT 'hypothesis';
