PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS otp_verify_limits (
  scope TEXT NOT NULL CHECK (scope IN ('recipient', 'ip')),
  identifier_ref TEXT NOT NULL CHECK (length(identifier_ref) = 64),
  window_started_at INTEGER NOT NULL,
  attempt_count INTEGER NOT NULL CHECK (attempt_count >= 1),
  PRIMARY KEY (scope, identifier_ref)
);

CREATE INDEX IF NOT EXISTS idx_otp_verify_limits_window
  ON otp_verify_limits(window_started_at);
