PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS otp_issue_limits (
  recipient_ref TEXT PRIMARY KEY,
  window_started_at INTEGER NOT NULL,
  issue_count INTEGER NOT NULL CHECK (issue_count >= 1),
  last_issued_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS otp_challenges (
  id TEXT PRIMARY KEY,
  recipient_ref TEXT NOT NULL,
  purpose TEXT NOT NULL CHECK (length(purpose) BETWEEN 2 AND 64),
  code_digest TEXT NOT NULL CHECK (length(code_digest) = 64),
  status TEXT NOT NULL CHECK (
    status IN ('issuing', 'pending', 'consumed', 'locked', 'expired', 'failed')
  ),
  expires_at INTEGER NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
  max_attempts INTEGER NOT NULL CHECK (max_attempts BETWEEN 1 AND 10),
  created_at INTEGER NOT NULL DEFAULT (unixepoch()),
  updated_at INTEGER NOT NULL DEFAULT (unixepoch()),
  consumed_at INTEGER,
  CHECK (expires_at > created_at),
  CHECK (attempts <= max_attempts),
  CHECK ((status = 'consumed' AND consumed_at IS NOT NULL) OR status <> 'consumed')
);

CREATE INDEX IF NOT EXISTS idx_otp_challenges_recipient_created
  ON otp_challenges(recipient_ref, created_at);

CREATE INDEX IF NOT EXISTS idx_otp_challenges_status_expiry
  ON otp_challenges(status, expires_at);
