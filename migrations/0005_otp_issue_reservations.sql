PRAGMA foreign_keys = ON;

-- One row per issuance attempt. Released rows remain for auditability but no
-- longer consume cooldown or hourly quota. Reserved/uncertain rows count
-- conservatively so crashes and ambiguous provider timeouts cannot bypass limits.
CREATE TABLE IF NOT EXISTS otp_issue_reservations (
  id TEXT PRIMARY KEY,
  recipient_ref TEXT NOT NULL CHECK (length(recipient_ref) = 64),
  status TEXT NOT NULL CHECK (status IN ('reserved', 'committed', 'released', 'uncertain')),
  outcome_code TEXT,
  created_at INTEGER NOT NULL DEFAULT (unixepoch()),
  updated_at INTEGER NOT NULL DEFAULT (unixepoch())
);

CREATE INDEX IF NOT EXISTS idx_otp_issue_reservations_recipient_created
  ON otp_issue_reservations(recipient_ref, created_at, status);

CREATE INDEX IF NOT EXISTS idx_otp_issue_reservations_status_updated
  ON otp_issue_reservations(status, updated_at);
