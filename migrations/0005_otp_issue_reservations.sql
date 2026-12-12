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

-- Carry forward any still-live aggregate quota state from 0003 so rollout
-- does not reset recipients' active cooldown or hourly allowance.
WITH RECURSIVE seq(n) AS (
  SELECT 1
  UNION ALL
  SELECT n + 1 FROM seq
  WHERE n < COALESCE((
    SELECT MAX(issue_count) FROM otp_issue_limits
    WHERE window_started_at > unixepoch() - 3600
  ), 0)
)
INSERT OR IGNORE INTO otp_issue_reservations
  (id, recipient_ref, status, outcome_code, created_at, updated_at)
SELECT
  'legacy:' || limits.recipient_ref || ':' || seq.n,
  limits.recipient_ref,
  'committed',
  'legacy_import',
  CASE WHEN seq.n = limits.issue_count
    THEN limits.last_issued_at ELSE limits.window_started_at END,
  unixepoch()
FROM otp_issue_limits AS limits
JOIN seq ON seq.n <= limits.issue_count
WHERE limits.window_started_at > unixepoch() - 3600;

CREATE INDEX IF NOT EXISTS idx_otp_issue_reservations_recipient_created
  ON otp_issue_reservations(recipient_ref, created_at, status);

CREATE INDEX IF NOT EXISTS idx_otp_issue_reservations_status_updated
  ON otp_issue_reservations(status, updated_at);
