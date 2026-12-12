PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS engine_settings (
  setting_key TEXT PRIMARY KEY,
  setting_value TEXT NOT NULL,
  updated_at INTEGER NOT NULL DEFAULT (unixepoch())
);

INSERT INTO engine_settings (setting_key, setting_value)
VALUES ('zero_pii_logging', '1')
ON CONFLICT(setting_key) DO NOTHING;

CREATE TABLE IF NOT EXISTS delivery_logs (
  id TEXT PRIMARY KEY,
  provider TEXT NOT NULL CHECK (provider IN ('resend', 'brevo')),
  recipient_ref TEXT NOT NULL,
  outcome TEXT NOT NULL CHECK (outcome IN ('accepted', 'failed')),
  http_status INTEGER,
  error_code TEXT,
  created_at INTEGER NOT NULL DEFAULT (unixepoch()),
  CHECK (http_status IS NULL OR (http_status >= 100 AND http_status <= 599))
);

CREATE INDEX IF NOT EXISTS idx_delivery_logs_created_at
  ON delivery_logs(created_at);

CREATE INDEX IF NOT EXISTS idx_delivery_logs_provider_created_at
  ON delivery_logs(provider, created_at);

CREATE TABLE IF NOT EXISTS provider_cooldowns (
  provider TEXT PRIMARY KEY CHECK (provider IN ('resend', 'brevo')),
  cooldown_until INTEGER NOT NULL,
  updated_at INTEGER NOT NULL DEFAULT (unixepoch())
);
