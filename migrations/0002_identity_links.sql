PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS identity_links (
  id TEXT PRIMARY KEY,
  issuer TEXT NOT NULL,
  subject TEXT NOT NULL,
  external_identity_id TEXT NOT NULL,
  created_at INTEGER NOT NULL DEFAULT (unixepoch()),
  updated_at INTEGER NOT NULL DEFAULT (unixepoch()),
  UNIQUE (issuer, subject),
  UNIQUE (external_identity_id)
);

CREATE INDEX IF NOT EXISTS idx_identity_links_external_identity
  ON identity_links(external_identity_id);
