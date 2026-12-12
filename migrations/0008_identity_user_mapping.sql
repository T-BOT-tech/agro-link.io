PRAGMA foreign_keys = ON;

-- Introduce an internal application-user foreign key while preserving the
-- former provider identifier as nullable legacy metadata.
CREATE TABLE identity_links_v2 (
  id TEXT PRIMARY KEY,
  issuer TEXT NOT NULL,
  subject TEXT NOT NULL,
  user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
  external_identity_id TEXT UNIQUE,
  created_at INTEGER NOT NULL DEFAULT (unixepoch()),
  updated_at INTEGER NOT NULL DEFAULT (unixepoch()),
  UNIQUE (issuer, subject),
  CHECK (user_id IS NOT NULL OR external_identity_id IS NOT NULL)
);

-- Backfill only when the legacy external identifier already names a real
-- application user. Unmatched legacy links remain unbound and fail closed.
INSERT INTO identity_links_v2
  (id, issuer, subject, user_id, external_identity_id, created_at, updated_at)
SELECT
  l.id,
  l.issuer,
  l.subject,
  CASE WHEN EXISTS (SELECT 1 FROM users u WHERE u.id = l.external_identity_id)
       THEN l.external_identity_id ELSE NULL END,
  l.external_identity_id,
  l.created_at,
  l.updated_at
FROM identity_links l;

DROP TABLE identity_links;
ALTER TABLE identity_links_v2 RENAME TO identity_links;

CREATE INDEX idx_identity_links_user_id ON identity_links(user_id);
CREATE INDEX idx_identity_links_external_identity
  ON identity_links(external_identity_id);
