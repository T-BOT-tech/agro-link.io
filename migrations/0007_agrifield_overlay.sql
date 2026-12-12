PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS user_devices (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  org_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  device_fingerprint TEXT NOT NULL,
  public_key_jwk TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'active'
    CHECK (status IN ('active', 'revoked')),
  registered_at INTEGER NOT NULL,
  revoked_at INTEGER,
  UNIQUE (org_id, device_fingerprint)
);

CREATE TABLE IF NOT EXISTS field_assignments (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  woreda_code TEXT NOT NULL,
  kebele_code TEXT NOT NULL,
  role TEXT NOT NULL
    CHECK (role IN ('field_officer', 'supervisor', 'auditor')),
  active_from INTEGER NOT NULL,
  active_to INTEGER
);

CREATE TABLE IF NOT EXISTS org_invites (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  email_hash TEXT NOT NULL,
  role TEXT NOT NULL
    CHECK (role IN ('admin', 'field_officer', 'auditor', 'member')),
  token_hash TEXT NOT NULL UNIQUE,
  expires_at INTEGER NOT NULL,
  claimed_by_user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
  claimed_at INTEGER
);

CREATE INDEX IF NOT EXISTS idx_user_devices_user_org_status
  ON user_devices(user_id, org_id, status);
CREATE INDEX IF NOT EXISTS idx_field_assignments_user_org_active
  ON field_assignments(user_id, org_id, active_from, active_to);
CREATE INDEX IF NOT EXISTS idx_org_invites_org_expiry
  ON org_invites(org_id, expires_at);

CREATE TABLE IF NOT EXISTS audit_chain (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  batch_id TEXT NOT NULL,
  seq_no INTEGER NOT NULL CHECK (seq_no >= 1),
  event_type TEXT NOT NULL,
  actor_user_id TEXT NOT NULL REFERENCES users(id),
  device_id TEXT NOT NULL REFERENCES user_devices(id),
  payload_hash TEXT NOT NULL,
  prev_hash TEXT NOT NULL,
  entry_hash TEXT NOT NULL,
  signature_b64 TEXT NOT NULL,
  recorded_at INTEGER NOT NULL,
  UNIQUE (org_id, batch_id, seq_no)
);

CREATE INDEX IF NOT EXISTS idx_audit_chain_batch_order
  ON audit_chain(org_id, batch_id, seq_no);
