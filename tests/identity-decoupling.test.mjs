import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { DatabaseSync } from "node:sqlite";

test("identity migration backfills only valid internal users and retains legacy identifiers", () => {
  const db = new DatabaseSync(":memory:");
  for (const path of [
    "migrations/0001_engine_v0_1.sql",
    "migrations/0002_identity_links.sql",
    "migrations/0003_otp_challenges.sql",
    "migrations/0004_otp_verify_limits.sql",
    "migrations/0005_otp_issue_reservations.sql",
    "migrations/0006_tenancy_core.sql",
    "migrations/0007_agrifield_overlay.sql"
  ]) db.exec(readFileSync(new URL(`../${path}`, import.meta.url), "utf8"));

  const timestamp = Math.floor(Date.now() / 1000);
  db.prepare("INSERT INTO users (id, created_at, updated_at) VALUES (?, ?, ?)")
    .run("internal-user-01", timestamp, timestamp);
  db.prepare("INSERT INTO identity_links (id, issuer, subject, external_identity_id) VALUES (?, ?, ?, ?)")
    .run("legacy-linked", "https://idp.example.invalid/", "provider-subject-01", "internal-user-01");
  db.prepare("INSERT INTO identity_links (id, issuer, subject, external_identity_id) VALUES (?, ?, ?, ?)")
    .run("legacy-orphan", "https://idp.example.invalid/", "provider-subject-02", "unknown-external-id");

  db.exec(readFileSync(new URL("../migrations/0008_identity_user_mapping.sql", import.meta.url), "utf8"));

  const linked = db.prepare("SELECT user_id, external_identity_id FROM identity_links WHERE id = ?").get("legacy-linked");
  assert.equal(linked.user_id, "internal-user-01");
  assert.equal(linked.external_identity_id, "internal-user-01");

  const orphan = db.prepare("SELECT user_id, external_identity_id FROM identity_links WHERE id = ?").get("legacy-orphan");
  assert.equal(orphan.user_id, null);
  assert.equal(orphan.external_identity_id, "unknown-external-id");

  db.prepare("INSERT INTO identity_links (id, issuer, subject, user_id, external_identity_id, created_at, updated_at) VALUES (?, ?, ?, ?, NULL, ?, ?)")
    .run("second-idp-link", "https://second-idp.example.invalid/", "another-subject", "internal-user-01", timestamp, timestamp);
  assert.equal(db.prepare("SELECT COUNT(*) AS count FROM identity_links WHERE user_id = ?").get("internal-user-01").count, 2);
});
