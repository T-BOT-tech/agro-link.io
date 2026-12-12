import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { DatabaseSync } from "node:sqlite";
import { canonicalJson, sha256Hex, hashChainEntry } from "../src/domain/agrifield/hash-chain.ts";
import { handleAgrifieldRequest } from "../src/domain/agrifield/routes.ts";

const claims = { issuer: "https://login.example.invalid/", subject: "oidc-subject-1" };
const userId = "user-1";
const orgId = "org-1";

function makeEnv() {
  const db = new DatabaseSync(":memory:");
  for (const path of [
    "migrations/0001_engine_v0_1.sql", "migrations/0002_identity_links.sql",
    "migrations/0003_otp_challenges.sql", "migrations/0004_otp_verify_limits.sql",
    "migrations/0005_otp_issue_reservations.sql", "migrations/0006_tenancy_core.sql",
    "migrations/0007_agrifield_overlay.sql", "migrations/0008_identity_user_mapping.sql"
  ]) db.exec(readFileSync(new URL(`../${path}`, import.meta.url), "utf8"));
  const wrap = (sql) => {
    const statement = db.prepare(sql);
    let values = [];
    return {
      bind(...next) { values = next; return this; },
      async first() { return statement.get(...values) ?? null; },
      async all() { return { results: statement.all(...values) }; },
      async run() { return statement.run(...values); }
    };
  };
  const objects = [];
  let batchQueue = Promise.resolve();
  const env = {
    DB: {
      prepare: wrap,
      async batch(statements) {
        const execute = async () => {
          db.exec("BEGIN");
          try {
            for (const statement of statements) await statement.run();
            db.exec("COMMIT");
          } catch (error) {
            db.exec("ROLLBACK");
            throw error;
          }
        };
        const pending = batchQueue.then(execute, execute);
        batchQueue = pending.then(() => undefined, () => undefined);
        return pending;
      }
    },
    AUDIT_CHECKPOINTS: {
      async put(key, value, options) { objects.push({ key, value, options }); }
    }
  };
  const timestamp = Math.floor(Date.now() / 1000);
  db.prepare("INSERT INTO users (id, created_at, updated_at) VALUES (?, ?, ?)").run(userId, timestamp, timestamp);
  db.prepare("INSERT INTO organizations (id, slug, name, created_at, updated_at) VALUES (?, ?, ?, ?, ?)")
    .run(orgId, "org-one", "Org One", timestamp, timestamp);
  db.prepare("INSERT INTO identity_links (id, issuer, subject, user_id, external_identity_id) VALUES (?, ?, ?, ?, NULL)")
    .run("identity-1", claims.issuer, claims.subject, userId);
  return { db, env, objects, timestamp };
}

async function createDevice(db) {
  const pair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  const jwk = await crypto.subtle.exportKey("jwk", pair.publicKey);
  const timestamp = Math.floor(Date.now() / 1000);
  db.prepare("INSERT INTO user_devices (id, user_id, org_id, device_fingerprint, public_key_jwk, registered_at) VALUES (?, ?, ?, ?, ?, ?)")
    .run("device-1", userId, orgId, "fingerprint-1", JSON.stringify(jwk), timestamp);
  db.prepare("INSERT INTO field_assignments (id, org_id, user_id, woreda_code, kebele_code, role, active_from) VALUES (?, ?, ?, ?, ?, ?, ?)")
    .run("assignment-1", orgId, userId, "w-1", "k-1", "field_officer", timestamp - 60);
  db.prepare("INSERT INTO organization_memberships (id, org_id, user_id, role, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)")
    .run("membership-1", orgId, userId, "field_officer", timestamp, timestamp);
  return pair;
}
async function signedEvent(pair, { batchId = "lot-1", seqNo = 1, prevHash = "GENESIS", eventType = "farm_geolocation", payload = { lat: 9.03, lon: 38.74 } } = {}) {
  const recordedAt = Math.floor(Date.now() / 1000);
  const payloadHash = await sha256Hex(canonicalJson(payload));
  const entry = { orgId, batchId, seqNo, eventType, actorUserId: userId, deviceId: "device-1", payloadHash, prevHash, recordedAt };
  const entryHash = await hashChainEntry(entry);
  const signature = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, pair.privateKey, new TextEncoder().encode(entryHash));
  return { body: { orgId, deviceId: "device-1", seqNo, eventType, recordedAt, payload, prevHash, signature: Buffer.from(signature).toString("base64"), signatureAlgorithm: "ECDSA_P256_SHA256" }, entryHash };
}
function req(path, method, body) {
  return new Request(`https://worker.example${path}`, { method, headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
}

test("Logto-linked user atomically claims an organization invite", async () => {
  const { db, env, timestamp } = makeEnv();
  const token = "opaque-invite-token-with-enough-entropy-123456";
  const tokenHash = await sha256Hex(token);
  db.prepare("INSERT INTO org_invites (id, org_id, email_hash, role, token_hash, expires_at) VALUES (?, ?, ?, ?, ?, ?)")
    .run("invite-1", orgId, "a".repeat(64), "field_officer", tokenHash, timestamp + 600);
  const response = await handleAgrifieldRequest(req("/v1/orgs/invites/claim", "POST", { inviteId: "invite-1", token }), env, claims);
  assert.equal(response.status, 200);
  assert.equal(db.prepare("SELECT role FROM organization_memberships WHERE org_id = ? AND user_id = ?").get(orgId, userId).role, "field_officer");
  assert.equal(db.prepare("SELECT claimed_by_user_id FROM org_invites WHERE id = ?").get("invite-1").claimed_by_user_id, userId);
});

test("signed sequential lot events append and tampering is detected", async () => {
  const { db, env } = makeEnv();
  const pair = await createDevice(db);
  const first = await signedEvent(pair);
  const firstResponse = await handleAgrifieldRequest(req("/v1/lots/lot-1/events", "POST", first.body), env, claims);
  assert.equal(firstResponse.status, 201);
  const second = await signedEvent(pair, { seqNo: 2, prevHash: first.entryHash, eventType: "harvest", payload: { quantityKg: 42 } });
  const secondResponse = await handleAgrifieldRequest(req("/v1/lots/lot-1/events", "POST", second.body), env, claims);
  assert.equal(secondResponse.status, 201);
  const read = await handleAgrifieldRequest(req("/v1/lots/lot-1", "GET"), env, claims);
  assert.equal((await read.json()).integrity, "verified");
  db.prepare("UPDATE audit_chain SET payload_hash = ? WHERE batch_id = ? AND seq_no = 1").run("tampered", "lot-1");
  const tampered = await handleAgrifieldRequest(req("/v1/lots/lot-1", "GET"), env, claims);
  assert.equal((await tampered.json()).integrity, "failed");
});

test("signed chain snapshot exports to R2", async () => {
  const { db, env, objects } = makeEnv();
  const pair = await createDevice(db);
  const event = await signedEvent(pair);
  const append = await handleAgrifieldRequest(req("/v1/lots/lot-1/events", "POST", event.body), env, claims);
  assert.equal(append.status, 201);
  const exportedAt = Math.floor(Date.now() / 1000);
  const events = db.prepare("SELECT id, org_id AS orgId, batch_id AS batchId, seq_no AS seqNo, event_type AS eventType, actor_user_id AS actorUserId, device_id AS deviceId, payload_hash AS payloadHash, prev_hash AS prevHash, entry_hash, signature_b64, recorded_at AS recordedAt FROM audit_chain WHERE org_id = ? AND batch_id = ? ORDER BY seq_no").all(orgId, "lot-1");
  const snapshotHash = await sha256Hex(canonicalJson({ orgId, batchId: "lot-1", exportedAt, events }));
  const signature = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, pair.privateKey, new TextEncoder().encode(snapshotHash));
  const response = await handleAgrifieldRequest(req("/v1/lots/lot-1/checkpoint", "POST", {
    orgId, deviceId: "device-1", exportedAt, signature: Buffer.from(signature).toString("base64"), signatureAlgorithm: "ECDSA_P256_SHA256"
  }), env, claims);
  assert.equal(response.status, 201);
  assert.equal(objects.length, 1);
  assert.match(objects[0].key, /lot-1/);
});


test("first-seen OIDC subject provisions one opaque internal user and reuses it", async () => {
  const { db, env } = makeEnv();
  const firstSeen = { issuer: "https://new-idp.example.invalid/", subject: "provider-specific-subject-987" };
  const first = await handleAgrifieldRequest(req("/v1/lots/not-created", "GET"), env, firstSeen);
  assert.equal(first.status, 200);
  const link = db.prepare("SELECT user_id, external_identity_id FROM identity_links WHERE issuer = ? AND subject = ?")
    .get(firstSeen.issuer, firstSeen.subject);
  assert.ok(link.user_id);
  assert.notEqual(link.user_id, firstSeen.subject);
  assert.equal(link.external_identity_id, null);
  const countBefore = db.prepare("SELECT COUNT(*) AS count FROM users").get().count;
  await handleAgrifieldRequest(req("/v1/lots/not-created", "GET"), env, firstSeen);
  const linkAgain = db.prepare("SELECT user_id FROM identity_links WHERE issuer = ? AND subject = ?")
    .get(firstSeen.issuer, firstSeen.subject);
  assert.equal(linkAgain.user_id, link.user_id);
  assert.equal(db.prepare("SELECT COUNT(*) AS count FROM users").get().count, countBefore);
});

test("multiple OIDC identities can resolve to the same internal user", async () => {
  const { db, env } = makeEnv();
  const secondIdentity = { issuer: "https://second-idp.example.invalid/", subject: "different-subject" };
  db.prepare("INSERT INTO identity_links (id, issuer, subject, user_id, external_identity_id) VALUES (?, ?, ?, ?, NULL)")
    .run("identity-2", secondIdentity.issuer, secondIdentity.subject, userId);
  const response = await handleAgrifieldRequest(req("/v1/lots/no-lot", "GET"), env, secondIdentity);
  assert.equal(response.status, 200);
  assert.equal(db.prepare("SELECT COUNT(*) AS count FROM users WHERE id = ?").get(userId).count, 1);
});

test("unmapped legacy identity links fail closed without auto-provisioning", async () => {
  const { db, env } = makeEnv();
  const orphan = { issuer: "https://legacy-idp.example.invalid/", subject: "orphan-subject" };
  db.prepare("INSERT INTO identity_links (id, issuer, subject, user_id, external_identity_id) VALUES (?, ?, ?, NULL, ?)")
    .run("legacy-orphan", orphan.issuer, orphan.subject, "legacy-external-id");
  const before = db.prepare("SELECT COUNT(*) AS count FROM users").get().count;
  const response = await handleAgrifieldRequest(req("/v1/lots/no-lot", "GET"), env, orphan);
  assert.equal(response.status, 403);
  assert.equal(db.prepare("SELECT COUNT(*) AS count FROM users").get().count, before);
});


test("concurrent first sign-ins create exactly one internal user and identity link", async () => {
  const { db, env } = makeEnv();
  const simultaneous = { issuer: "https://concurrent-idp.example.invalid/", subject: "same-provider-subject" };
  const [first, second] = await Promise.all([
    handleAgrifieldRequest(req("/v1/lots/not-created", "GET"), env, simultaneous),
    handleAgrifieldRequest(req("/v1/lots/not-created", "GET"), env, simultaneous)
  ]);
  assert.equal(first.status, 200);
  assert.equal(second.status, 200);
  assert.equal(db.prepare("SELECT COUNT(*) AS count FROM identity_links WHERE issuer = ? AND subject = ?")
    .get(simultaneous.issuer, simultaneous.subject).count, 1);
  const link = db.prepare("SELECT user_id FROM identity_links WHERE issuer = ? AND subject = ?")
    .get(simultaneous.issuer, simultaneous.subject);
  assert.ok(link.user_id);
  assert.equal(db.prepare("SELECT COUNT(*) AS count FROM users WHERE id = ?").get(link.user_id).count, 1);
});
