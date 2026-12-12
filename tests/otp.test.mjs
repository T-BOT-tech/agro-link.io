import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { DatabaseSync } from "node:sqlite";
import { D1Storage } from "../src/engine/d1-storage.ts";
import { OtpDeliveryError, OtpRateLimitError, OtpService } from "../src/engine/otp-service.ts";

const key = Buffer.from("0123456789abcdef0123456789abcdef").toString("base64");
const recipient = "otp-test@example.invalid";
const code = "042731";

function setup(routerOverride) {
  const db = new DatabaseSync(":memory:");
  for (const path of [
    "migrations/0001_engine_v0_1.sql",
    "migrations/0002_identity_links.sql",
    "migrations/0003_otp_challenges.sql",
    "migrations/0004_otp_verify_limits.sql"
  ]) {
    db.exec(readFileSync(new URL(`../${path}`, import.meta.url), "utf8"));
  }

  const storage = new D1Storage({
    prepare(query) {
      const statement = db.prepare(query);
      let values = [];
      return {
        bind(...nextValues) {
          values = nextValues;
          return this;
        },
        async first() {
          return statement.get(...values) ?? null;
        },
        async run() {
          return statement.run(...values);
        }
      };
    }
  });

  const sent = [];
  const router = routerOverride ?? {
    async send(message) {
      sent.push(message);
      return { provider: "resend", accepted: true, httpStatus: 200, errorCode: null };
    }
  };

  const service = new OtpService({
    store: storage,
    emailRouter: router,
    config: {
      recipientHmacSaltBase64: key,
      otpHmacSecretBase64: key,
      emailFrom: "Auth Engine <auth@example.invalid>"
    },
    generateCode: () => code
  });

  return { db, storage, service, sent };
}

test("valid code verifies once and challenge contains only HMAC values", async () => {
  const { db, service, sent } = setup();
  const issued = await service.issue(recipient, "account_login");
  assert.equal(sent.length, 1);
  assert.match(sent[0].text, /042731/);

  const row = db.prepare(
    "SELECT recipient_ref, code_digest, status FROM otp_challenges WHERE id = ?"
  ).get(issued.challengeId);
  assert.equal(row.status, "pending");
  assert.match(row.recipient_ref, /^[0-9a-f]{64}$/);
  assert.match(row.code_digest, /^[0-9a-f]{64}$/);
  assert.notEqual(row.recipient_ref, recipient);
  assert.notEqual(row.code_digest, code);
  assert.equal(await service.verify(issued.challengeId, code, "198.51.100.10"), true);
  assert.equal(await service.verify(issued.challengeId, code, "198.51.100.10"), false);
});

test("expired challenge cannot be verified", async () => {
  const { db, service } = setup();
  const issued = await service.issue(recipient, "account_login");
  db.prepare("UPDATE otp_challenges SET created_at = unixepoch() - 400, expires_at = unixepoch() - 1 WHERE id = ?")
    .run(issued.challengeId);
  assert.equal(await service.verify(issued.challengeId, code, "198.51.100.10"), false);
});

test("wrong codes increment attempts and lock after the configured maximum", async () => {
  const { db, service } = setup();
  const issued = await service.issue(recipient, "account_login");
  for (let attempt = 0; attempt < 5; attempt += 1) {
    assert.equal(await service.verify(issued.challengeId, "999999", "198.51.100.12"), false);
  }
  const row = db.prepare(
    "SELECT attempts, status FROM otp_challenges WHERE id = ?"
  ).get(issued.challengeId);
  assert.equal(row.attempts, 5);
  assert.equal(row.status, "locked");
  assert.equal(await service.verify(issued.challengeId, code, "198.51.100.10"), false);
});

test("concurrent correct verifications have exactly one winner", async () => {
  const { service } = setup();
  const issued = await service.issue(recipient, "account_login");
  const results = await Promise.all([
    service.verify(issued.challengeId, code, "198.51.100.10"),
    service.verify(issued.challengeId, code, "198.51.100.10")
  ]);
  assert.equal(results.filter(Boolean).length, 1);
});

test("recipient issuance cooldown rejects a second immediate challenge", async () => {
  const { service } = setup();
  await service.issue(recipient, "account_login");
  await assert.rejects(
    service.issue(recipient, "account_login"),
    OtpRateLimitError
  );
});

test("hourly recipient cap is enforced atomically in D1", async () => {
  const { storage } = setup();
  const recipientRef = "a".repeat(64);
  for (let count = 0; count < 5; count += 1) {
    assert.equal(await storage.reserveOtpIssue(recipientRef, 0, 5), true);
  }
  assert.equal(await storage.reserveOtpIssue(recipientRef, 0, 5), false);
});


test("verification recipient limit spans different challenge IDs", async () => {
  const { db, service } = setup();
  const challenges = [];
  for (let index = 0; index < 3; index += 1) {
    if (index > 0) db.prepare("UPDATE otp_issue_limits SET last_issued_at = unixepoch() - 61").run();
    challenges.push(await service.issue(recipient, "account_login"));
  }
  for (let attempt = 0; attempt < 5; attempt += 1) await service.verify(challenges[0].challengeId, "999999", "198.51.100.20");
  for (let attempt = 0; attempt < 5; attempt += 1) await service.verify(challenges[1].challengeId, "999999", "198.51.100.20");
  await service.verify(challenges[2].challengeId, "999999", "198.51.100.20");
  assert.equal(db.prepare("SELECT attempts FROM otp_challenges WHERE id = ?").get(challenges[2].challengeId).attempts, 0);
});

test("verification IP limit spans recipients and stores only HMAC references", async () => {
  const { db, service } = setup();
  const challenges = [];
  for (let index = 0; index < 121; index += 1) challenges.push(await service.issue(`ip-test-${index}@example.invalid`, "account_login"));
  for (let index = 0; index < 120; index += 1) await service.verify(challenges[index].challengeId, "999999", "203.0.113.77");
  await service.verify(challenges[120].challengeId, "999999", "203.0.113.77");
  assert.equal(db.prepare("SELECT attempts FROM otp_challenges WHERE id = ?").get(challenges[120].challengeId).attempts, 0);
  const refs = db.prepare("SELECT scope, identifier_ref FROM otp_verify_limits").all();
  assert.ok(refs.every((row) => /^[0-9a-f]{64}$/.test(row.identifier_ref)));
  assert.equal(refs.some((row) => row.identifier_ref.includes("203.0.113.77")), false);
});

test("email delivery failure marks the challenge unusable", async () => {
  const { db, service } = setup({
    async send() {
      return { provider: null, accepted: false, httpStatus: 503, errorCode: "provider_failed" };
    }
  });
  await assert.rejects(service.issue(recipient, "account_login"), OtpDeliveryError);
  const row = db.prepare(
    "SELECT status, recipient_ref, code_digest FROM otp_challenges LIMIT 1"
  ).get();
  assert.equal(row.status, "failed");
  assert.equal(row.recipient_ref.includes(recipient), false);
  assert.equal(row.code_digest.includes(code), false);
});
