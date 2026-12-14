import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { DatabaseSync } from "node:sqlite";
import { D1Storage } from "../src/engine/d1-storage.ts";
import { OtpDeliveryError, OtpRateLimitError, OtpService } from "../src/engine/otp-service.ts";
import { ResendBrevoEmailRouter } from "../src/engine/router-email.ts";

const key = Buffer.from("0123456789abcdef0123456789abcdef").toString("base64");
const recipient = "otp-test@example.invalid";
const code = "042731";

function setup(routerOverride) {
  const db = new DatabaseSync(":memory:");
  for (const path of [
    "migrations/0001_engine_v0_1.sql",
    "migrations/0002_identity_links.sql",
    "migrations/0003_otp_challenges.sql",
    "migrations/0004_otp_verify_limits.sql",
    "migrations/0005_otp_issue_reservations.sql"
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

test("hourly recipient cap counts committed reservations atomically", async () => {
  const { storage } = setup();
  const recipientRef = "a".repeat(64);
  for (let count = 0; count < 5; count += 1) {
    const id = `reservation-${count}`;
    assert.equal(await storage.reserveOtpIssue(id, recipientRef, 0, 5), true);
    assert.equal(await storage.commitOtpIssueReservation(id), true);
  }
  assert.equal(await storage.reserveOtpIssue("reservation-overflow", recipientRef, 0, 5), false);
});


test("verification recipient limit spans different challenge IDs", async () => {
  const { db, service } = setup();
  const challenges = [];
  for (let index = 0; index < 3; index += 1) {
    if (index > 0) db.prepare("UPDATE otp_issue_reservations SET created_at = unixepoch() - 61 WHERE recipient_ref = (SELECT recipient_ref FROM otp_challenges WHERE id = ?)").run(challenges[0].challengeId);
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

test("definitive delivery failure releases only its reservation and remains observable", async () => {
  const { db, service } = setup({
    async send() {
      return {
        provider: null, accepted: false, httpStatus: 503,
        errorCode: "provider_failed", definitiveFailure: true
      };
    }
  });
  await assert.rejects(service.issue(recipient, "account_login"), OtpDeliveryError);
  const challenge = db.prepare(
    "SELECT status, recipient_ref, code_digest FROM otp_challenges LIMIT 1"
  ).get();
  assert.equal(challenge.status, "failed");
  assert.equal(challenge.recipient_ref.includes(recipient), false);
  assert.equal(challenge.code_digest.includes(code), false);

  const reservation = db.prepare(
    "SELECT status, outcome_code, recipient_ref FROM otp_issue_reservations LIMIT 1"
  ).get();
  assert.equal(reservation.status, "released");
  assert.equal(reservation.outcome_code, "providers_definitively_rejected");
  assert.equal(reservation.recipient_ref.includes(recipient), false);

  // The failed delivery did not consume the cooldown/hourly slot.
  await assert.rejects(service.issue(recipient, "account_login"), OtpDeliveryError);
  assert.equal(db.prepare(
    "SELECT COUNT(*) AS count FROM otp_issue_reservations WHERE status = 'released'"
  ).get().count, 2);
});

test("ambiguous provider outcome is retained conservatively, not rolled back", async () => {
  const { db, service } = setup({
    async send() {
      return {
        provider: null, accepted: false, httpStatus: null,
        errorCode: "network_or_timeout", definitiveFailure: false
      };
    }
  });
  await assert.rejects(service.issue(recipient, "account_login"), OtpDeliveryError);
  const reservation = db.prepare(
    "SELECT status, outcome_code FROM otp_issue_reservations LIMIT 1"
  ).get();
  assert.equal(reservation.status, "uncertain");
  assert.equal(reservation.outcome_code, "provider_outcome_ambiguous");
});

test("concurrent issuance during provider outage reserves and releases exactly one slot", async () => {
  const { db, storage } = setup();
  let releaseFirst;
  const gate = new Promise(resolve => { releaseFirst = resolve; });
  let sends = 0;
  const outageService = new OtpService({
    store: storage,
    emailRouter: {
      async send() {
        sends += 1;
        if (sends === 1) {
          await gate;
          return {
            provider: null, accepted: false, httpStatus: 503,
            errorCode: "provider_failed", definitiveFailure: true
          };
        }
        return { provider: "resend", accepted: true, httpStatus: 200, errorCode: null };
      }
    },
    config: {
      recipientHmacSaltBase64: key,
      otpHmacSecretBase64: key,
      emailFrom: "Auth Engine <auth@example.invalid>"
    },
    generateCode: () => code
  });
  const calls = Array.from({ length: 8 }, () => outageService.issue(recipient, "account_login"));
  const resultsPromise = Promise.allSettled(calls);
  await new Promise(resolve => setTimeout(resolve, 0));
  releaseFirst();
  const results = await resultsPromise;
  assert.equal(sends, 1);
  assert.equal(results.filter(result => result.status === "rejected" && result.reason instanceof OtpRateLimitError).length, 7);
  assert.equal(results.filter(result => result.status === "rejected" && result.reason instanceof OtpDeliveryError).length, 1);
  assert.equal(db.prepare(
    "SELECT COUNT(*) AS count FROM otp_issue_reservations WHERE status IN ('reserved', 'committed', 'uncertain')"
  ).get().count, 0);

  // A new request can reserve the released slot after the outage failure.
  await outageService.issue(recipient, "account_login");
  assert.equal(sends, 2);
});

test("release racing a new reservation never underflows or releases another request", async () => {
  const { db, storage } = setup();
  const recipientRef = "b".repeat(64);
  assert.equal(await storage.reserveOtpIssue("old-reservation", recipientRef, 60, 5), true);

  const [released, newReserved] = await Promise.all([
    storage.releaseOtpIssueReservation("old-reservation", "providers_definitively_rejected"),
    storage.reserveOtpIssue("new-reservation", recipientRef, 60, 5)
  ]);
  assert.equal(released, true);
  if (!newReserved) {
    assert.equal(await storage.reserveOtpIssue("new-reservation", recipientRef, 60, 5), true);
  }

  assert.equal(await storage.releaseOtpIssueReservation("old-reservation", "duplicate_release"), false);
  const rows = db.prepare(
    "SELECT id, status FROM otp_issue_reservations ORDER BY id"
  ).all();
  assert.equal(rows.find(row => row.id === "old-reservation").status, "released");
  assert.equal(rows.find(row => row.id === "new-reservation").status, "reserved");
  assert.equal(db.prepare(
    "SELECT COUNT(*) AS count FROM otp_issue_reservations WHERE recipient_ref = ? AND status IN ('reserved', 'committed', 'uncertain')"
  ).get(recipientRef).count, 1);
});


function emailRouterHarness(fetcher) {
  const logs = [];
  const cooldowns = [];
  const store = {
    async appendDeliveryLog(entry) { logs.push(entry); },
    async getSetting() { return null; },
    async isProviderCoolingDown() { return false; },
    async tripProviderCooldown(provider, seconds) { cooldowns.push({ provider, seconds }); }
  };
  const router = new ResendBrevoEmailRouter({
    resendApiKey: "resend-test-key",
    brevoApiKey: "brevo-test-key",
    defaultFrom: "Auth Engine <auth@example.invalid>",
    hmacSaltBase64: key,
    cooldownSeconds: 60
  }, store, fetcher);
  return { router, logs, cooldowns };
}

const emailMessage = {
  from: "Auth Engine <auth@example.invalid>",
  to: "recipient@example.invalid",
  subject: "Staging diagnostic test",
  text: "SENSITIVE_TEST_BODY_MUST_NOT_APPEAR_IN_LOGS"
};

test("fetch timeout is classified safely and eligible fallback succeeds", async () => {
  const calls = [];
  const { router, logs, cooldowns } = emailRouterHarness(async (url) => {
    calls.push(String(url));
    if (String(url).includes("resend.com")) {
      throw Object.assign(new Error("private exception details"), { name: "TimeoutError" });
    }
    return new Response("{}", { status: 202 });
  });

  const result = await router.send(emailMessage);
  assert.equal(result.accepted, true);
  assert.equal(result.provider, "brevo");
  assert.equal(calls.length, 2);
  assert.equal(logs[0].errorCode, "timeout");
  assert.equal(logs[0].httpStatus, null);
  assert.equal(logs[1].outcome, "accepted");
  assert.deepEqual(cooldowns, [{ provider: "resend", seconds: 60 }]);
  assert.equal(JSON.stringify(logs).includes("private exception details"), false);
  assert.equal(JSON.stringify(logs).includes("SENSITIVE_TEST_BODY"), false);
});

test("generic fetch failure is classified as network_error and both providers remain ambiguous", async () => {
  const { router, logs, cooldowns } = emailRouterHarness(async () => {
    throw new TypeError("private network exception details");
  });

  const result = await router.send(emailMessage);
  assert.equal(result.accepted, false);
  assert.equal(result.provider, "brevo");
  assert.equal(result.errorCode, "network_error");
  assert.equal(result.httpStatus, null);
  assert.equal(result.definitiveFailure, false);
  assert.deepEqual(logs.map((entry) => entry.errorCode), ["network_error", "network_error"]);
  assert.deepEqual(cooldowns.map((entry) => entry.provider), ["resend", "brevo"]);
  assert.equal(JSON.stringify(logs).includes("private network exception details"), false);
  assert.equal(JSON.stringify(logs).includes("SENSITIVE_TEST_BODY"), false);
});

test("HTTP 400 and 422 remain terminal and do not call the secondary provider", async () => {
  for (const status of [400, 422]) {
    let calls = 0;
    const { router, logs, cooldowns } = emailRouterHarness(async () => {
      calls += 1;
      return new Response("rejected", { status });
    });

    const result = await router.send(emailMessage);
    assert.equal(result.accepted, false);
    assert.equal(result.httpStatus, status);
    assert.equal(result.errorCode, `http_${status}`);
    assert.equal(result.definitiveFailure, true);
    assert.equal(calls, 1);
    assert.equal(logs.length, 1);
    assert.equal(cooldowns.length, 0);
  }
});

test("HTTP 401 still trips cooldown and falls back to the next provider", async () => {
  let calls = 0;
  const { router, logs, cooldowns } = emailRouterHarness(async () => {
    calls += 1;
    return calls === 1
      ? new Response("unauthorized", { status: 401 })
      : new Response("{}", { status: 202 });
  });

  const result = await router.send(emailMessage);
  assert.equal(result.accepted, true);
  assert.equal(result.provider, "brevo");
  assert.equal(calls, 2);
  assert.equal(logs[0].errorCode, "http_401");
  assert.deepEqual(cooldowns, [{ provider: "resend", seconds: 60 }]);
});
