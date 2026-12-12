import type { EmailRouter, OtpChallengeStore } from "./adapters";

const OTP_TTL_SECONDS = 300;
const OTP_MAX_ATTEMPTS = 5;
const OTP_ISSUE_COOLDOWN_SECONDS = 60;
const OTP_HOURLY_LIMIT = 5;
const OTP_VERIFY_WINDOW_SECONDS = 900;
const OTP_VERIFY_RECIPIENT_LIMIT = 10;
const OTP_VERIFY_IP_LIMIT = 120;

export class OtpRateLimitError extends Error {
  constructor() {
    super("otp_rate_limited");
    this.name = "OtpRateLimitError";
  }
}

export class OtpDeliveryError extends Error {
  constructor() {
    super("otp_delivery_failed");
    this.name = "OtpDeliveryError";
  }
}

export interface OtpServiceConfig {
  recipientHmacSaltBase64: string;
  otpHmacSecretBase64: string;
  emailFrom: string;
}

export interface OtpServiceDependencies {
  store: OtpChallengeStore;
  emailRouter: EmailRouter;
  config: OtpServiceConfig;
  now?: () => number;
  generateCode?: () => string;
}

function decodeBase64(value: string): Uint8Array {
  const normalized = value.trim();
  if (!normalized) throw new Error("invalid_hmac_key");
  const binary = atob(normalized);
  return Uint8Array.from(binary, (character) => character.charCodeAt(0));
}

function toHex(bytes: ArrayBuffer): string {
  return Array.from(new Uint8Array(bytes), (byte) => byte.toString(16).padStart(2, "0")).join("");
}

function fromHex(value: string): Uint8Array {
  if (!/^[0-9a-f]{64}$/i.test(value)) return new Uint8Array(0);
  return Uint8Array.from(value.match(/.{2}/g) ?? [], (part) => Number.parseInt(part, 16));
}

function constantTimeHexEqual(left: string, right: string): boolean {
  const a = fromHex(left);
  const b = fromHex(right);
  if (a.length !== 32 || b.length !== 32) return false;
  let difference = 0;
  for (let index = 0; index < 32; index += 1) {
    difference |= a[index] ^ b[index];
  }
  return difference === 0;
}

function generateSixDigitCode(): string {
  const limit = Math.floor(0x100000000 / 1_000_000) * 1_000_000;
  const value = new Uint32Array(1);
  do {
    crypto.getRandomValues(value);
  } while (value[0] >= limit);
  return String(value[0] % 1_000_000).padStart(6, "0");
}

function normalizeRecipient(value: string): string {
  const email = value.trim().toLowerCase();
  if (
    email.length > 254 ||
    !/^[^\s<>@]+@[^\s<>@]+\.[^\s<>@]+$/.test(email)
  ) {
    throw new Error("invalid_otp_recipient");
  }
  return email;
}

function validatePurpose(value: string): string {
  if (!/^[a-z][a-z0-9:_-]{1,63}$/.test(value)) {
    throw new Error("invalid_otp_purpose");
  }
  return value;
}

export class OtpService {
  private readonly now: () => number;
  private readonly generateCode: () => string;

  constructor(private readonly dependencies: OtpServiceDependencies) {
    this.now = dependencies.now ?? (() => Math.floor(Date.now() / 1000));
    this.generateCode = dependencies.generateCode ?? generateSixDigitCode;

    const recipientKey = decodeBase64(dependencies.config.recipientHmacSaltBase64);
    const otpKey = decodeBase64(dependencies.config.otpHmacSecretBase64);
    if (recipientKey.length < 32 || otpKey.length < 32) {
      throw new Error("otp_hmac_keys_must_be_at_least_32_bytes");
    }
  }

  async issue(recipientInput: string, purposeInput: string): Promise<{
    challengeId: string;
    expiresAt: number;
  }> {
    const recipient = normalizeRecipient(recipientInput);
    const purpose = validatePurpose(purposeInput);
    const recipientRef = await this.hmac(
      this.dependencies.config.recipientHmacSaltBase64,
      `otp-recipient:v1:${recipient}`
    );

    const reservationId = crypto.randomUUID();
    const allowed = await this.dependencies.store.reserveOtpIssue(
      reservationId,
      recipientRef,
      OTP_ISSUE_COOLDOWN_SECONDS,
      OTP_HOURLY_LIMIT
    );
    if (!allowed) throw new OtpRateLimitError();

    const challengeId = crypto.randomUUID();
    let code: string;
    let expiresAt: number;
    try {
      code = this.generateCode();
      if (!/^\\d{6}$/.test(code)) throw new Error("invalid_otp_generator_output");
      expiresAt = this.now() + OTP_TTL_SECONDS;
      const codeDigest = await this.hmac(
        this.dependencies.config.otpHmacSecretBase64,
        `otp-code:v1:${challengeId}:${purpose}:${code}`
      );

      await this.dependencies.store.createOtpChallenge({
        id: challengeId,
        recipientRef,
        purpose,
        codeDigest,
        expiresAt,
        maxAttempts: OTP_MAX_ATTEMPTS
      });
    } catch (error) {
      await this.dependencies.store.releaseOtpIssueReservation(
        reservationId, "challenge_setup_failed"
      );
      throw error;
    }

    let result;
    try {
      result = await this.dependencies.emailRouter.send({
        from: this.dependencies.config.emailFrom,
        to: recipient,
        subject: "Your verification code",
        text: `Your verification code is ${code}. It expires in 5 minutes. If you did not request this code, you can ignore this email.`
      });
    } catch {
      await this.dependencies.store.failOtpChallenge(challengeId);
      await this.dependencies.store.markOtpIssueReservationUncertain(
        reservationId, "router_outcome_unknown"
      );
      throw new OtpDeliveryError();
    }

    if (!result.accepted) {
      await this.dependencies.store.failOtpChallenge(challengeId);
      if (result.definitiveFailure === true) {
        await this.dependencies.store.releaseOtpIssueReservation(
          reservationId, "providers_definitively_rejected"
        );
      } else {
        // A timeout/network error may have occurred after provider acceptance.
        // Keep this slot counted to avoid duplicate sends and quota bypass.
        await this.dependencies.store.markOtpIssueReservationUncertain(
          reservationId, "provider_outcome_ambiguous"
        );
      }
      throw new OtpDeliveryError();
    }

    // Delivery is accepted: commit the reservation before challenge activation.
    // If a later database operation fails, the quota remains conservatively used.
    await this.dependencies.store.commitOtpIssueReservation(reservationId);
    const activated = await this.dependencies.store.activateOtpChallenge(challengeId);
    if (!activated) {
      await this.dependencies.store.failOtpChallenge(challengeId);
      throw new OtpDeliveryError();
    }

    return { challengeId, expiresAt };
  }

  async verify(challengeId: string, codeInput: string, clientIp: string): Promise<boolean> {
    if (
      typeof challengeId !== "string" ||
      challengeId.length > 64 ||
      typeof codeInput !== "string" ||
      !/^\d{6}$/.test(codeInput)
    ) {
      return false;
    }

    const ipRef = await this.hmac(
      this.dependencies.config.otpHmacSecretBase64,
      `otp-verify-ip:v1:${clientIp || "unknown"}`
    );
    const ipAllowed = await this.dependencies.store.reserveOtpVerifyAttempt(
      "ip", ipRef, OTP_VERIFY_WINDOW_SECONDS, OTP_VERIFY_IP_LIMIT
    );
    if (!ipAllowed) return false;

    const challenge = await this.dependencies.store.getOtpChallenge(challengeId);
    if (
      !challenge ||
      challenge.status !== "pending" ||
      challenge.expiresAt <= this.now() ||
      challenge.attempts >= challenge.maxAttempts
    ) return false;

    const recipientAllowed = await this.dependencies.store.reserveOtpVerifyAttempt(
      "recipient", challenge.recipientRef, OTP_VERIFY_WINDOW_SECONDS, OTP_VERIFY_RECIPIENT_LIMIT
    );
    if (!recipientAllowed) return false;

    const suppliedDigest = await this.hmac(
      this.dependencies.config.otpHmacSecretBase64,
      `otp-code:v1:${challenge.id}:${challenge.purpose}:${codeInput}`
    );

    if (!constantTimeHexEqual(challenge.codeDigest, suppliedDigest)) {
      await this.dependencies.store.recordOtpFailure(challengeId, this.now());
      return false;
    }

    return this.dependencies.store.consumeOtpChallenge(challengeId, this.now());
  }

  private async hmac(secretBase64: string, value: string): Promise<string> {
    const keyBytes = decodeBase64(secretBase64);
    const keyBuffer = new ArrayBuffer(keyBytes.byteLength);
    new Uint8Array(keyBuffer).set(keyBytes);
    const key = await crypto.subtle.importKey(
      "raw",
      keyBuffer,
      { name: "HMAC", hash: "SHA-256" },
      false,
      ["sign"]
    );
    const signature = await crypto.subtle.sign(
      "HMAC",
      key,
      new TextEncoder().encode(value)
    );
    return toHex(signature);
  }
}
