import type {
  DeliveryLog,
  DeliveryLogStore,
  IdentityLink,
  IdentityLinkStore,
  OtpChallenge,
  OtpChallengeStore
} from "./adapters";

interface D1Result<T = unknown> {
  results?: T[];
  success?: boolean;
}

interface D1PreparedStatement {
  bind(...values: unknown[]): D1PreparedStatement;
  first<T = unknown>(): Promise<T | null>;
  run<T = unknown>(): Promise<D1Result<T>>;
}

export interface D1DatabaseLike {
  prepare(query: string): D1PreparedStatement;
}

export class D1Storage implements DeliveryLogStore, IdentityLinkStore, OtpChallengeStore {
  constructor(private readonly db: D1DatabaseLike) {}

  async getSetting(key: string): Promise<string | null> {
    const row = await this.db
      .prepare("SELECT setting_value FROM engine_settings WHERE setting_key = ?")
      .bind(key)
      .first<{ setting_value: string }>();
    return row?.setting_value ?? null;
  }

  async appendDeliveryLog(log: DeliveryLog): Promise<void> {
    await this.db.prepare(
      `INSERT INTO delivery_logs
        (id, provider, recipient_ref, outcome, http_status, error_code)
       VALUES (?, ?, ?, ?, ?, ?)`
    ).bind(
      log.id,
      log.provider,
      log.recipientRef,
      log.outcome,
      log.httpStatus,
      log.errorCode
    ).run();
  }

  async isProviderCoolingDown(provider: "resend" | "brevo"): Promise<boolean> {
    const row = await this.db.prepare(
      "SELECT cooldown_until > unixepoch() AS cooling FROM provider_cooldowns WHERE provider = ?"
    ).bind(provider).first<{ cooling: number }>();
    return row?.cooling === 1;
  }

  async tripProviderCooldown(provider: "resend" | "brevo", seconds: number): Promise<void> {
    await this.db.prepare(
      `INSERT INTO provider_cooldowns (provider, cooldown_until, updated_at)
       VALUES (?, unixepoch() + ?, unixepoch())
       ON CONFLICT(provider) DO UPDATE SET
         cooldown_until = MAX(provider_cooldowns.cooldown_until, excluded.cooldown_until),
         updated_at = unixepoch()`
    ).bind(provider, Math.max(1, Math.floor(seconds))).run();
  }

  async findIdentityLink(issuer: string, subject: string): Promise<IdentityLink | null> {
    const row = await this.db.prepare(
      `SELECT issuer, subject, user_id, external_identity_id
       FROM identity_links WHERE issuer = ? AND subject = ? LIMIT 1`
    ).bind(issuer, subject).first<{
      issuer: string;
      subject: string;
      user_id: string | null;
      external_identity_id: string | null;
    }>();

    if (!row) return null;
    return {
      issuer: row.issuer,
      subject: row.subject,
      userId: row.user_id,
      externalIdentityId: row.external_identity_id
    };
  }

  async reserveOtpIssue(
    reservationId: string,
    recipientRef: string,
    cooldownSeconds: number,
    hourlyLimit: number
  ): Promise<boolean> {
    const row = await this.db.prepare(
      `INSERT INTO otp_issue_reservations
         (id, recipient_ref, status, created_at, updated_at)
       SELECT ?, ?, 'reserved', unixepoch(), unixepoch()
       WHERE (
         SELECT COUNT(*) FROM otp_issue_reservations
         WHERE recipient_ref = ?
           AND created_at > unixepoch() - 3600
           AND status IN ('reserved', 'committed', 'uncertain')
       ) < ?
       AND NOT EXISTS (
         SELECT 1 FROM otp_issue_reservations
         WHERE recipient_ref = ?
           AND created_at > unixepoch() - ?
           AND status IN ('reserved', 'committed', 'uncertain')
       )
       RETURNING id`
    ).bind(
      reservationId, recipientRef, recipientRef, hourlyLimit, recipientRef, cooldownSeconds
    ).first<{ id: string }>();
    return row !== null;
  }

  async commitOtpIssueReservation(reservationId: string): Promise<boolean> {
    const row = await this.db.prepare(
      `UPDATE otp_issue_reservations
       SET status = 'committed', outcome_code = 'delivered', updated_at = unixepoch()
       WHERE id = ? AND status = 'reserved'
       RETURNING id`
    ).bind(reservationId).first<{ id: string }>();
    return row !== null;
  }

  async releaseOtpIssueReservation(reservationId: string, outcomeCode: string): Promise<boolean> {
    const row = await this.db.prepare(
      `UPDATE otp_issue_reservations
       SET status = 'released', outcome_code = ?, updated_at = unixepoch()
       WHERE id = ? AND status = 'reserved'
       RETURNING id`
    ).bind(outcomeCode, reservationId).first<{ id: string }>();
    return row !== null;
  }

  async markOtpIssueReservationUncertain(reservationId: string, outcomeCode: string): Promise<boolean> {
    const row = await this.db.prepare(
      `UPDATE otp_issue_reservations
       SET status = 'uncertain', outcome_code = ?, updated_at = unixepoch()
       WHERE id = ? AND status = 'reserved'
       RETURNING id`
    ).bind(outcomeCode, reservationId).first<{ id: string }>();
    return row !== null;
  }

  async reserveOtpVerifyAttempt(
    scope: "recipient" | "ip", identifierRef: string, windowSeconds: number, limit: number
  ): Promise<boolean> {
    const row = await this.db.prepare(
      `INSERT INTO otp_verify_limits (scope, identifier_ref, window_started_at, attempt_count)
       VALUES (?, ?, unixepoch(), 1)
       ON CONFLICT(scope, identifier_ref) DO UPDATE SET
         window_started_at = CASE WHEN otp_verify_limits.window_started_at <= unixepoch() - ?
           THEN unixepoch() ELSE otp_verify_limits.window_started_at END,
         attempt_count = CASE WHEN otp_verify_limits.window_started_at <= unixepoch() - ?
           THEN 1 ELSE otp_verify_limits.attempt_count + 1 END
       WHERE otp_verify_limits.window_started_at <= unixepoch() - ?
          OR otp_verify_limits.attempt_count < ?
       RETURNING identifier_ref`
    ).bind(scope, identifierRef, windowSeconds, windowSeconds, windowSeconds, limit)
      .first<{ identifier_ref: string }>();
    return row !== null;
  }

  async createOtpChallenge(challenge: {
    id: string;
    recipientRef: string;
    purpose: string;
    codeDigest: string;
    expiresAt: number;
    maxAttempts: number;
  }): Promise<void> {
    await this.db.prepare(
      `INSERT INTO otp_challenges
        (id, recipient_ref, purpose, code_digest, status, expires_at, attempts, max_attempts)
       VALUES (?, ?, ?, ?, 'issuing', ?, 0, ?)`
    ).bind(
      challenge.id,
      challenge.recipientRef,
      challenge.purpose,
      challenge.codeDigest,
      challenge.expiresAt,
      challenge.maxAttempts
    ).run();
  }

  async activateOtpChallenge(id: string): Promise<boolean> {
    const row = await this.db.prepare(
      `UPDATE otp_challenges
       SET status = 'pending', updated_at = unixepoch()
       WHERE id = ? AND status = 'issuing' AND expires_at > unixepoch()
       RETURNING id`
    ).bind(id).first<{ id: string }>();
    return row !== null;
  }

  async failOtpChallenge(id: string): Promise<void> {
    await this.db.prepare(
      `UPDATE otp_challenges
       SET status = 'failed', updated_at = unixepoch()
       WHERE id = ? AND status = 'issuing'`
    ).bind(id).run();
  }

  async getOtpChallenge(id: string): Promise<OtpChallenge | null> {
    const row = await this.db.prepare(
      `SELECT id, recipient_ref, purpose, code_digest, expires_at, attempts, max_attempts, status
       FROM otp_challenges WHERE id = ? LIMIT 1`
    ).bind(id).first<{
      id: string;
      recipient_ref: string;
      purpose: string;
      code_digest: string;
      expires_at: number;
      attempts: number;
      max_attempts: number;
      status: OtpChallenge["status"];
    }>();
    if (!row) return null;
    return {
      id: row.id,
      recipientRef: row.recipient_ref,
      purpose: row.purpose,
      codeDigest: row.code_digest,
      expiresAt: row.expires_at,
      attempts: row.attempts,
      maxAttempts: row.max_attempts,
      status: row.status
    };
  }

  async recordOtpFailure(id: string, now: number): Promise<boolean> {
    const row = await this.db.prepare(
      `UPDATE otp_challenges
       SET attempts = attempts + 1,
           status = CASE WHEN attempts + 1 >= max_attempts THEN 'locked' ELSE status END,
           updated_at = unixepoch()
       WHERE id = ? AND status = 'pending'
         AND expires_at > ? AND attempts < max_attempts
       RETURNING id`
    ).bind(id, now).first<{ id: string }>();
    return row !== null;
  }

  async consumeOtpChallenge(id: string, now: number): Promise<boolean> {
    const row = await this.db.prepare(
      `UPDATE otp_challenges
       SET status = 'consumed', consumed_at = unixepoch(), updated_at = unixepoch()
       WHERE id = ? AND status = 'pending'
         AND expires_at > ? AND attempts < max_attempts
       RETURNING id`
    ).bind(id, now).first<{ id: string }>();
    return row !== null;
  }
}
