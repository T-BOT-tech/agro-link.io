import type { DeliveryLog, DeliveryLogStore, IdentityLink, IdentityLinkStore } from "./adapters";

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

export class D1Storage implements DeliveryLogStore, IdentityLinkStore {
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
      `SELECT issuer, subject, external_identity_id
       FROM identity_links WHERE issuer = ? AND subject = ? LIMIT 1`
    ).bind(issuer, subject).first<{
      issuer: string;
      subject: string;
      external_identity_id: string;
    }>();

    if (!row) return null;
    return {
      issuer: row.issuer,
      subject: row.subject,
      externalIdentityId: row.external_identity_id
    };
  }
}
