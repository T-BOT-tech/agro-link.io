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
