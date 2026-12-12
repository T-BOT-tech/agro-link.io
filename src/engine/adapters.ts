export interface AuthClaims {
  issuer: string;
  subject: string;
  audience: string | string[];
  expiresAt?: number;
  issuedAt?: number;
}

export interface AuthVerifier {
  verifyAccessToken(token: string): Promise<AuthClaims>;
}

export interface DeliveryLog {
  id: string;
  provider: "resend" | "brevo";
  recipientRef: string;
  outcome: "accepted" | "failed";
  httpStatus: number | null;
  errorCode: string | null;
}

export interface DeliveryLogStore {
  appendDeliveryLog(log: DeliveryLog): Promise<void>;
  getSetting(key: string): Promise<string | null>;
  isProviderCoolingDown(provider: "resend" | "brevo"): Promise<boolean>;
  tripProviderCooldown(provider: "resend" | "brevo", seconds: number): Promise<void>;
}

export interface IdentityLink {
  issuer: string;
  subject: string;
  userId: string | null;
  /** Deprecated legacy provider identifier; new links leave this null. */
  externalIdentityId: string | null;
}

export interface IdentityLinkStore {
  findIdentityLink(issuer: string, subject: string): Promise<IdentityLink | null>;
}

export interface OtpChallenge {
  id: string;
  recipientRef: string;
  purpose: string;
  codeDigest: string;
  expiresAt: number;
  attempts: number;
  maxAttempts: number;
  status: "issuing" | "pending" | "consumed" | "locked" | "expired" | "failed";
}

export interface OtpChallengeStore {
  reserveOtpIssue(reservationId: string, recipientRef: string, cooldownSeconds: number, hourlyLimit: number): Promise<boolean>;
  commitOtpIssueReservation(reservationId: string): Promise<boolean>;
  releaseOtpIssueReservation(reservationId: string, outcomeCode: string): Promise<boolean>;
  markOtpIssueReservationUncertain(reservationId: string, outcomeCode: string): Promise<boolean>;
  reserveOtpVerifyAttempt(scope: "recipient" | "ip", identifierRef: string, windowSeconds: number, limit: number): Promise<boolean>;
  createOtpChallenge(challenge: {
    id: string;
    recipientRef: string;
    purpose: string;
    codeDigest: string;
    expiresAt: number;
    maxAttempts: number;
  }): Promise<void>;
  activateOtpChallenge(id: string): Promise<boolean>;
  failOtpChallenge(id: string): Promise<void>;
  getOtpChallenge(id: string): Promise<OtpChallenge | null>;
  recordOtpFailure(id: string, now: number): Promise<boolean>;
  consumeOtpChallenge(id: string, now: number): Promise<boolean>;
}

export interface EmailMessage {
  from: string;
  to: string;
  subject: string;
  text?: string;
  html?: string;
}

export interface EmailProviderResult {
  provider: "resend" | "brevo" | null;
  accepted: boolean;
  httpStatus: number | null;
  errorCode: string | null;
  /** True only when every attempted provider definitively rejected delivery, or no provider was attempted. */
  definitiveFailure?: boolean;
}

export interface EmailRouter {
  send(message: EmailMessage): Promise<EmailProviderResult>;
}

export interface Logger {
  info(event: string, fields?: Record<string, string | number | boolean | null>): void;
  error(event: string, fields?: Record<string, string | number | boolean | null>): void;
}
