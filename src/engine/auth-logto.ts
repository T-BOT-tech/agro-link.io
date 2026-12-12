import { createRemoteJWKSet, jwtVerify, type JWTPayload } from "jose";
import type { AuthClaims, AuthVerifier } from "./adapters";

export interface LogtoAuthConfig {
  issuerUrl: string;
  jwksUrl: string;
  audience: string;
}

export class LogtoAuthVerifier implements AuthVerifier {
  private readonly jwks: ReturnType<typeof createRemoteJWKSet>;

  constructor(private readonly config: LogtoAuthConfig) {
    this.jwks = createRemoteJWKSet(new URL(config.jwksUrl));
  }

  async verifyAccessToken(token: string): Promise<AuthClaims> {
    const { payload } = await jwtVerify(token, this.jwks, {
      issuer: this.config.issuerUrl,
      audience: this.config.audience
    });

    const subject = payload.sub;
    const issuer = payload.iss;
    if (!subject || !issuer) {
      throw new Error("invalid_token_claims");
    }

    return {
      issuer,
      subject,
      audience: payload.aud ?? this.config.audience,
      expiresAt: payload.exp,
      issuedAt: payload.iat
    };
  }
}

export function bearerToken(header: string | null): string | null {
  if (!header) return null;
  const match = /^Bearer\s+(.+)$/i.exec(header.trim());
  return match?.[1] ?? null;
}
