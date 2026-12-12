import { D1Storage, type D1DatabaseLike } from "./engine/d1-storage";
import { bearerToken, LogtoAuthVerifier } from "./engine/auth-logto";
import { ResendBrevoEmailRouter } from "./engine/router-email";
import type { EmailMessage, Logger } from "./engine/adapters";

interface Env {
  DB: D1DatabaseLike;
  AUTH_ISSUER_URL: string;
  AUTH_JWKS_URL: string;
  AUTH_AUDIENCE: string;
  RESEND_API_KEY: string;
  BREVO_API_KEY: string;
  EMAIL_FROM: string;
  LOG_PII_HMAC_SALT_B64: string;
  DELIVERY_API_KEY?: string;
}

const logger: Logger = {
  info(event, fields) {
    console.log(JSON.stringify({ level: "info", event, ...fields }));
  },
  error(event, fields) {
    console.error(JSON.stringify({ level: "error", event, ...fields }));
  }
};

function json(data: unknown, status = 200): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json", "Cache-Control": "no-store" }
  });
}

function readBearer(request: Request): string | null {
  return bearerToken(request.headers.get("Authorization"));
}

async function authorizeDeliveryRequest(request: Request, env: Env): Promise<Response | null> {
  const configuredKey = env.DELIVERY_API_KEY;
  if (!configuredKey || configuredKey.length < 32) {
    return json({ error: "delivery_auth_not_configured" }, 503);
  }

  const suppliedKey = request.headers.get("X-Delivery-API-Key") ?? "";
  if (!suppliedKey || suppliedKey.length > 512) {
    return json({ error: "unauthorized" }, 401);
  }

  const encoder = new TextEncoder();
  const [expectedDigest, suppliedDigest] = await Promise.all([
    crypto.subtle.digest("SHA-256", encoder.encode(configuredKey)),
    crypto.subtle.digest("SHA-256", encoder.encode(suppliedKey))
  ]);
  const expected = new Uint8Array(expectedDigest);
  const supplied = new Uint8Array(suppliedDigest);
  let difference = 0;
  for (let index = 0; index < expected.length; index += 1) {
    difference |= expected[index] ^ supplied[index];
  }

  return difference === 0 ? null : json({ error: "unauthorized" }, 401);
}

async function verifyRequest(request: Request, env: Env) {
  const token = readBearer(request);
  if (!token) return { kind: "error" as const, response: json({ error: "unauthorized" }, 401) };

  try {
    const verifier = new LogtoAuthVerifier({
      issuerUrl: env.AUTH_ISSUER_URL,
      jwksUrl: env.AUTH_JWKS_URL,
      audience: env.AUTH_AUDIENCE
    });
    const claims = await verifier.verifyAccessToken(token);
    return { kind: "ok" as const, claims };
  } catch {
    return { kind: "error" as const, response: json({ error: "invalid_token" }, 401) };
  }
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);
    if (request.method === "GET" && url.pathname === "/health") {
      return json({ status: "ok", service: "auth-delivery-engine", version: "0.1" });
    }

    if (request.method === "POST" && url.pathname === "/v1/auth/verify") {
      const auth = await verifyRequest(request, env);
      if (auth.kind === "error") return auth.response;

      const storage = new D1Storage(env.DB);
      const identityLink = await storage.findIdentityLink(auth.claims.issuer, auth.claims.subject);
      return json({
        authenticated: true,
        issuer: auth.claims.issuer,
        subject: auth.claims.subject,
        linkedIdentity: !!identityLink,
        externalIdentityId: identityLink?.externalIdentityId ?? null
      });
    }

    if (request.method === "POST" && url.pathname === "/v1/email/send") {
      const authorizationFailure = await authorizeDeliveryRequest(request, env);
      if (authorizationFailure) return authorizationFailure;

      let body: Partial<EmailMessage>;
      try {
        body = await request.json() as Partial<EmailMessage>;
      } catch {
        return json({ error: "invalid_json" }, 400);
      }

      if (
        typeof body.to !== "string" ||
        typeof body.subject !== "string" ||
        (!body.text && !body.html) ||
        (body.text !== undefined && typeof body.text !== "string") ||
        (body.html !== undefined && typeof body.html !== "string") ||
        (body.from !== undefined && typeof body.from !== "string")
      ) {
        return json({ error: "invalid_email_payload" }, 422);
      }

      try {
        const storage = new D1Storage(env.DB);
        const router = new ResendBrevoEmailRouter({
          resendApiKey: env.RESEND_API_KEY,
          brevoApiKey: env.BREVO_API_KEY,
          defaultFrom: env.EMAIL_FROM,
          hmacSaltBase64: env.LOG_PII_HMAC_SALT_B64,
        }, storage);

        const result = await router.send({
          from: body.from ?? env.EMAIL_FROM,
          to: body.to,
          subject: body.subject,
          ...(body.text ? { text: body.text } : {}),
          ...(body.html ? { html: body.html } : {})
        });

        return json({
          accepted: result.accepted,
          provider: result.provider,
          httpStatus: result.httpStatus,
          errorCode: result.errorCode
        }, result.accepted ? 202 : 502);
      } catch (error) {
        logger.error("email_send_failed", {
          failureType: error instanceof Error ? error.name : "unknown_error"
        });
        return json({ error: "email_delivery_failed" }, 502);
      }
    }

    return json({ error: "not_found" }, 404);
  }
};
