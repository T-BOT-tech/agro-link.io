import type {
  DeliveryLogStore,
  EmailMessage,
  EmailProviderResult,
  EmailRouter
} from "./adapters";

export interface EmailRouterConfig {
  resendApiKey: string;
  brevoApiKey: string;
  defaultFrom: string;
  hmacSaltBase64: string;
  cooldownSeconds?: number;
}

type Provider = "resend" | "brevo";

interface ProviderAttempt {
  provider: Provider;
  response: Response | null;
  errorCode: string | null;
}

function parseMailbox(value: string): { name?: string; email: string } {
  const input = value.trim();
  const match = /^(?:"?([^"<]*)"?\\s*)?<([^<>]+)>$/.exec(input);
  const email = (match?.[2] ?? input).trim();
  if (!/^[^\\s<>@]+@[^\\s<>@]+\\.[^\\s<>@]+$/.test(email)) {
    throw new Error("invalid_mailbox");
  }
  const name = match?.[1]?.trim();
  return name ? { name, email } : { email };
}

function decodeBase64(value: string): Uint8Array {
  const binary = atob(value);
  return Uint8Array.from(binary, (char) => char.charCodeAt(0));
}

function toHex(bytes: ArrayBuffer): string {
  return Array.from(new Uint8Array(bytes), (byte) => byte.toString(16).padStart(2, "0")).join("");
}

function shouldFailover(status: number | null, networkFailure: boolean): boolean {
  if (networkFailure || status === null) return true;
  return status === 401 || status === 402 || status === 408 ||
    status === 429 || status >= 500;
}

/**
 * Convert fetch exceptions into a small, safe classification.
 * Never persist exception messages, stacks, request data, or credentials.
 */
function classifyFetchError(error: unknown): string {
  if (typeof error === "object" && error !== null && "name" in error) {
    const name = (error as { name?: unknown }).name;
    if (name === "TimeoutError") return "timeout";
    if (name === "AbortError") return "aborted";
  }
  return "network_error";
}

export class ResendBrevoEmailRouter implements EmailRouter {
  constructor(
    private readonly config: EmailRouterConfig,
    private readonly logs: DeliveryLogStore,
    private readonly fetcher: typeof fetch = fetch
  ) {}

  async send(message: EmailMessage): Promise<EmailProviderResult> {
    const sender = parseMailbox(message.from || this.config.defaultFrom);
    const recipient = parseMailbox(message.to);
    if (!message.subject.trim() || (!message.text && !message.html)) {
      throw new Error("invalid_email_message");
    }

    const recipientRef = await this.recipientReference(recipient.email);
    const providers: Provider[] = ["resend", "brevo"];
    let lastResult: EmailProviderResult | null = null;
    let attempted = false;
    let ambiguousAttempt = false;

    for (const provider of providers) {
      if (await this.logs.isProviderCoolingDown(provider)) continue;
      attempted = true;

      const attempt = await this.attempt(provider, sender, recipient, message);
      const status = attempt.response?.status ?? null;
      const accepted = !!attempt.response?.ok;
      const errorCode = accepted
        ? null
        : attempt.errorCode ?? (status ? `http_${status}` : "network_error");

      if (!attempt.response) ambiguousAttempt = true;
      lastResult = { provider, accepted, httpStatus: status, errorCode };

      if (accepted) {
        await this.writeLog(provider, recipientRef, "accepted", status, null);
        return lastResult;
      }

      await this.writeLog(provider, recipientRef, "failed", status, errorCode);
      if (!shouldFailover(status, !attempt.response)) {
        return { ...lastResult, definitiveFailure: !ambiguousAttempt };
      }
      await this.logs.tripProviderCooldown(provider, this.config.cooldownSeconds ?? 60);
    }

    if (lastResult) {
      return { ...lastResult, definitiveFailure: !ambiguousAttempt };
    }
    return {
      provider: null,
      accepted: false,
      httpStatus: null,
      errorCode: attempted ? "delivery_failed" : "providers_in_cooldown",
      definitiveFailure: !ambiguousAttempt
    };
  }

  private async attempt(
    provider: Provider,
    sender: { name?: string; email: string },
    recipient: { name?: string; email: string },
    message: EmailMessage
  ): Promise<ProviderAttempt> {
    const fromLabel = sender.name ? `${sender.name} <${sender.email}>` : sender.email;

    try {
      const response = provider === "resend"
        ? await this.fetcher("https://api.resend.com/emails", {
            method: "POST",
            headers: {
              Authorization: `Bearer ${this.config.resendApiKey}`,
              "Content-Type": "application/json"
            },
            body: JSON.stringify({
              from: fromLabel,
              to: [recipient.email],
              subject: message.subject,
              ...(message.text ? { text: message.text } : {}),
              ...(message.html ? { html: message.html } : {})
            }),
            signal: AbortSignal.timeout(4000)
          })
        : await this.fetcher("https://api.brevo.com/v3/smtp/email", {
            method: "POST",
            headers: {
              "api-key": this.config.brevoApiKey,
              "Content-Type": "application/json"
            },
            body: JSON.stringify({
              sender: { name: sender.name ?? sender.email, email: sender.email },
              to: [{ email: recipient.email, ...(recipient.name ? { name: recipient.name } : {}) }],
              subject: message.subject,
              ...(message.text ? { textContent: message.text } : {}),
              ...(message.html ? { htmlContent: message.html } : {})
            }),
            signal: AbortSignal.timeout(4000)
          });

      return { provider, response, errorCode: null };
    } catch (error) {
      return { provider, response: null, errorCode: classifyFetchError(error) };
    }
  }

  private async recipientReference(email: string): Promise<string> {
    const keyBytes = decodeBase64(this.config.hmacSaltBase64);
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
      new TextEncoder().encode(email.trim().toLowerCase())
    );
    return `hmac-sha256:${toHex(signature)}`;
  }

  private async writeLog(
    provider: Provider,
    recipientRef: string,
    outcome: "accepted" | "failed",
    httpStatus: number | null,
    errorCode: string | null
  ): Promise<void> {
    await this.logs.appendDeliveryLog({
      id: crypto.randomUUID(),
      provider,
      recipientRef,
      outcome,
      httpStatus,
      errorCode
    });
  }
}
