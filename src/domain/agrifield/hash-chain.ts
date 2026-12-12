export type DeviceSignatureAlgorithm = "ECDSA_P256_SHA256" | "Ed25519";

export interface CanonicalChainEntry {
  orgId: string;
  batchId: string;
  seqNo: number;
  eventType: string;
  actorUserId: string;
  deviceId: string;
  payloadHash: string;
  prevHash: string;
  recordedAt: number;
}

function normalize(value: unknown): unknown {
  if (value === null || typeof value === "string" || typeof value === "boolean") return value;
  if (typeof value === "number") {
    if (!Number.isFinite(value)) throw new TypeError("canonical_json_non_finite_number");
    return Object.is(value, -0) ? 0 : value;
  }
  if (Array.isArray(value)) return value.map(normalize);
  if (typeof value === "object") {
    const source = value as Record<string, unknown>;
    const result: Record<string, unknown> = {};
    for (const key of Object.keys(source).sort()) {
      if (source[key] === undefined) throw new TypeError("canonical_json_undefined");
      result[key] = normalize(source[key]);
    }
    return result;
  }
  throw new TypeError("canonical_json_unsupported_type");
}

export function canonicalJson(value: unknown): string {
  return JSON.stringify(normalize(value));
}

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {\n  const copy = new Uint8Array(bytes.byteLength);\n  copy.set(bytes);\n  return copy.buffer;\n}\n\nexport async function sha256Hex(value: string | Uint8Array): Promise<string> {
  const bytes = typeof value === "string" ? new TextEncoder().encode(value) : value;
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", toArrayBuffer(bytes)));
  return Array.from(digest, (byte) => byte.toString(16).padStart(2, "0")).join("");
}

export async function hashChainEntry(entry: CanonicalChainEntry): Promise<string> {
  return sha256Hex(canonicalJson(entry));
}

function decodeBase64(value: string): Uint8Array {
  const binary = atob(value);
  return Uint8Array.from(binary, (character) => character.charCodeAt(0));
}

export async function verifyDeviceSignature(
  publicKeyJwk: JsonWebKey,
  signatureB64: string,
  signedValue: string,
  algorithm: DeviceSignatureAlgorithm
): Promise<boolean> {
  try {
    const signature = decodeBase64(signatureB64);
    const data = new TextEncoder().encode(signedValue);
    if (algorithm === "ECDSA_P256_SHA256") {
      const key = await crypto.subtle.importKey(
        "jwk", publicKeyJwk, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]
      );
      return crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key, toArrayBuffer(signature), toArrayBuffer(data));
    }
    const key = await crypto.subtle.importKey(
      "jwk", publicKeyJwk, { name: "Ed25519" }, false, ["verify"]
    );
    return crypto.subtle.verify({ name: "Ed25519" }, key, toArrayBuffer(signature), toArrayBuffer(data));
  } catch {
    return false;
  }
}
