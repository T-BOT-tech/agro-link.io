import { canonicalJson, hashChainEntry, sha256Hex, verifyDeviceSignature, type CanonicalChainEntry, type DeviceSignatureAlgorithm } from "./hash-chain.ts";

interface Statement {
  bind(...values: unknown[]): Statement;
  first<T = Record<string, unknown>>(): Promise<T | null>;
  all<T = Record<string, unknown>>(): Promise<{ results?: T[] }>;
  run(): Promise<unknown>;
}
interface D1Like {
  prepare(sql: string): Statement;
  batch(statements: Statement[]): Promise<unknown>;
}
interface R2ObjectBucketLike {
  put(key: string, value: string, options?: { httpMetadata?: { contentType?: string }, customMetadata?: Record<string, string> }): Promise<unknown>;
}
interface Claims { issuer: string; subject: string }
interface AgrifieldEnv {
  DB: D1Like;
  AUDIT_CHECKPOINTS: R2ObjectBucketLike;
}
interface DeviceRow { id: string; user_id: string; org_id: string; public_key_jwk: string }
interface IdentityRow { user_id: string | null; user_status: string | null }
interface InviteRow { id: string; org_id: string; role: string; expires_at: number }
interface ChainRow extends CanonicalChainEntry {
  id: string; entry_hash: string; signature_b64: string; recorded_at: number;
}
const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), {
  status, headers: { "Content-Type": "application/json", "Cache-Control": "no-store" }
});
const now = () => Math.floor(Date.now() / 1000);
const uuid = () => crypto.randomUUID();

async function resolveUserId(env: AgrifieldEnv, claims: Claims): Promise<string | null> {
  const lookup = () => env.DB.prepare(
    "SELECT l.user_id, u.status AS user_status FROM identity_links l LEFT JOIN users u ON u.id = l.user_id WHERE l.issuer = ? AND l.subject = ? LIMIT 1"
  ).bind(claims.issuer, claims.subject).first<IdentityRow>();

  let link = await lookup();
  if (link) {
    return link.user_id && link.user_status === "active" ? link.user_id : null;
  }

  // First-seen OIDC identities receive an opaque internal user ID. The
  // issuer/subject uniqueness constraint makes concurrent first sign-ins safe.
  const timestamp = now();
  const userId = uuid();
  await env.DB.batch([
    env.DB.prepare(
      "INSERT INTO users (id, status, created_at, updated_at) SELECT ?, 'active', ?, ? WHERE NOT EXISTS (SELECT 1 FROM identity_links WHERE issuer = ? AND subject = ?)"
    ).bind(userId, timestamp, timestamp, claims.issuer, claims.subject),
    env.DB.prepare(
      "INSERT INTO identity_links (id, issuer, subject, user_id, external_identity_id, created_at, updated_at) SELECT ?, ?, ?, ?, NULL, ?, ? WHERE EXISTS (SELECT 1 FROM users WHERE id = ? AND status = 'active') AND NOT EXISTS (SELECT 1 FROM identity_links WHERE issuer = ? AND subject = ?) ON CONFLICT(issuer, subject) DO NOTHING"
    ).bind(uuid(), claims.issuer, claims.subject, userId, timestamp, timestamp, userId, claims.issuer, claims.subject)
  ]);

  link = await lookup();
  return link?.user_id && link.user_status === "active" ? link.user_id : null;
}
function safeEqual(a: string, b: string): boolean {
  const left = new TextEncoder().encode(a);
  const right = new TextEncoder().encode(b);
  if (left.length !== right.length) return false;
  let diff = 0;
  for (let i = 0; i < left.length; i++) diff |= left[i] ^ right[i];
  return diff === 0;
}
async function readJson(request: Request): Promise<Record<string, unknown> | null> {
  try {
    const value = await request.json();
    return value && typeof value === "object" && !Array.isArray(value) ? value as Record<string, unknown> : null;
  } catch { return null; }
}
async function deviceFor(env: AgrifieldEnv, deviceId: string, orgId: string, userId: string): Promise<DeviceRow | null> {
  return env.DB.prepare(
    "SELECT id, user_id, org_id, public_key_jwk FROM user_devices WHERE id = ? AND org_id = ? AND user_id = ? AND status = 'active' LIMIT 1"
  ).bind(deviceId, orgId, userId).first<DeviceRow>();
}
async function assignmentActive(env: AgrifieldEnv, orgId: string, userId: string, timestamp: number): Promise<boolean> {
  const row = await env.DB.prepare(
    "SELECT id FROM field_assignments WHERE org_id = ? AND user_id = ? AND active_from <= ? AND (active_to IS NULL OR active_to >= ?) LIMIT 1"
  ).bind(orgId, userId, timestamp, timestamp).first<{ id: string }>();
  return !!row;
}
function parseAlgorithm(value: unknown): DeviceSignatureAlgorithm | null {
  return value === "ECDSA_P256_SHA256" || value === "Ed25519" ? value : null;
}
function parseJwk(value: string): JsonWebKey | null {
  try { return JSON.parse(value) as JsonWebKey; } catch { return null; }
}

export async function handleAgrifieldRequest(
  request: Request, env: AgrifieldEnv, claims: Claims
): Promise<Response | null> {
  const url = new URL(request.url);
  const path = url.pathname;
  const userId = await resolveUserId(env, claims);
  if (!userId) return json({ error: "application_user_not_linked" }, 403);

  if (request.method === "POST" && path === "/v1/orgs/invites/claim") {
    const body = await readJson(request);
    if (!body || typeof body.inviteId !== "string" || typeof body.token !== "string" ||
        body.token.length < 24 || body.token.length > 512 ||
        Object.keys(body).some((key) => key !== "inviteId" && key !== "token")) {
      return json({ error: "invalid_invite_claim" }, 422);
    }
    const tokenHash = await sha256Hex(body.token);
    const invite = await env.DB.prepare(
      "SELECT id, org_id, role, expires_at FROM org_invites WHERE id = ? AND token_hash = ? AND claimed_at IS NULL AND expires_at > ? LIMIT 1"
    ).bind(body.inviteId, tokenHash, now()).first<InviteRow>();
    if (!invite) return json({ error: "invite_invalid_or_expired" }, 404);
    const timestamp = now();
    const claimed = env.DB.prepare(
      "UPDATE org_invites SET claimed_by_user_id = ?, claimed_at = ? WHERE id = ? AND token_hash = ? AND claimed_at IS NULL AND expires_at > ?"
    ).bind(userId, timestamp, invite.id, tokenHash, timestamp);
    const membership = env.DB.prepare(
      "INSERT INTO organization_memberships (id, org_id, user_id, role, status, created_at, updated_at) SELECT ?, ?, ?, ?, 'active', ?, ? WHERE EXISTS (SELECT 1 FROM org_invites WHERE id = ? AND claimed_by_user_id = ? AND claimed_at = ?) ON CONFLICT(org_id, user_id) DO UPDATE SET role = excluded.role, status = 'active', updated_at = excluded.updated_at"
    ).bind(uuid(), invite.org_id, userId, invite.role, timestamp, timestamp, invite.id, userId, timestamp);
    await env.DB.batch([claimed, membership]);
    const result = await env.DB.prepare(
      "SELECT claimed_by_user_id FROM org_invites WHERE id = ?"
    ).bind(invite.id).first<{ claimed_by_user_id: string | null }>();
    if (result?.claimed_by_user_id !== userId) return json({ error: "invite_already_claimed" }, 409);
    return json({ claimed: true, organizationId: invite.org_id, role: invite.role });
  }

  const eventsMatch = /^\/v1\/lots\/([^/]+)\/events$/.exec(path);
  if (request.method === "POST" && eventsMatch) {
    const batchId = decodeURIComponent(eventsMatch[1]);
    const body = await readJson(request);
    if (!body || typeof body.orgId !== "string" || typeof body.deviceId !== "string" ||
        typeof body.seqNo !== "number" || !Number.isSafeInteger(body.seqNo) || body.seqNo < 1 ||
        typeof body.eventType !== "string" || typeof body.recordedAt !== "number" || !Number.isSafeInteger(body.recordedAt) || typeof body.payload !== "object" ||
        typeof body.prevHash !== "string" || typeof body.signature !== "string" ||
        !parseAlgorithm(body.signatureAlgorithm) ||
        Object.keys(body).some((key) => !["orgId","deviceId","seqNo","eventType","recordedAt","payload","prevHash","signature","signatureAlgorithm"].includes(key))) {
      return json({ error: "invalid_lot_event" }, 422);
    }
    const timestamp = now();
    if (Math.abs(timestamp - body.recordedAt) > 300) return json({ error: "event_timestamp_out_of_range" }, 422);
    const device = await deviceFor(env, body.deviceId, body.orgId, userId);
    if (!device || !(await assignmentActive(env, body.orgId, userId, timestamp))) {
      return json({ error: "active_device_or_assignment_required" }, 403);
    }
    const latest = await env.DB.prepare(
      "SELECT seq_no, entry_hash FROM audit_chain WHERE org_id = ? AND batch_id = ? ORDER BY seq_no DESC LIMIT 1"
    ).bind(body.orgId, batchId).first<{ seq_no: number; entry_hash: string }>();
    const expectedSeq = (latest?.seq_no ?? 0) + 1;
    const expectedPrev = latest?.entry_hash ?? "GENESIS";
    if (body.seqNo !== expectedSeq || body.prevHash !== expectedPrev) {
      return json({ error: "chain_sequence_conflict", expectedSeqNo: expectedSeq, expectedPrevHash: expectedPrev }, 409);
    }
    const payloadHash = await sha256Hex(canonicalJson(body.payload));
    const entry: CanonicalChainEntry = {
      orgId: body.orgId, batchId, seqNo: body.seqNo, eventType: body.eventType,
      actorUserId: userId, deviceId: device.id, payloadHash, prevHash: body.prevHash, recordedAt: body.recordedAt
    };
    const entryHash = await hashChainEntry(entry);
    const jwk = parseJwk(device.public_key_jwk);
    const valid = !!jwk && await verifyDeviceSignature(jwk, body.signature, entryHash, body.signatureAlgorithm as DeviceSignatureAlgorithm);
    if (!valid) return json({ error: "invalid_device_signature" }, 401);
    try {
      await env.DB.prepare(
        "INSERT INTO audit_chain (id, org_id, batch_id, seq_no, event_type, actor_user_id, device_id, payload_hash, prev_hash, entry_hash, signature_b64, recorded_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
      ).bind(uuid(), body.orgId, batchId, body.seqNo, body.eventType, userId, device.id, payloadHash, body.prevHash, entryHash, body.signature, body.recordedAt).run();
    } catch {
      return json({ error: "chain_sequence_conflict" }, 409);
    }
    return json({ accepted: true, seqNo: body.seqNo, entryHash }, 201);
  }

  const lotMatch = /^\/v1\/lots\/([^/]+)$/.exec(path);
  if (request.method === "GET" && lotMatch) {
    const batchId = decodeURIComponent(lotMatch[1]);
    const rows = await env.DB.prepare(
      "SELECT a.id, a.org_id AS orgId, a.batch_id AS batchId, a.seq_no AS seqNo, a.event_type AS eventType, a.actor_user_id AS actorUserId, a.device_id AS deviceId, a.payload_hash AS payloadHash, a.prev_hash AS prevHash, a.entry_hash, a.signature_b64, a.recorded_at AS recordedAt, d.public_key_jwk FROM audit_chain a JOIN user_devices d ON d.id = a.device_id WHERE a.batch_id = ? AND a.org_id IN (SELECT m.org_id FROM organization_memberships m WHERE m.user_id = ? AND m.status = 'active') ORDER BY a.org_id, a.seq_no"
    ).bind(batchId, userId).all<ChainRow>();
    const chain = rows.results ?? [];
    let integrity = true;
    const seen = new Map<string, { seq: number; hash: string }>();
    for (const row of chain) {
      const prior = seen.get(row.orgId);
      const expectedSeq = (prior?.seq ?? 0) + 1;
      const expectedPrev = prior?.hash ?? "GENESIS";
      const entry: CanonicalChainEntry = {
        orgId: row.orgId, batchId: row.batchId, seqNo: row.seqNo, eventType: row.eventType,
        actorUserId: row.actorUserId, deviceId: row.deviceId, payloadHash: row.payloadHash,
        prevHash: row.prevHash, recordedAt: row.recordedAt
      };
      if (row.seqNo !== expectedSeq || row.prevHash !== expectedPrev ||
          !safeEqual(await hashChainEntry(entry), row.entry_hash)) integrity = false;
      seen.set(row.orgId, { seq: row.seqNo, hash: row.entry_hash });
    }
    const types = new Set(chain.map((item) => item.eventType.toLowerCase()));
    const readiness = {
      hasFarmGeolocation: types.has("farm_geolocation") || types.has("farm_location"),
      hasPlotBoundary: types.has("plot_boundary") || types.has("plot_georeference"),
      hasSupplierEvidence: types.has("supplier_evidence") || types.has("supplier_identity"),
      hasProductionEvidence: types.has("production_evidence") || types.has("harvest"),
      chainIntegrityVerified: integrity
    };
    return json({ batchId, events: chain, integrity: integrity ? "verified" : "failed", eudrReadiness: readiness });
  }

  const checkpointMatch = /^\/v1\/lots\/([^/]+)\/checkpoint$/.exec(path);
  if (request.method === "POST" && checkpointMatch) {
    const batchId = decodeURIComponent(checkpointMatch[1]);
    const body = await readJson(request);
    if (!body || typeof body.orgId !== "string" || typeof body.deviceId !== "string" ||
        typeof body.signature !== "string" || typeof body.exportedAt !== "number" || !Number.isSafeInteger(body.exportedAt) || !parseAlgorithm(body.signatureAlgorithm)) {
      return json({ error: "invalid_checkpoint_request" }, 422);
    }
    const membership = await env.DB.prepare(
      "SELECT id FROM organization_memberships WHERE org_id = ? AND user_id = ? AND status = 'active' LIMIT 1"
    ).bind(body.orgId, userId).first<{ id: string }>();
    const device = await deviceFor(env, body.deviceId, body.orgId, userId);
    if (!membership || !device) return json({ error: "active_membership_and_device_required" }, 403);
    const result = await env.DB.prepare(
      "SELECT id, org_id AS orgId, batch_id AS batchId, seq_no AS seqNo, event_type AS eventType, actor_user_id AS actorUserId, device_id AS deviceId, payload_hash AS payloadHash, prev_hash AS prevHash, entry_hash, signature_b64, recorded_at AS recordedAt FROM audit_chain WHERE org_id = ? AND batch_id = ? ORDER BY seq_no"
    ).bind(body.orgId, batchId).all<ChainRow>();
    const timestamp = now();
    if (Math.abs(timestamp - body.exportedAt) > 300) return json({ error: "checkpoint_timestamp_out_of_range" }, 422);
    const snapshot = { orgId: body.orgId, batchId, exportedAt: body.exportedAt, events: result.results ?? [] };
    const snapshotJson = canonicalJson(snapshot);
    const snapshotHash = await sha256Hex(snapshotJson);
    const jwk = parseJwk(device.public_key_jwk);
    if (!jwk || !(await verifyDeviceSignature(jwk, body.signature, snapshotHash, body.signatureAlgorithm as DeviceSignatureAlgorithm))) {
      return json({ error: "invalid_checkpoint_signature" }, 401);
    }
    const key = `${body.orgId}/${batchId}/${snapshot.exportedAt}-${snapshotHash}.json`;
    await env.AUDIT_CHECKPOINTS.put(key, snapshotJson, {
      httpMetadata: { contentType: "application/json" },
      customMetadata: { orgId: body.orgId, batchId, snapshotHash }
    });
    return json({ exported: true, key, snapshotHash }, 201);
  }
  return null;
}
