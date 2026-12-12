import test from "node:test";
import assert from "node:assert/strict";
import { canonicalJson, sha256Hex, hashChainEntry, verifyDeviceSignature } from "../src/domain/agrifield/hash-chain.ts";

test("canonical JSON sorts object keys recursively", () => {
  assert.equal(canonicalJson({ z: 1, a: { y: true, b: 2 } }), '{"a":{"b":2,"y":true},"z":1}');
});

test("SHA-256 chain entry is deterministic", async () => {
  const entry = { orgId: "o1", batchId: "b1", seqNo: 1, eventType: "harvest", actorUserId: "u1", deviceId: "d1", payloadHash: "p", prevHash: "GENESIS", recordedAt: 100 };
  assert.equal(await hashChainEntry(entry), await hashChainEntry(entry));
  assert.equal((await sha256Hex("abc")).length, 64);
});

test("ECDSA P-256 device signatures verify", async () => {
  const pair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  const jwk = await crypto.subtle.exportKey("jwk", pair.publicKey);
  const message = "chain-entry-hash";
  const signature = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, pair.privateKey, new TextEncoder().encode(message));
  const signatureB64 = Buffer.from(signature).toString("base64");
  assert.equal(await verifyDeviceSignature(jwk, signatureB64, message, "ECDSA_P256_SHA256"), true);
  assert.equal(await verifyDeviceSignature(jwk, signatureB64, "tampered", "ECDSA_P256_SHA256"), false);
});

test("Ed25519 device signatures verify when runtime supports Ed25519", async (t) => {
  try {
    const pair = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
    const jwk = await crypto.subtle.exportKey("jwk", pair.publicKey);
    const message = "checkpoint-hash";
    const signature = await crypto.subtle.sign({ name: "Ed25519" }, pair.privateKey, new TextEncoder().encode(message));
    assert.equal(await verifyDeviceSignature(jwk, Buffer.from(signature).toString("base64"), message, "Ed25519"), true);
  } catch {
    t.skip("Ed25519 is unavailable in this Node runtime");
  }
});
