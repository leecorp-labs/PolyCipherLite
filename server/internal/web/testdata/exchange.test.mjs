// Checks the browser exchange code (static/exchange.js) against a vector
// sealed by the Go code (vector_test.go), and its own round trip.
// Run: node --test (Compose service webtest).
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { LOGIN_INFO, aad, deriveKey, fromBase64, sealFor } from "../static/exchange.js";

const v = JSON.parse(readFileSync(new URL("./vector.json", import.meta.url)));
const b64url = (b) => Buffer.from(b).toString("base64url");

async function serverPrivate() {
  const jwk = { kty: "OKP", crv: "X25519", d: b64url(fromBase64(v.server_private)), x: b64url(fromBase64(v.server_public)) };
  return crypto.subtle.importKey("jwk", jwk, { name: "X25519" }, false, ["deriveBits"]);
}

// openFor is the server side, as internal/unsealx.OpenFor does it.
async function openFor(msg, info, bind) {
  const client = await crypto.subtle.importKey("raw", fromBase64(msg.public_key), { name: "X25519" }, false, []);
  const secret = await crypto.subtle.deriveBits({ name: "X25519", public: client }, await serverPrivate(), 256);
  const key = await deriveKey(secret, msg.id, info);
  const plain = await crypto.subtle.decrypt({ name: "AES-GCM", iv: fromBase64(msg.nonce), additionalData: aad(msg.id, bind) }, key, fromBase64(msg.ciphertext));
  return new TextDecoder().decode(plain);
}

test("opens the message sealed by the Go code", async () => {
  assert.equal(await openFor(v, LOGIN_INFO, v.user), v.passphrase);
});

test("a message bound to one user does not open for another", async () => {
  await assert.rejects(openFor(v, LOGIN_INFO, "bob"));
  await assert.rejects(openFor(v, "pclited/unseal/1", v.user));
});

test("sealFor round trip with the same derivation", async () => {
  const msg = await sealFor(v.server_public, "round-trip-id", LOGIN_INFO, "carol", "carol pass");
  assert.equal(await openFor(msg, LOGIN_INFO, "carol"), "carol pass");
});
