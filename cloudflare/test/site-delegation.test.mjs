import { test } from "node:test";
import assert from "node:assert/strict";
import { deriveSiteKey } from "../../site-key.js";
import * as D from "../src/site-delegation.js";

// Endpoint logic minus the Durable Object shell: verify functions
// gate the routes, apply* transitions are what the DO persists.
const entropy = new TextEncoder().encode(
  "hyperpass-prototype-test-entropy-not-a-real-account");

async function fixture() {
  const siteKey = await deriveSiteKey(entropy, 0);
  const inc = await crypto.subtle.generateKey({ name: "Ed25519" }, true,
    ["sign", "verify"]);
  const incrementorPub = D.b64url(new Uint8Array(
    await crypto.subtle.exportKey("raw", inc.publicKey)));
  const now = Date.now();
  const cert = { v: 1, id: "worker-test-1", scope: "site.publish",
    ipns: siteKey.ipnsName, app: "composer",
    origin: "https://composer.example", incrementorPub,
    issuedAt: now, expiresAt: now + 7 * 86400e3 };
  const sig = await D.signCert(siteKey.privateKey, cert);
  const intent = { certId: cert.id, ipns: cert.ipns,
    cid: "bafybeidpyzttahiuysz6ne7int4tof3smhugmsqhwirmgjuf2tlguwl2ze",
    sequence: 1, time: Math.floor(now / 1000) };
  const intentSig = await D.signIntent(inc.privateKey, intent);
  return { siteKey, inc, cert, sig, intent, intentSig };
}

test("bad cert is a plain 4xx error, not a pass", async () => {
  assert.match(await D.verifyCert(null, null), /missing/);
  assert.match(await D.verifyCert({ v: 1 }, "x"), /delegation/);
  const { cert } = await fixture();
  assert.match(await D.verifyCert(cert, "AAAA"), /does not match/);
});

test("register, intent reserve, replay and revoke sequence", async () => {
  const { cert, sig, intent, intentSig } = await fixture();
  assert.equal(await D.verifyCert(cert, sig), null);
  assert.equal(await D.authorizeIntent({ cert, sig, intent, intentSig }), null);
  const state = D.emptyDelegationState();
  assert.equal(D.applyRegister(state, cert, sig).status, 200);
  assert.deepEqual(D.applyPublishIntent(state, cert, sig, intent),
    { status: 200, ok: true, sequence: 1 });
  assert.equal(D.applyPublishIntent(state, cert, sig, intent).status, 409);
  assert.equal(D.applyRevoke(state, cert.id).status, 200);
  assert.equal(D.applyPublishIntent(state, cert, sig,
    { ...intent, sequence: 2 }).status, 403);
});

test("expired cert and bad intent sig reject at authorize", async () => {
  const { siteKey, cert, sig, intent, intentSig } = await fixture();
  const expired = { ...cert, issuedAt: Date.now() - 8 * 86400e3,
    expiresAt: Date.now() - 86400e3 };
  assert.match(await D.authorizeIntent({ cert: expired,
    sig: await D.signCert(siteKey.privateKey, expired),
    intent: { ...intent, certId: expired.id }, intentSig }), /expired/);
  assert.match(await D.authorizeIntent({ cert, sig, intent,
    intentSig: await D.signIntent(siteKey.privateKey, intent) }),
    /intent signature/);
});
