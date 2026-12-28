import test from "node:test";
import assert from "node:assert/strict";
import Consent from "../consent.js";
import { createVerifier } from "./index.mjs";

const app = "example", item = "workspace", fid = "4294968000";
const can = "publish", digest = "abcd".repeat(16);
const expected = { app, item, fid, can, digest };
const issuer = await crypto.subtle.generateKey("Ed25519", true, ["sign", "verify"]);
const issuerPrivPkcs8 = new Uint8Array(await crypto.subtle.exportKey("pkcs8", issuer.privateKey));
const issuerPub = new Uint8Array(await crypto.subtle.exportKey("raw", issuer.publicKey));
const now = Math.floor(Date.now() / 1000);
async function fixture(until = now + 300) {
  const issued = await Consent.createDelegation({}, { issuerPrivPkcs8, issuerPub, app, item, fid,
    scopes: [can], now: now - 60, until });
  const grant = Consent.publicDelegateGrant(Consent.buildDelegateGrant({ ...issued, fid, app, item }));
  const action = await Consent.signDelegateAction(issued.seed,
    { can, resource: grant.resource, digest, at: now - 30 });
  return { grant, input: { expected, signerId: grant.signerId, action } };
}
const { grant, input } = await fixture();
const active = { state: "active", revision: "1", grant };
const resolve = async () => active;
const consume = async () => "accepted";
const check = createVerifier({ resolve, consume });

test("signed action returns a bounded receipt, without key material", async () => {
  const receipt = await check(input);
  assert.equal(receipt.signerId, grant.signerId);
  assert.equal(receipt.digest, digest);
  assert.ok(Object.isFrozen(receipt));
  assert.ok(!("seed" in receipt) && !("grant" in receipt));
});
test("policy comes from the gateway", async () => {
  for (const change of [{ can: "remove" }, { fid: "1" }, { app: "different" },
    { digest: "ffff".repeat(16) }, { item: "other" }, { can: "*" }])
    await assert.rejects(check({ ...input, expected: { ...expected, ...change } }));
});
test("unknown or revoked authority cannot authorize, including failures during commit", async () => {
  for (const record of [null, { state: "revoked" }, { state: "unknown" },
    { ...active, grant: { ...grant, seed: "disallowed" } }])
    await assert.rejects(createVerifier({ resolve: async () => record, consume })(input));
  for (const decision of ["unavailable", "revoked", undefined, true])
    await assert.rejects(createVerifier({ resolve, consume: async () => decision })(input));
  const offline = async () => { throw new Error("offline"); };
  await assert.rejects(createVerifier({ resolve: offline, consume })(input), { code: "unavailable" });
  await assert.rejects(createVerifier({ resolve, consume: offline })(input), { code: "unavailable" });
});
test("authorization must still be live at acceptance", async () => {
  const expired = await fixture(now - 5);
  const authorize = createVerifier({ resolve: async () => ({ ...active, grant: expired.grant }), consume });
  await assert.rejects(authorize(expired.input));
});
test("concurrent submissions produce one acceptance with an atomic consumer", async () => {
  const used = new Set();
  const authorize = createVerifier({ resolve, consume: async ({ replayKey }) => {
    if (used.has(replayKey)) return "replay";
    used.add(replayKey);
    return "accepted";
  } });
  const results = await Promise.allSettled([authorize(input), authorize(input)]);
  assert.equal(results.filter(r => r.status === "fulfilled").length, 1);
  assert.equal(results.find(r => r.status === "rejected").reason.code, "replay");
});
