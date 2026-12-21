import { test } from "node:test";
import assert from "node:assert/strict";
import { deriveSiteKey, signIpnsRecord, ipnsRecordEnvelope } from "../../site-key.js";
import { verifySiteRecord, publicKeyFromIpnsName } from "../src/site-record.js";

const HELLO = "/ipfs/bafybeie5dsld74jmoomvnv4ay7bttqwec23igmbpxfq3ueqkkq7wg57m7u";
const validity = () => new Date(Date.now() + 30 * 86400e3)
  .toISOString().replace(/\.\d{3}Z$/, ".000000000Z");

test("signed hello record verifies against its name", async () => {
  const entropy = new TextEncoder().encode("hyperpass-prototype-test-entropy-not-a-real-account");
  const key = await deriveSiteKey(entropy, 1);
  assert.deepEqual(publicKeyFromIpnsName(key.ipnsName), key.publicKey);
  const record = await signIpnsRecord(key, {
    value: HELLO, validity: validity(), sequence: 1, ttlNs: 300_000_000_000,
  });
  const verified = await verifySiteRecord(key.ipnsName, ipnsRecordEnvelope(record));
  assert.equal(verified.error, undefined);
  assert.equal(verified.value, HELLO);
  assert.equal(verified.sequence, 1);
});

test("record for one name does not verify under another", async () => {
  const entropy = new TextEncoder().encode("hyperpass-prototype-test-entropy-not-a-real-account");
  const a = await deriveSiteKey(entropy, 1);
  const b = await deriveSiteKey(entropy, 2);
  const record = await signIpnsRecord(a, {
    value: HELLO, validity: validity(), sequence: 1, ttlNs: 300_000_000_000,
  });
  const verified = await verifySiteRecord(b.ipnsName, ipnsRecordEnvelope(record));
  assert.match(verified.error, /signature/);
});

test("host-keys fresh site answers 200 found:false, not 404", async () => {
  const { relayHostKeys } = await import("../src/site-push.js");
  const entropy = new TextEncoder().encode("hyperpass-prototype-test-entropy-not-a-real-account");
  const key = await deriveSiteKey(entropy, 3);
  const fresh = await relayHostKeys(key.ipnsName, async () =>
    new Response(JSON.stringify({ error: "not found" }), { status: 404 }));
  assert.equal(fresh.status, 200);
  assert.deepEqual(fresh.body, { found: false, bound: false, sequence: 0 });
  const bound = await relayHostKeys(key.ipnsName, async () =>
    new Response(JSON.stringify({ bound: true, sequence: 7 }), { status: 200 }));
  assert.equal(bound.status, 200);
  assert.equal(bound.body.found, true);
  assert.equal(bound.body.bound, true);
  assert.equal(bound.body.sequence, 7);
});
