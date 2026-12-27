import { test } from "node:test";
import assert from "node:assert/strict";
import { verifyIpnsRecord, publicKeyFromIpnsName, pushToRouting,
  decodeRecordBase64 }
  from "../src/ipns-record.js";

const VALUE = "/ipfs/bafybeie5dsld74jmoomvnv4ay7bttqwec23igmbpxfq3ueqkkq7wg57m7u";
const validity = () => new Date(Date.now() + 30 * 86400e3)
  .toISOString().replace(/\.\d{3}Z$/, ".000000000Z");
const enc = new TextEncoder();
function nameFromPub(pub) {
  const bytes = new Uint8Array([1, 0x72, 0, 36, 8, 1, 0x12, 32, ...pub]);
  let n = 0n;
  for (const b of bytes) n = n * 256n + BigInt(b);
  return "k" + n.toString(36);
}
function cborText(s) {
  const b = enc.encode(s);
  return [0x60 + b.length, ...b];
}
function cborBytes(s) {
  const b = enc.encode(s);
  return b.length < 24 ? [0x40 + b.length, ...b]
    : [0x58, b.length, ...b];
}
function recordData(sequence) {
  return new Uint8Array([0xa3,
    ...cborText("Sequence"), sequence,
    ...cborText("Validity"), ...cborBytes(validity()),
    ...cborText("Value"), ...cborBytes(VALUE)]);
}
function field(num, bytes) {
  const len = bytes.length;
  const head = len < 128 ? [(num << 3) | 2, len]
    : [(num << 3) | 2, (len & 127) | 128, len >> 7];
  return [...head, ...bytes];
}
async function signed(sequence = 1) {
  const kp = await crypto.subtle.generateKey(
    { name: "Ed25519" }, true, ["sign", "verify"]);
  const pub = new Uint8Array(
    await crypto.subtle.exportKey("raw", kp.publicKey));
  const data = recordData(sequence);
  const msg = new Uint8Array([...enc.encode("ipns-signature:"), ...data]);
  const sig = new Uint8Array(await crypto.subtle.sign(
    { name: "Ed25519" }, kp.privateKey, msg));
  return { name: nameFromPub(pub), pub,
    envelope: new Uint8Array([...field(8, sig), ...field(9, data)]) };
}

test("signed record verifies against its name", async () => {
  const { name, pub, envelope } = await signed();
  assert.deepEqual(publicKeyFromIpnsName(name), pub);
  const verified = await verifyIpnsRecord(name, envelope);
  assert.equal(verified.error, undefined);
  assert.equal(verified.value, VALUE);
  assert.equal(verified.sequence, 1);
});

test("record for one name does not verify under another", async () => {
  const a = await signed();
  const b = await signed();
  const verified = await verifyIpnsRecord(b.name, a.envelope);
  assert.match(verified.error, /signature/);
});

test("bad name and routing base fail closed", async () => {
  assert.equal(publicKeyFromIpnsName("k51bad"), null);
  assert.equal(await pushToRouting("k51x", new Uint8Array(),
    { IPNS_ROUTING_BASE: "http://example.com/" },
    async () => { throw new Error("must not fetch"); }), false);
  let seen = "";
  assert.equal(await pushToRouting("k51x", new Uint8Array([1]),
    { IPNS_ROUTING_BASE: "https://routing.example/v1" },
    async url => { seen = url; return new Response("", { status: 200 }); }),
    true);
  assert.equal(seen, "https://routing.example/v1/k51x");
});

test("record base64 accepts standard and base64url, padded or not", () => {
  // Bytes whose standard encoding contains + and / and padding;
  // base64url form contains - and _ with no padding. atob alone
  // rejects the url form: that was the live renew failure.
  const bytes = new Uint8Array([251, 255, 190, 239, 255]);
  const standard = Buffer.from(bytes).toString("base64");
  const url = Buffer.from(bytes).toString("base64url");
  assert.match(standard, /[+/]/);
  assert.match(url, /[-_]/);
  for (const form of [standard, standard.replace(/=+$/, ""),
      url, url + "=".repeat((4 - url.length % 4) % 4)]) {
    const decoded = decodeRecordBase64(form);
    assert.deepEqual(decoded.bytes, bytes, form);
    assert.equal(decoded.normalized, standard);
  }
  assert.equal(decodeRecordBase64("not base64!!"), null);
  assert.equal(decodeRecordBase64(""), null);
  assert.equal(decodeRecordBase64("a"), null);
});
