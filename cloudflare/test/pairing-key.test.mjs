import { test } from "node:test";
import assert from "node:assert/strict";
import { validPairingPub } from "../src/pairing-key.js";

// Client encoding: auth-crypto.js A.b64 is base64url, no padding.
const b64url = (bytes) => Buffer.from(bytes).toString("base64url");

async function pairingPubWithUrlChars() {
  for (;;) {
    const kp = await crypto.subtle.generateKey(
      { name: "ECDH", namedCurve: "P-256" }, false, ["deriveBits"]);
    const raw = new Uint8Array(
      await crypto.subtle.exportKey("raw", kp.publicKey));
    const encoded = b64url(raw);
    if (/[-_]/.test(encoded)) return { raw, encoded };
  }
}

test("base64url pairing key with - and _ is accepted (claim 400 regression)", async () => {
  const { encoded } = await pairingPubWithUrlChars();
  assert.equal(encoded.length, 87);
  assert.equal(await validPairingPub(encoded), true);
});

test("standard base64 padded spelling is accepted", async () => {
  const { raw } = await pairingPubWithUrlChars();
  const std = Buffer.from(raw).toString("base64");
  assert.equal(std.length, 88);
  assert.equal(await validPairingPub(std), true);
});

test("garbage, truncated, and off-curve keys are rejected", async () => {
  assert.equal(await validPairingPub(""), false);
  assert.equal(await validPairingPub("not a key"), false);
  const { encoded } = await pairingPubWithUrlChars();
  assert.equal(await validPairingPub(encoded.slice(0, 86)), false);
  const offCurve = new Uint8Array(65);
  offCurve[0] = 0x04;
  assert.equal(await validPairingPub(b64url(offCurve)), false);
  const wrongPrefix = new Uint8Array(65);
  wrongPrefix[0] = 0x03;
  assert.equal(await validPairingPub(b64url(wrongPrefix)), false);
});
