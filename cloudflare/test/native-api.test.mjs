import { test } from "node:test";
import assert from "node:assert/strict";
import { createRequire } from "node:module";
import { recoverCustody, custodySigOk } from "../src/custody-sig.js";

const require = createRequire(import.meta.url);
const A = require("../../auth-crypto.js");

const priv = new Uint8Array(32).fill(7);
const custody = A.custodyAddress(priv);
async function custodySig(statement) {
  const digest = new Uint8Array(await crypto.subtle.digest(
    "SHA-256", new TextEncoder().encode(statement)));
  return A.hex(A.custodySign(priv, digest));
}

test("custody signature recovers custody address", async () => {
  const statement = "hyperpass-app-key-bundle-v1 cid=abc sha256=00";
  const sig = await custodySig(statement);
  assert.equal(await recoverCustody(statement, sig), custody);
  assert.equal(await custodySigOk(custody, statement, sig), true);
  assert.equal(await custodySigOk(custody, statement + "x", sig), false);
  assert.equal(await custodySigOk(
    "0x0000000000000000000000000000000000000001", statement, sig), false);
});

