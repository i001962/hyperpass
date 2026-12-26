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


import { appKeyRecordError, authorizeAppKeyWrite, DEVICE_SCOPES }
  from "../src/app-key-write.js";

const CID = "cred1234";
function recWith(items = []) {
  return { credentialId: CID, custody, fid: "4163",
    signerPub: "ab".repeat(32), updatedAt: 2000,
    envelope: { pako: 1,
      owner: { type: "hypersnap-fid", fid: 4163, custody },
      unlock: [{ kind: "passkey-prf", credential_id: CID }],
      items } };
}
const deps = (signers, fid = "4163") => ({
  verifyEd25519: async (pub, stmt, sig) => sig === "sig:" + pub,
  custodySigOk: async () => false,
  signers: async () => signers,
  fidForCustody: async () => fid,
  now: () => 1700000000000,
});
const liveSigner = { key: "cd".repeat(32), scopes: DEVICE_SCOPES,
  expiresAt: 1800000000 };

test("app-key record rejects custody items and owner/unlock mismatch", () => {
  assert.equal(appKeyRecordError(recWith(), CID), null);
  assert.match(appKeyRecordError(recWith(
    [{ app: "hyperpass", type: "custody-seed" }]), CID), /custody/);
  assert.match(appKeyRecordError(recWith(
    [{ app: "hyperpass", type: "encrypted-backup-record" }]), CID),
    /custody/);
  const badOwner = recWith(); badOwner.envelope.owner.fid = 999;
  assert.match(appKeyRecordError(badOwner, CID), /owner/);
  const badUnlock = recWith();
  badUnlock.envelope.unlock[0].credential_id = "other";
  assert.match(appKeyRecordError(badUnlock, CID), /passkey unlock/);
});

test("self-asserted first-write signerPub is not proof", async () => {
  const rec = recWith();
  assert.equal(await authorizeAppKeyWrite(
    { rec, old: null, statement: "s",
      sig: "sig:" + rec.signerPub, custodySig: null },
    deps([])), false);
});

test("live scoped device signer authorizes; expired/narrow do not", async () => {
  const rec = recWith();
  const sig = "sig:" + liveSigner.key;
  assert.equal(await authorizeAppKeyWrite(
    { rec, old: null, statement: "s", sig, custodySig: null },
    deps([liveSigner])), true);
  assert.equal(await authorizeAppKeyWrite(
    { rec, old: null, statement: "s", sig, custodySig: null },
    deps([{ ...liveSigner, expiresAt: 1600000000 }])), false);
  assert.equal(await authorizeAppKeyWrite(
    { rec, old: null, statement: "s", sig, custodySig: null },
    deps([{ ...liveSigner, scopes: [1, 3] }])), false);
  assert.equal(await authorizeAppKeyWrite(
    { rec, old: null, statement: "s", sig, custodySig: null },
    deps([liveSigner], "999")), false);
});

test("previous signer can rotate; custody mismatch cannot", async () => {
  const rec = recWith();
  const old = { ...recWith(), signerPub: "ef".repeat(32),
    updatedAt: 1000 };
  assert.equal(await authorizeAppKeyWrite(
    { rec, old, statement: "s", sig: "sig:" + old.signerPub,
      custodySig: null }, deps([])), true);
  const wrong = { ...old,
    custody: "0x0000000000000000000000000000000000000001" };
  assert.equal(await authorizeAppKeyWrite(
    { rec, old: wrong, statement: "s", sig: "sig:" + old.signerPub,
      custodySig: null }, deps([])), false);
});

import { validateHandoffRequest, validateHandoffResult,
  HANDOFF_MAX_MS } from "../src/app-key-handoff.js";

const pub65 = Buffer.concat([Buffer.from([4]), Buffer.alloc(64, 9)])
  .toString("base64url");
const handoffReq = { kind: "release", app: "example-app",
  item: "signer", label: "Example signer",
  purpose: "Sign in to Example", requestId: "req-12345678",
  publicKey: pub65, expires: Date.now() + 60000 };

test("handoff request validates and caps expiry", () => {
  const { req, error } = validateHandoffRequest(handoffReq);
  assert.equal(error, undefined);
  assert.equal(req.app, "example-app");
  const far = validateHandoffRequest(
    { ...handoffReq, expires: Date.now() + 86400000 });
  assert.ok(far.req.expires <= Date.now() + HANDOFF_MAX_MS + 1000);
});

test("handoff rejects seal, hyperpass namespace, bad key/expiry", () => {
  assert.match(validateHandoffRequest(
    { ...handoffReq, kind: "seal" }).error, /release/);
  assert.match(validateHandoffRequest(
    { ...handoffReq, app: "hyperpass" }).error, /bad app/);
  assert.match(validateHandoffRequest(
    { ...handoffReq, publicKey: "AAAA" }).error, /recipient/);
  assert.match(validateHandoffRequest(
    { ...handoffReq, expires: Date.now() - 1000 }).error, /expired/);
});

test("handoff result validates sealed payload and cancel", () => {
  assert.equal(validateHandoffResult(
    { result: { publicKey: pub65, ciphertext: "abcDEF123_-" } })
    .status, "done");
  assert.equal(validateHandoffResult({ error: "cancelled" }).status,
    "cancelled");
  assert.match(validateHandoffResult(
    { result: { publicKey: "AAAA", ciphertext: "abc" } }).error,
    /bad result/);
  assert.match(validateHandoffResult({ error: "nope" }).error,
    /bad result/);
});
