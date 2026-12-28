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
  verifyHandoffInitiation, HANDOFF_MAX_MS, HANDOFF_SETUP_MAX_MS }
  from "../src/app-key-handoff.js";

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
    { ...handoffReq, kind: "seal" }).error, /release, setup/);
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

test("handoff setup/delegate kinds validate generically", () => {
  const setup = validateHandoffRequest({ ...handoffReq,
    kind: "setup", displayName: "Typed Name",
    expires: Date.now() + 86400000 });
  assert.equal(setup.error, undefined);
  assert.equal(setup.req.mode, "release");
  assert.equal(setup.req.displayName, "Typed Name");
  assert.ok(setup.req.expires <=
    Date.now() + HANDOFF_SETUP_MAX_MS + 1000);
  const until = Math.floor(Date.now() / 1000) + 86400;
  const del = validateHandoffRequest({ ...handoffReq,
    kind: "setup", mode: "delegate", scopes: ["thing/read"],
    until });
  assert.equal(del.error, undefined);
  assert.deepEqual(del.req.scopes, ["thing/read"]);
  assert.equal(del.req.until, until);
  const bare = validateHandoffRequest({ ...handoffReq,
    kind: "delegate", scopes: ["thing/read"], until });
  assert.equal(bare.error, undefined);
  assert.match(validateHandoffRequest({ ...handoffReq,
    kind: "setup", payload: "AQID" }).error, /payload/);
  assert.match(validateHandoffRequest({ ...handoffReq,
    kind: "setup", mode: "seal" }).error, /mode/);
  assert.match(validateHandoffRequest({ ...handoffReq,
    kind: "delegate" }).error, /scopes/);
  assert.match(validateHandoffRequest({ ...handoffReq,
    kind: "delegate", scopes: ["thing/read"],
    until: Math.floor(Date.now() / 1000) - 10 }).error, /expiry/);
});

test("handoff result meta bound to request, flags carried", () => {
  const until = Math.floor(Date.now() / 1000) + 86400;
  const { req } = validateHandoffRequest({ ...handoffReq,
    kind: "setup", mode: "delegate", scopes: ["thing/read"],
    until });
  const meta = { v: 1, fid: "4294967472",
    profile: { display: "Typed Name", pfp: null,
      url: "https://example.com/me" },
    app: "example-app", item: "signer", label: "Example signer",
    setup: { mode: "delegate", createdAccount: true,
      createdItem: true, existingItem: false },
    itemId: "itm_abcdefgh12345678",
    signerId: "sgn_abcdefgh12345678",
    signerDid: "did:key:z" + "1".repeat(40),
    signerPub: Buffer.alloc(32, 7).toString("base64url"),
    resource: "hyperpass://fid/4294967472/app/example-app/item/signer",
    grantedBy: "owner",
    scopes: ["thing/read"], until,
    proof: { consentId: "con_abcdefgh12345678",
      receiptHash: "a".repeat(64) },
    injected: "<script>" };
  const out = validateHandoffResult(
    { result: { publicKey: pub65, ciphertext: "abcDEF123_-",
      meta } }, req);
  assert.equal(out.status, "done");
  assert.equal(out.result.meta.fid, "4294967472");
  assert.equal(out.result.meta.profile.display, "Typed Name");
  assert.equal(out.result.meta.signerPub, meta.signerPub);
  assert.equal(out.result.meta.resource, meta.resource);
  assert.equal(out.result.meta.grantedBy, "owner");
  assert.match(validateHandoffResult(
    { result: { publicKey: pub65, ciphertext: "abc",
      meta: { ...meta, signerPub: "abc" } } }, req).error,
    /signerPub/);
  assert.match(validateHandoffResult(
    { result: { publicKey: pub65, ciphertext: "abc",
      meta: { ...meta,
        resource: "hyperpass://fid/1/app/example-app/item/signer" } } },
    req).error, /resource/);
  assert.equal(out.result.meta.displayName, "Typed Name");
  assert.equal(out.result.meta.name, "Typed Name");
  assert.equal(out.result.meta.app, "example-app");
  assert.equal(out.result.meta.profile.displayName, "Typed Name");
  assert.equal(out.result.meta.profile.name, "Typed Name");
  assert.deepEqual(out.result.meta.setup, meta.setup);
  assert.equal(out.result.meta.injected, undefined);
  assert.match(validateHandoffResult(
    { result: { publicKey: pub65, ciphertext: "abc" } }, req)
    .error, /meta required/);
  assert.match(validateHandoffResult(
    { result: { publicKey: pub65, ciphertext: "abc",
      meta: { ...meta, app: "other-app" } } }, req).error,
    /does not match/);
  assert.match(validateHandoffResult(
    { result: { publicKey: pub65, ciphertext: "abc",
      meta: { ...meta, scopes: ["thing/write"] } } }, req).error,
    /delegation/);
  assert.match(validateHandoffResult(
    { result: { publicKey: pub65, ciphertext: "abc",
      meta: { ...meta, setup: { ...meta.setup,
        createdItem: "yes" } } } }, req).error, /setup flags/);
});

test("delegate meta: user may grant less, never more", () => {
  const until = Math.floor(Date.now() / 1000) + 30 * 86400;
  const { req } = validateHandoffRequest({ ...handoffReq,
    kind: "delegate", scopes: ["thing/read", "thing/write"],
    until });
  const meta = { v: 1, fid: "4294967472", displayName: "Typed Name",
    profile: { displayName: "Typed Name", pfp: null, url: null },
    app: "example-app", item: "signer", label: "Example signer",
    itemId: "itm_abcdefgh12345678",
    signerId: "sgn_abcdefgh12345678",
    signerDid: "did:key:z" + "1".repeat(40),
    signerPub: Buffer.alloc(32, 7).toString("base64url"),
    resource: "hyperpass://fid/4294967472/app/example-app/item/signer",
    grantedBy: "owner",
    scopes: ["thing/read"], until: until - 23 * 86400,
    proof: { consentId: "con_abcdefgh12345678",
      receiptHash: "a".repeat(64) } };
  const out = validateHandoffResult(
    { result: { publicKey: pub65, ciphertext: "abcDEF123_-",
      meta } }, req);
  assert.equal(out.status, "done");
  assert.deepEqual(out.result.meta.scopes, ["thing/read"]);
  assert.equal(out.result.meta.until, until - 23 * 86400);
  assert.equal(out.result.meta.displayName, "Typed Name");
  assert.equal(out.result.meta.name, "Typed Name");
  assert.equal(out.result.meta.profile.name, "Typed Name");
  // Name-only meta (no profile) still carries both spellings.
  const nameOnly = validateHandoffResult(
    { result: { publicKey: pub65, ciphertext: "abcDEF123_-",
      meta: { ...meta, profile: null, displayName: undefined,
        name: "Name Only" } } }, req);
  assert.equal(nameOnly.result.meta.displayName, "Name Only");
  assert.equal(nameOnly.result.meta.name, "Name Only");
  assert.equal(nameOnly.result.meta.profile.display, "Name Only");
  assert.match(validateHandoffResult(
    { result: { publicKey: pub65, ciphertext: "abc",
      meta: { ...meta, scopes: [] } } }, req).error, /delegation/);
  assert.match(validateHandoffResult(
    { result: { publicKey: pub65, ciphertext: "abc",
      meta: { ...meta, until: until + 86400 } } }, req).error,
    /delegation/);
});

test("existing-grant remove finishes removed, not cancelled", () => {
  const now = Math.floor(Date.now() / 1000);
  const until = now + 7 * 86400;
  const targetPub = Buffer.alloc(32, 9).toString("base64url");
  const { req } = validateHandoffRequest({ ...handoffReq,
    kind: "anchor-renew", item: "main-key",
    scopes: ["publish"], until, targetPub, sequence: 99 });
  const name = "k51" + "a".repeat(50);
  const targetName = "k51" + "b".repeat(50);
  const meta = { v: 1, fid: "4294967472",
    displayName: "Typed Name", profile: null,
    app: "example-app", item: "main-key", label: "Main key",
    sourceLabel: "Test device", status: "removed",
    signerId: "sgn_abcdefgh12345678",
    signerDid: "did:key:z" + "1".repeat(40),
    signerPub: targetPub,
    resource:
      "hyperpass://fid/4294967472/app/example-app/item/main-key",
    grantedBy: "owner", scopes: ["publish"],
    until: now + 120, effectiveUntil: now + 120,
    grantUntil: until, pointerUntil: now + 120,
    accessBlocked: true, removedAt: now, queuedAt: null,
    anchor: { name, targetName, value: "/ipns/" + targetName,
      sequence: 32, validity: new Date((now + 120) * 1000)
        .toISOString().replace(/\.\d+Z$/, "Z"),
      validityUntil: now + 120, record: "abcDEF123_-" },
    proof: { consentId: "con_abcdefgh12345678",
      receiptHash: "a".repeat(64) } };
  const out = validateHandoffResult(
    { status: "removed", result: { status: "removed", meta } },
    req);
  assert.equal(out.status, "removed");
  assert.equal(out.result.meta.accessBlocked, true);
  assert.equal(out.result.meta.effectiveUntil, now + 120);
  assert.equal(out.result.meta.anchor.sequence, 32);
  assert.equal(out.result.ciphertext, undefined);
  assert.match(validateHandoffResult(
    { status: "removed",
      result: { status: "cancelled", meta } }, req).error,
    /status result/);
  assert.match(validateHandoffResult(
    { status: "removed", result: { status: "removed",
      meta: { ...meta, accessBlocked: "yes" } } }, req).error,
    /status fields/);
});

test("actingFor relay request/meta bound, mismatch refused", () => {
  const until = Math.floor(Date.now() / 1000) + 7 * 86400;
  const actingFor = { mode: "agent",
    author: { fid: "4294967310", name: "Agent" },
    sponsor: { fid: "4163", name: "Human" },
    operator: { label: "Runtime" } };
  const { req, error } = validateHandoffRequest({ ...handoffReq,
    kind: "delegate", scopes: ["publish"], until, actingFor });
  assert.equal(error, undefined);
  assert.deepEqual(req.actingFor, actingFor);
  const meta = { v: 1, fid: "4163", displayName: "Human",
    profile: null, app: "example-app", item: "signer",
    label: "Example signer", itemId: "itm_abcdefgh12345678",
    signerId: "sgn_abcdefgh12345678",
    signerDid: "did:key:z" + "1".repeat(40),
    signerPub: Buffer.alloc(32, 7).toString("base64url"),
    resource: "hyperpass://fid/4163/app/example-app/item/signer",
    grantedBy: "owner", scopes: ["publish"], until,
    actingFor: { mode: "agent",
      author: { fid: "4294967310", name: "Agent",
        verified: false },
      sponsor: { fid: "4163", name: "Human", verified: true },
      operator: { label: "Runtime", app: "example-app" } },
    proof: { consentId: "con_abcdefgh12345678",
      receiptHash: "a".repeat(64) } };
  const out = validateHandoffResult(
    { result: { publicKey: pub65, ciphertext: "abcDEF123_-",
      meta } }, req);
  assert.equal(out.status, "done");
  assert.equal(out.result.meta.actingFor.author.fid, "4294967310");
  assert.equal(out.result.meta.actingFor.sponsor.verified, true);
  assert.match(validateHandoffResult(
    { result: { publicKey: pub65, ciphertext: "abc",
      meta: { ...meta, actingFor: { ...meta.actingFor,
        author: { fid: "4163", name: "Human",
          verified: true } } } } }, req).error, /actingFor/);
  const changed = validateHandoffResult(
    { result: { publicKey: pub65, ciphertext: "abc",
      meta: { ...meta, fid: "4294967472", displayName: "GIJOE",
        resource: "hyperpass://fid/4294967472/app/example-app/item/signer",
        actingFor: { ...meta.actingFor,
          sponsor: { fid: "4294967472", name: "GIJOE",
            verified: true },
          requestedSponsor: { fid: "4163", name: "Human",
            verified: false },
          sponsorChanged: true } } } }, req);
  assert.equal(changed.status, "done");
  assert.equal(changed.result.meta.actingFor.sponsor.name,
    "GIJOE");
  assert.equal(
    changed.result.meta.actingFor.requestedSponsor.fid, "4163");
  assert.match(validateHandoffResult(
    { result: { publicKey: pub65, ciphertext: "abc",
      meta: { ...meta, actingFor: { ...meta.actingFor,
        sponsor: { fid: "4294967472", name: "GIJOE",
          verified: true } } } } }, req).error, /actingFor/);
  assert.match(validateHandoffRequest({ ...handoffReq,
    actingFor }).error, /scoped/);
});


test("human invite claim relay exact request + meta bound", async () => {
  const Consent = require("../../consent.js");
  const now = Math.floor(Date.now() / 1000);
  const invite = await Consent.createAgentInvite({
    kind: "setup", mode: "anchor", app: "example-app",
    item: "signer", label: "Example signer",
    purpose: "Publish for you", sourceLabel: "Runtime",
    scopes: ["publish"], until: now + 7 * 86400,
    actingFor: { mode: "agent",
      author: { fid: "4294967310", name: "Agent" },
      sponsor: { fid: "4163", name: "Human" },
      operator: { label: "Runtime" } } },
    { inviteId: "inv_relay12345", now });
  const claimed = await Consent.claimAgentInvite(invite, {
    requestId: "req-exact-1234", publicKey: pub65,
    targetPub: Buffer.alloc(32, 9).toString("base64url"),
    sequence: 2, expires: Date.now() + 300000 }, { now });
  const { req, error } = validateHandoffRequest(claimed);
  assert.equal(error, undefined);
  assert.deepEqual(req.initiation, claimed.initiation);
  assert.equal((await verifyHandoffInitiation(req)).error, undefined);
  const altered = validateHandoffRequest(
    { ...claimed, scopes: ["publish", "admin"] }).req;
  assert.match((await verifyHandoffInitiation(altered)).error,
    /changed/);
  const meta = { v: 1, fid: "4163", displayName: "Human",
    profile: null, app: "example-app", item: "signer",
    label: "Example signer", sourceLabel: "Runtime",
    itemId: "itm_abcdefgh12345678",
    signerId: "sgn_abcdefgh12345678",
    signerDid: "did:key:z" + "1".repeat(40),
    signerPub: Buffer.alloc(32, 9).toString("base64url"),
    resource: "hyperpass://fid/4163/app/example-app/item/signer",
    grantedBy: "owner", scopes: ["publish"], until: claimed.until,
    actingFor: { mode: "agent",
      author: { fid: "4294967310", name: "Agent",
        verified: false },
      sponsor: { fid: "4163", name: "Human", verified: true },
      operator: { label: "Runtime", app: "example-app" } },
    initiation: claimed.initiation,
    setup: { mode: "anchor", createdAccount: false,
      createdItem: false, existingItem: true },
    anchor: { name: "k51" + "a".repeat(50),
      targetName: "k51" + "b".repeat(50),
      value: "/ipns/k51" + "b".repeat(50), sequence: 2,
      validity: new Date(claimed.until * 1000).toISOString(),
      validityUntil: claimed.until, record: "abcDEF123_-" },
    proof: { consentId: "con_abcdefgh12345678",
      receiptHash: "a".repeat(64) } };
  const out = validateHandoffResult(
    { result: { publicKey: pub65, ciphertext: "abcDEF123_-",
      meta } }, req);
  assert.equal(out.status, "done");
  assert.deepEqual(out.result.meta.initiation, claimed.initiation);
  assert.match(validateHandoffResult(
    { result: { publicKey: pub65, ciphertext: "abc",
      meta: { ...meta, initiation: { ...meta.initiation,
        initiatedBy: "agent", inviteId: null,
        inviteDigest: null } } } }, req).error, /initiation/);
});
