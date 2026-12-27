// Anchor grants: sealed main item signs one pointer record to
// a caller-held delegate key; scoped consent, expiry, renew,
// revoke. Record verified by anchor.js and by the Worker
// record adapter. Run: node tests/anchor.test.mjs
import { createRequire } from "node:module";
const Anchor = createRequire(import.meta.url)("../anchor.js");
const Consent = createRequire(import.meta.url)("../consent.js");
import { verifyIpnsRecord } from "../cloudflare/src/ipns-record.js";
import { parseAppKeyFragment, b64urlEncode } from "../app-key.js";
import { validateHandoffRequest, validateHandoffResult }
  from "../cloudflare/src/app-key-handoff.js";

let failures = 0;
const check = (name, ok, extra = "") => {
  console.log((ok ? "PASS " : "FAIL ") + name + (extra ? " " + extra : ""));
  if (!ok) failures++;
};
const throws = async (name, fn, code) => {
  try { await fn(); check(name, false, "did not throw"); }
  catch (e) { check(name, !code || e.code === code, e.code || e.message); }
};
const now = Math.floor(Date.now() / 1000);
const subtle = globalThis.crypto.subtle;
const enc = new TextEncoder();

const mainSeed = new Uint8Array(32).fill(3);
const delegateSeed = new Uint8Array(32).fill(9);
const delegatePub = await Anchor.pubFromSeed(delegateSeed);
const mainPub = await Anchor.pubFromSeed(mainSeed);
const mainName = Anchor.nameFromPub(mainPub);
const delegateName = Anchor.nameFromPub(delegatePub);
check("name roundtrip", mainName.startsWith("k51") &&
  Buffer.from(Anchor.pubFromName(mainName)).equals(Buffer.from(mainPub)) &&
  Anchor.pubFromName("k51bad") === null);

// Item formats: raw seed, seed+pub, PKCS8, PEM.
const pkcs8 = new Uint8Array([0x30, 0x2e, 0x02, 0x01, 0x00, 0x30,
  0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
  ...mainSeed]);
const pem = enc.encode("-----BEGIN PRIVATE KEY-----\n" +
  Buffer.from(pkcs8).toString("base64") +
  "\n-----END PRIVATE KEY-----\n");
for (const [label, bytes] of [["raw", mainSeed],
    ["seed+pub", new Uint8Array([...mainSeed, ...mainPub])],
    ["pkcs8", pkcs8], ["pem", pem]]) {
  const seed = await Anchor.seedFromItemBytes(bytes);
  check("item format " + label,
    Buffer.from(seed).equals(Buffer.from(mainSeed)));
}
await throws("item format garbage refused",
  () => Anchor.seedFromItemBytes(enc.encode("hello")), "bad_key");
await throws("item seed+wrong pub refused",
  () => Anchor.seedFromItemBytes(
    new Uint8Array([...mainSeed, ...delegatePub])), "bad_key");

// Sign + verify, adapter agrees.
const signed = await Anchor.signAnchorRecord({ seed: mainSeed,
  targetPub: delegatePub, sequence: 7,
  validityUntil: now + 30 * 86400, now });
check("anchor record fields", signed.name === mainName &&
  signed.targetName === delegateName &&
  signed.value === "/ipns/" + delegateName &&
  signed.sequence === 7);
const verified = await Anchor.verifyAnchorRecord(mainName,
  Anchor.b64u(signed.record), { at: now });
check("anchor record verifies", verified.targetName === delegateName &&
  verified.validityUntil === now + 30 * 86400);
const adapter = await verifyIpnsRecord(mainName, signed.record);
check("adapter verifies anchor record", !adapter.error &&
  adapter.value === signed.value && adapter.sequence === 7,
  JSON.stringify(adapter));
await throws("anchor record wrong name refused",
  () => Anchor.verifyAnchorRecord(delegateName, signed.record,
    { at: now }), "bad_proof");
const tampered = signed.record.slice();
tampered[tampered.length - 5] ^= 1;
await throws("anchor record tamper refused",
  () => Anchor.verifyAnchorRecord(mainName, tampered, { at: now }));
await throws("anchor record expired refused",
  () => Anchor.verifyAnchorRecord(mainName, signed.record,
    { at: now + 31 * 86400 }), "expired");
await throws("anchor self-pointer refused",
  () => Anchor.signAnchorRecord({ seed: mainSeed,
    targetPub: mainPub, sequence: 8,
    validityUntil: now + 3600, now }), "bad_target");
await throws("anchor target name/pub mismatch refused",
  () => Anchor.signAnchorRecord({ seed: mainSeed,
    targetPub: delegatePub, targetName: mainName, sequence: 8,
    validityUntil: now + 3600, now }), "bad_target");

// Grant: consent recorded, no seed, verify binds anchor.
const admin = await subtle.generateKey({ name: "Ed25519" }, true,
  ["sign", "verify"]);
const adminPub = new Uint8Array(
  await subtle.exportKey("raw", admin.publicKey));
const adminPriv = new Uint8Array(
  await subtle.exportKey("pkcs8", admin.privateKey));
const core = { signers: [], consents: [], receipts: [] };
const anchor = { name: mainName, targetName: delegateName,
  value: signed.value, sequence: 7, validity: signed.validity,
  validityUntil: now + 30 * 86400,
  record: Anchor.b64u(signed.record) };
const del = await Consent.createAnchorDelegation(core, {
  issuerPrivPkcs8: adminPriv, issuerPub: adminPub,
  app: "example-app", item: "main-key", itemId: "itm_test1234",
  fid: 4294967472, scopes: ["publish"], until: now + 30 * 86400,
  now, label: "Main key", sourceLabel: "Laptop", delegatePub,
  anchor: { ...anchor, itemId: "itm_test1234" } });
check("anchor delegation recorded, no seed in core",
  del.signer.anchor.name === mainName &&
  del.signer.anchor.sequence === 7 &&
  !JSON.stringify(core).includes(Anchor.b64u(delegateSeed)) &&
  !JSON.stringify(core).includes(Anchor.b64u(mainSeed)));
const grant = Consent.buildDelegateGrant({ fid: 4294967472,
  app: "example-app", item: "main-key", signer: del.signer,
  consent: del.consent, receipt: del.receipt, ucan: del.ucan,
  anchor, grantedBy: "owner" });
check("anchor grant carries anchor, no seed",
  !grant.seed && grant.anchor.name === mainName &&
  grant.sourceLabel === "Laptop" &&
  grant.signerPub === Anchor.b64u(delegatePub));
const live = await Consent.verifyDelegateGrant(grant,
  { can: "publish", app: "example-app", item: "main-key", at: now });
check("anchor grant verifies", live.scopes.join() === "publish" &&
  live.anchor.sequence === 7);
await throws("anchor grant wrong scope refused",
  () => Consent.verifyDelegateGrant(grant,
    { can: "admin", at: now }), "revoked");
await throws("anchor grant expired anchor refused in term",
  () => Consent.verifyDelegateGrant(
    { ...grant, anchor: { ...anchor, validityUntil: now - 1 } },
    { can: "publish", at: now }), "expired");
await throws("anchor grant swapped target refused",
  () => Consent.verifyDelegateGrant(
    { ...grant, anchor: { ...anchor, targetName: mainName,
        value: "/ipns/" + mainName } },
    { can: "publish", at: now }), "bad_grant");

// Renew: superseding record sequence + 1, longer validity.
const renewed = await Anchor.signAnchorRecord({ seed: mainSeed,
  targetName: delegateName, sequence: 8,
  validityUntil: now + 53 * 86400, now: now + 23 * 86400 });
Consent.noteAnchorRecord(core, del.signer.id,
  { sequence: renewed.sequence,
    validityUntil: renewed.validityUntil });
check("renew supersedes sequence + validity",
  core.signers[0].anchor.sequence === 8 &&
  (await Anchor.verifyAnchorRecord(mainName, renewed.record,
    { at: now + 31 * 86400 })).sequence === 8);
const ren = await Consent.renewDelegation(core, {
  issuerPrivPkcs8: adminPriv, issuerPub: adminPub,
  signerId: del.signer.id, until: now + 53 * 86400,
  now: now + 23 * 86400 });
const liveRenewed = await Consent.verifyDelegateGrant(grant,
  { can: "publish", at: now + 31 * 86400, ucan: ren.ucan,
    anchor: { ...anchor, sequence: 8,
      validityUntil: now + 53 * 86400,
      record: Anchor.b64u(renewed.record) } });
check("renewed grant + fresh anchor verify past old expiry",
  liveRenewed.until === now + 53 * 86400 && liveRenewed.renewed);

// Revoke: core revoked + two-minute superseding record.
const revokeRec = await Anchor.signAnchorRecord({ seed: mainSeed,
  targetName: delegateName, sequence: 9,
  validityUntil: now + 120, now });
await Consent.revokeDelegation(core, del.signer.id, now);
await throws("revoked grant refused with core",
  () => Consent.verifyDelegateGrant(grant,
    { can: "publish", at: now, core }), "revoked");
await throws("revoke record dead after two minutes",
  () => Anchor.verifyAnchorRecord(mainName, revokeRec.record,
    { at: now + 121 }), "expired");
check("revoke record adapter-valid while live",
  !(await verifyIpnsRecord(mainName, revokeRec.record)).error);

// Identity chain: never grant from a delegate; one live
// delegate per main name, older grants superseded history.
{
  const otherPub = await Anchor.pubFromSeed(
    new Uint8Array(32).fill(11));
  const otherName = Anchor.nameFromPub(otherPub);
  await throws("grant from delegate key refused",
    () => Consent.createAnchorDelegation(core, {
      issuerPrivPkcs8: adminPriv, issuerPub: adminPub,
      app: "example-app", item: "main-key", fid: 4294967472,
      scopes: ["publish"], until: now + 7 * 86400, now,
      delegatePub: otherPub,
      anchor: { name: delegateName, targetName: otherName,
        sequence: 1, validityUntil: now + 7 * 86400 } }),
    "bad_grant");
  // Re-allow same main name after revoke, then replace it:
  // first replacement is superseded, exactly one stays live.
  const mk = (pub, name, seq, sourceLabel) =>
    Consent.createAnchorDelegation(core, {
      issuerPrivPkcs8: adminPriv, issuerPub: adminPub,
      app: "example-app", item: "main-key",
      itemId: "itm_test1234", fid: 4294967472,
      scopes: ["publish"], until: now + 7 * 86400, now,
      sourceLabel, delegatePub: pub,
      anchor: { name: mainName, targetName: name, sequence: seq,
        validityUntil: now + 7 * 86400,
        itemId: "itm_test1234" } });
  const again = await mk(delegatePub, delegateName, 10, "Laptop");
  const replaced = await mk(otherPub, otherName, 11, "Phone");
  const liveSigners = core.signers.filter(x => x.anchor &&
    x.anchor.name === mainName && !x.revoked &&
    !x.superseded_at);
  check("one live delegate per main name, older superseded",
    liveSigners.length === 1 &&
    liveSigners[0].id === replaced.signer.id &&
    replaced.superseded.includes(again.signer.id) &&
    core.signers.find(x => x.id === again.signer.id)
      .superseded_by === replaced.signer.id);
  const againGrant = Consent.buildDelegateGrant({
    fid: 4294967472, app: "example-app", item: "main-key",
    signer: again.signer, consent: again.consent,
    receipt: again.receipt, ucan: again.ucan,
    anchor: { name: mainName, targetName: delegateName,
      value: "/ipns/" + delegateName, sequence: 10,
      validityUntil: now + 7 * 86400 },
    grantedBy: "owner" });
  await throws("superseded grant refused with core",
    () => Consent.verifyDelegateGrant(againGrant,
      { can: "publish", at: now, core }), "revoked");
  await throws("superseded grant cannot renew",
    () => Consent.renewDelegation(core, {
      issuerPrivPkcs8: adminPriv, issuerPub: adminPub,
      signerId: again.signer.id, until: now + 14 * 86400, now }),
    "revoked");
}

// Open verifier: one call checks grant + signed anchor record +
// delegate action; contributor source carries no seed.
{
  const action = await Consent.signDelegateAction(delegateSeed, {
    can: "publish", resource: grant.resource,
    digest: "sha256:anchor-action", at: now + 10 });
  const checked = await Consent.verifyAnchorDelegate(grant, {
    can: "publish", at: now + 20, action,
    digest: "sha256:anchor-action",
    verifyAnchorRecord: Anchor.verifyAnchorRecord,
    requireAnchorRecord: true });
  check("verifyAnchorDelegate grant+record+action",
    checked.record.sequence === 7 &&
    checked.action.digest === "sha256:anchor-action" &&
    checked.status.state === "active" &&
    checked.status.anchorName === mainName);
  const source = Consent.buildContributorSource({ grant, action,
    anchorRecord: anchor.record,
    source: { label: "Laptop", device: "Laptop" } });
  const agg = await Consent.verifyContributorSources([source], {
    can: "publish", digest: "sha256:anchor-action",
    at: now + 20, requireAnchorRecord: true,
    verifyAnchorRecord: Anchor.verifyAnchorRecord });
  check("anchor contributor source aggregates",
    agg.ok && agg.accepted[0].anchor.name === mainName &&
    !("seed" in source.grant));
  const badAgg = await Consent.verifyContributorSources(
    [{ ...source, anchorRecord: Anchor.b64u(revokeRec.record) }],
    { can: "publish", digest: "sha256:anchor-action",
      at: now + 20, requireAnchorRecord: true,
      verifyAnchorRecord: Anchor.verifyAnchorRecord });
  check("anchor contributor stale record rejected",
    !badAgg.ok && badAgg.rejected[0].code === "bad_proof",
    JSON.stringify(badAgg.rejected));
}

// Request parsing: web fragment + native relay.
const recipient = await subtle.generateKey(
  { name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
const recipientPub = new Uint8Array(
  await subtle.exportKey("raw", recipient.publicKey));
const frag = obj => "#app-key=" +
  b64urlEncode(enc.encode(JSON.stringify(obj)));
const anchorReq = { v: 1, kind: "anchor", app: "example-app",
  item: "main-key", label: "Main key", sourceLabel: "Laptop",
  requestId: "anchor-req-1234",
  publicKey: b64urlEncode(recipientPub), scopes: ["publish"],
  until: now + 30 * 86400, targetPub: Anchor.b64u(delegatePub),
  sequence: 7, expires: Date.now() + 300000, sdkId: "hp-anchor-1" };
const parsed = parseAppKeyFragment(frag(anchorReq));
check("anchor fragment parses", !!parsed.req &&
  parsed.req.kind === "anchor" && parsed.req.sequence === 7 &&
  parsed.req.scopes.join() === "publish" &&
  parsed.req.until > now &&
  parsed.req.targetPub.length === 32 &&
  parsed.req.sourceLabel === "Laptop");
check("anchor fragment without target refused",
  !!parseAppKeyFragment(frag({ ...anchorReq,
    targetPub: undefined })).error);
check("anchor fragment without sequence refused",
  !!parseAppKeyFragment(frag({ ...anchorReq,
    sequence: undefined })).error);
const setupAnchor = parseAppKeyFragment(frag({ ...anchorReq,
  kind: "setup", mode: "anchor" }));
check("setup anchor fragment parses", !!setupAnchor.req &&
  setupAnchor.req.mode === "anchor" &&
  setupAnchor.req.sequence === 7);

const renewFrag = parseAppKeyFragment(frag({ ...anchorReq,
  kind: "anchor-renew", requestId: "anchor-renew-1234" }));
check("anchor-renew fragment parses", !!renewFrag.req &&
  renewFrag.req.kind === "anchor-renew" &&
  renewFrag.req.sequence === 7 &&
  renewFrag.req.targetPub.length === 32);
const setupRenew = parseAppKeyFragment(frag({ ...anchorReq,
  kind: "setup", mode: "anchor-renew" }));
check("setup anchor-renew fragment parses", !!setupRenew.req &&
  setupRenew.req.mode === "anchor-renew" &&
  setupRenew.req.sequence === 7);
const relayRenew = validateHandoffRequest({
  kind: "setup", mode: "anchor-renew",
  app: "example-app", item: "main-key", label: "Main key",
  sourceLabel: "Laptop", scopes: ["publish"],
  until: now + 30 * 86400, targetName: delegateName,
  sequence: 7, requestId: "anchor-renew-relay-1",
  publicKey: b64urlEncode(recipientPub),
  expires: Date.now() + 300000 });
check("relay setup anchor-renew accepted", !relayRenew.error &&
  relayRenew.req.mode === "anchor-renew" &&
  relayRenew.req.targetName === delegateName,
  JSON.stringify(relayRenew));
const relayRenewKind = validateHandoffRequest({
  kind: "anchor-renew", app: "example-app", item: "main-key",
  scopes: ["publish"], until: now + 30 * 86400,
  targetName: delegateName, sequence: 7,
  requestId: "anchor-renew-relay-2",
  publicKey: b64urlEncode(recipientPub),
  expires: Date.now() + 300000 });
check("relay anchor-renew kind accepted", !relayRenewKind.error &&
  relayRenewKind.req.kind === "anchor-renew",
  JSON.stringify(relayRenewKind));

const relayReq = validateHandoffRequest({ kind: "anchor",
  app: "example-app", item: "main-key", label: "Main key",
  sourceLabel: "Laptop",
  scopes: ["publish"], until: now + 30 * 86400,
  targetName: delegateName, sequence: 7,
  requestId: "anchor-relay-1234",
  publicKey: b64urlEncode(recipientPub),
  expires: Date.now() + 300000 });
check("relay anchor request accepted", !relayReq.error &&
  relayReq.req.targetName === delegateName &&
  relayReq.req.sequence === 7 &&
  relayReq.req.sourceLabel === "Laptop", JSON.stringify(relayReq));
check("relay anchor without sequence refused",
  !!validateHandoffRequest({ kind: "anchor", app: "example-app",
    item: "main-key", scopes: ["publish"],
    until: now + 86400, targetName: delegateName,
    requestId: "anchor-relay-5678",
    publicKey: b64urlEncode(recipientPub),
    expires: Date.now() + 300000 }).error);
const meta = { v: 1, fid: "4294967472", app: "example-app",
  item: "main-key", label: "Main key", sourceLabel: "Laptop",
  itemId: "itm_test12345678", signerId: del.signer.id,
  signerDid: del.signer.did, signerPub: grant.signerPub,
  scopes: ["publish"], until: now + 30 * 86400,
  resource: grant.resource, grantedBy: "owner", anchor,
  proof: { consentId: del.consent.id,
    receiptHash: del.receipt.hash } };
const result = validateHandoffResult({ result: {
  publicKey: b64urlEncode(recipientPub),
  ciphertext: "abcDEF123_-", meta } }, relayReq.req);
check("relay anchor result meta accepted",
  result.status === "done" &&
  result.result.meta.anchor.name === mainName &&
  result.result.meta.anchor.sequence === 7 &&
  result.result.meta.sourceLabel === "Laptop",
  JSON.stringify(result));
const badMeta = validateHandoffResult({ result: {
  publicKey: b64urlEncode(recipientPub),
  ciphertext: "abcDEF123_-",
  meta: { ...meta, anchor: { ...anchor, sequence: 6 } } } },
  relayReq.req);
check("relay anchor stale sequence meta refused",
  !!badMeta.error, JSON.stringify(badMeta));

console.log(failures ? failures + " FAILURES" : "anchor.test.mjs PASS");
process.exit(failures ? 1 : 0);
