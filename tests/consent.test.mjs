// Scoped consents: UCAN issue/verify, delegation create/revoke/
// renew, receipt chain, did:key, CAIP, SIWE-adapted, EIP-712
// receipt shape, WalletConnect pairing URI.
// Run: node tests/consent.test.mjs
import { createRequire } from "node:module";
const Consent = createRequire(import.meta.url)("../consent.js");
let failures = 0;
const check = (name, ok, extra = "") => {
  console.log((ok ? "PASS " : "FAIL ") + name + (extra ? " " + extra : ""));
  if (!ok) failures++;
};
const now = 1798156800;
const subtle = globalThis.crypto.subtle;
const admin = await subtle.generateKey({ name: "Ed25519" }, true,
  ["sign", "verify"]);
const adminPub = new Uint8Array(await subtle.exportKey("raw", admin.publicKey));
const adminPriv = new Uint8Array(
  await subtle.exportKey("pkcs8", admin.privateKey));

// did:key roundtrip
const did = Consent.didKeyFromEd25519(adminPub);
check("did:key roundtrip", did.startsWith("did:key:z") &&
  Buffer.from(Consent.ed25519FromDidKey(did)).equals(Buffer.from(adminPub)));

// CAIP + resource
check("caip hypersnap account",
  Consent.hypersnapAccount(4294967472) ===
    "hsnap:mainnet:4294967472");
check("resource uri", Consent.resourceUri(
  { fid: 1, app: "example-app", item: "thing" }) ===
  "hyperpass://fid/1/app/example-app/item/thing");

// Delegation: scoped, expiring, UCAN-carrying, receipted.
const core = { signers: [], consents: [], receipts: [] };
const del = await Consent.createDelegation(core, {
  issuerPrivPkcs8: adminPriv, issuerPub: adminPub,
  app: "example-app", item: "thing", fid: 4294967472,
  scopes: ["thing/read", "thing/write"], until: now + 3600, now });
check("delegation signer + seed + consent",
  del.seed.length === 32 && del.signer.did.startsWith("did:key:z") &&
  core.signers.length === 1 && core.consents.length === 1 &&
  core.consents[0].ucan === del.ucan &&
  core.consents[0].scopes.join() === "thing/read,thing/write");
check("seed never in core", !JSON.stringify(core).includes(
  Buffer.from(del.seed).toString("base64url")));
const payload = await Consent.verifyUcan(del.ucan, {
  audience: del.signer.did, with: del.signer.resource,
  can: "thing/read", at: now + 10 });
check("ucan verifies scoped capability",
  payload.iss === did && payload.exp === now + 3600 &&
  payload.att.length === 2);
await Consent.verifyUcan(del.ucan, { can: "thing/delete", at: now + 10 })
  .then(() => check("ucan wrong capability refused", false),
    e => check("ucan wrong capability refused", e.code === "revoked"));
await Consent.verifyUcan(del.ucan, { at: now + 7200 })
  .then(() => check("ucan expiry enforced", false),
    e => check("ucan expiry enforced", e.code === "expired"));
const tampered = del.ucan.slice(0, -10) +
  (del.ucan.at(-10) === "A" ? "B" : "A") + del.ucan.slice(-9);
await Consent.verifyUcan(tampered, { at: now + 10 })
  .then(() => check("ucan tamper refused", false),
    e => check("ucan tamper refused", e.code === "bad_proof"));
check("verifyDelegation live",
  (await Consent.verifyDelegation(core, { signerId: del.signer.id,
    ucan: del.ucan, can: "thing/write", at: now + 10 })).id ===
  del.signer.id);

// Renew extends UCAN + consent + signer expiry, receipt chained.
const renewed = await Consent.renewDelegation(core, {
  issuerPrivPkcs8: adminPriv, issuerPub: adminPub,
  signerId: del.signer.id, until: now + 86400, now: now + 100 });
check("renew extends delegation",
  core.signers[0].expires === now + 86400 &&
  core.consents[0].until === now + 86400 &&
  (await Consent.verifyUcan(renewed.ucan, { at: now + 7200 })).exp ===
    now + 86400);

// Revoke kills signer + consent even with unexpired UCAN.
await Consent.revokeDelegation(core, del.signer.id, now + 200);
check("revoke signer + consent",
  core.signers[0].revoked && core.consents[0].revoked);
await Consent.verifyDelegation(core, { signerId: del.signer.id,
    ucan: renewed.ucan, can: "thing/read", at: now + 300 })
  .then(() => check("revoked delegation refused despite live ucan", false),
    e => check("revoked delegation refused despite live ucan",
      e.code === "revoked"));
check("receipt chain verifies", await Consent.verifyReceipts(core) &&
  core.receipts.map(r => r.kind).join() === "grant,renew,revoke");
core.receipts[1].until = 1;
await Consent.verifyReceipts(core)
  .then(() => check("receipt tamper refused", false),
    e => check("receipt tamper refused", e.code === "bad_proof"));

// SIWE-adapted message roundtrip.
const msg = Consent.siweMessage({ domain: "example.com",
  address: "0x1111111111111111111111111111111111111111",
  fid: 4294967472, statement: "Sign in to Example.",
  uri: "https://example.com/login", nonce: "abc12345",
  issuedAt: "2026-12-26T22:00:00Z",
  expirationTime: "2026-12-26T23:00:00Z" });
const parsed = Consent.parseSiweMessage(msg);
check("siwe-adapted roundtrip", parsed.domain === "example.com" &&
  parsed.fid === "4294967472" && parsed.nonce === "abc12345" &&
  parsed.chainId === "hsnap:mainnet");

// EIP-712 receipt typed data shape.
const typed = Consent.eip712ConsentReceipt({ app: "example-app",
  item: "thing", action: "delegate", scopes: ["thing/read"],
  until: now + 3600, consentId: "con_x", signerDid: del.signer.did,
  fid: 4294967472 });
check("eip712 receipt shape", typed.primaryType === "ConsentReceipt" &&
  typed.domain.name === "Hyperpass Consent" &&
  typed.message.scopes === "thing/read");

// WalletConnect pairing URI roundtrip.
const uri = Consent.wcPairingUri({ topic: "a".repeat(64),
  symKey: "b".repeat(64) });
const wc = Consent.parseWcPairingUri(uri);
check("wc pairing uri roundtrip", wc.topic === "a".repeat(64) &&
  wc.symKey === "b".repeat(64) && wc.relay === "irn");


// BYO external-wallet custody grant: wallet signs EIP-712
// ConsentGrant, Hyperpass records signer/consent/receipt without
// holding custody; replay + wrong custody + deadline refused.
{
  const A = createRequire(import.meta.url)("../auth-crypto.js");
  const H = createRequire(import.meta.url)("../hypersnap.js");
  const custodyPriv = new Uint8Array(32).fill(9);
  const custody = A.custodyAddress(custodyPriv);
  const signerKp = await subtle.generateKey({ name: "Ed25519" }, true,
    ["sign", "verify"]);
  const signerPub = new Uint8Array(
    await subtle.exportKey("raw", signerKp.publicKey));
  const signerSeed = Consent.unb64u(
    (await subtle.exportKey("jwk", signerKp.privateKey)).d);
  const signerDid = Consent.didKeyFromEd25519(signerPub);
  const resource = Consent.resourceUri(
    { fid: 4294967472, app: "example-app", item: "thing" });
  const grant = Consent.eip712ConsentGrant({ fid: 4294967472, custody,
    app: "example-app", item: "thing", signerDid,
    scopes: ["thing/read"], resource, nonce: 42,
    deadline: now + 600, until: now + 3600 });
  const sig = A.custodySign(custodyPriv, H.typedDataDigest(grant));
  check("ecrecover matches custody",
    A.recoverAddress(H.typedDataDigest(grant), sig) === custody);
  const core2 = { signers: [], consents: [], receipts: [] };
  const rec = await Consent.recordExternalGrant(core2, {
    typedData: grant, signature: sig,
    typedDataDigest: H.typedDataDigest,
    recoverAddress: A.recoverAddress, signerSeed, at: now });
  check("external grant recorded without custody",
    rec.signer.did === signerDid &&
    rec.consent.granted_by === "external-wallet" &&
    !!rec.ucan && core2.receipts[0].kind === "grant");
  check("external ucan carries eip712 proof fact",
    (await Consent.verifyUcan(rec.ucan, { can: "thing/read",
      at: now + 10 })).fct.custody === custody);
  await Consent.recordExternalGrant(core2, { typedData: grant,
      signature: sig, typedDataDigest: H.typedDataDigest,
      recoverAddress: A.recoverAddress, at: now + 10 })
    .then(() => check("external grant replay refused", false),
      e => check("external grant replay refused", e.code === "replay"));
  const wrong = Consent.eip712ConsentGrant({ fid: 4294967472,
    custody: "0x1111111111111111111111111111111111111111",
    app: "example-app", item: "thing", signerDid,
    scopes: ["thing/read"], resource, nonce: 43,
    deadline: now + 600, until: now + 3600 });
  await Consent.recordExternalGrant(core2, { typedData: wrong,
      signature: A.custodySign(custodyPriv, H.typedDataDigest(wrong)),
      typedDataDigest: H.typedDataDigest,
      recoverAddress: A.recoverAddress, at: now })
    .then(() => check("external grant wrong custody refused", false),
      e => check("external grant wrong custody refused",
        e.code === "bad_proof"));
  const stale = Consent.eip712ConsentGrant({ fid: 4294967472, custody,
    app: "example-app", item: "thing", signerDid,
    scopes: ["thing/read"], resource, nonce: 44,
    deadline: now - 1, until: now + 3600 });
  await Consent.recordExternalGrant(core2, { typedData: stale,
      signature: A.custodySign(custodyPriv, H.typedDataDigest(stale)),
      typedDataDigest: H.typedDataDigest,
      recoverAddress: A.recoverAddress, at: now })
    .then(() => check("external grant deadline enforced", false),
      e => check("external grant deadline enforced",
        e.code === "expired"));
}


// Delegated-key proof binding: EOA custody attests a standalone
// Ed25519 delegated key + opaque subject id; JSON proof + UCAN
// verify offline; tamper/replay/revoke/rotation enforced.
{
  const A = createRequire(import.meta.url)("../auth-crypto.js");
  const H = createRequire(import.meta.url)("../hypersnap.js");
  const custodyPriv = new Uint8Array(32).fill(9);
  const custody = A.custodyAddress(custodyPriv);
  const mkKey = async () => {
    const kp = await subtle.generateKey({ name: "Ed25519" }, true,
      ["sign", "verify"]);
    const pub = new Uint8Array(await subtle.exportKey("raw", kp.publicKey));
    const seed = Consent.unb64u(
      (await subtle.exportKey("jwk", kp.privateKey)).d);
    return { pub, seed, did: Consent.didKeyFromEd25519(pub) };
  };
  const resource = Consent.resourceUri(
    { fid: 4294967472, app: "example-app", item: "thing" });
  const subjectId = "subject-example-app-interpreted";
  const key1 = await mkKey();
  const td1 = Consent.eip712DelegatedKeyAttestation({
    fid: 4294967472, custody, app: "example-app",
    delegatedDid: key1.did, subjectId, scopes: ["thing/read"],
    resource, nonce: 100, deadline: now + 600, until: now + 3600 });
  const sig1 = A.custodySign(custodyPriv, H.typedDataDigest(td1));
  const proof1 = await Consent.buildDelegatedKeyProof({
    typedData: td1, signature: sig1, signerSeed: key1.seed, at: now });
  const verified = await Consent.verifyDelegatedKeyProof(proof1, {
    typedDataDigest: H.typedDataDigest,
    recoverAddress: A.recoverAddress, can: "thing/read", at: now + 10 });
  check("delegated-key proof verifies custody+key+subject",
    verified.custody === custody && verified.subjectId === subjectId &&
    verified.did === key1.did);
  const tamperedProof = JSON.parse(JSON.stringify(proof1));
  tamperedProof.delegated.subject_id = "subject-attacker";
  await Consent.verifyDelegatedKeyProof(tamperedProof, {
      typedDataDigest: H.typedDataDigest,
      recoverAddress: A.recoverAddress, at: now + 10 })
    .then(() => check("delegated-key proof subject tamper refused", false),
      e => check("delegated-key proof subject tamper refused",
        e.code === "bad_grant"));
  const core3 = { signers: [], consents: [], receipts: [] };
  const rec1 = await Consent.recordDelegatedKeyProof(core3, {
    proof: proof1, typedDataDigest: H.typedDataDigest,
    recoverAddress: A.recoverAddress, at: now });
  check("delegated-key proof recorded in core",
    rec1.signer.subject_id === subjectId &&
    core3.receipts[0].kind === "grant");
  await Consent.recordDelegatedKeyProof(core3, { proof: proof1,
      typedDataDigest: H.typedDataDigest,
      recoverAddress: A.recoverAddress, at: now + 10 })
    .then(() => check("delegated-key proof replay refused", false),
      e => check("delegated-key proof replay refused",
        e.code === "replay"));
  // Rotation: new key supersedes old did; old stops verifying.
  const key2 = await mkKey();
  const td2 = Consent.eip712DelegatedKeyAttestation({
    fid: 4294967472, custody, app: "example-app",
    delegatedDid: key2.did, subjectId, scopes: ["thing/read"],
    resource, nonce: 101, deadline: now + 600, until: now + 7200,
    supersedes: key1.did });
  const proof2 = await Consent.buildDelegatedKeyProof({
    typedData: td2,
    signature: A.custodySign(custodyPriv, H.typedDataDigest(td2)),
    signerSeed: key2.seed, at: now + 20 });
  const rec2 = await Consent.recordDelegatedKeyProof(core3, {
    proof: proof2, typedDataDigest: H.typedDataDigest,
    recoverAddress: A.recoverAddress, at: now + 20 });
  check("delegated-key rotation revokes superseded key",
    rec2.rotated === rec1.signer.id &&
    core3.signers.find(s => s.id === rec1.signer.id).revoked &&
    core3.receipts.at(-1).kind === "rotate");
  await Consent.verifyDelegatedKeyProof(proof1, {
      typedDataDigest: H.typedDataDigest,
      recoverAddress: A.recoverAddress, core: core3, at: now + 30 })
    .then(() => check("rotated-away proof refused against core", false),
      e => check("rotated-away proof refused against core",
        e.code === "revoked"));
  check("rotated proof verifies against core",
    (await Consent.verifyDelegatedKeyProof(proof2, {
      typedDataDigest: H.typedDataDigest,
      recoverAddress: A.recoverAddress, core: core3,
      can: "thing/read", at: now + 30 })).did === key2.did);
}


// Delegate grant consumption: grant doc, verify, signed action,
// renewal UCAN, revocation, sealed-result open.
{
  const core4 = { signers: [], consents: [], receipts: [] };
  const d = await Consent.createDelegation(core4, {
    issuerPrivPkcs8: adminPriv, issuerPub: adminPub,
    app: "example-app", item: "publish-key", fid: 4294967472,
    scopes: ["publish"], until: now + 3600, now });
  const grant = Consent.buildDelegateGrant({
    fid: 4294967472, app: "example-app", item: "publish-key",
    signer: d.signer, consent: d.consent, receipt: d.receipt,
    ucan: d.ucan, seed: d.seed, grantedBy: "owner" });
  check("grant carries signerPub/resource/proof",
    grant.kind === "hyperpass-delegate-grant" &&
    Consent.unb64u(grant.signerPub).length === 32 &&
    grant.signerDid === d.signer.did &&
    grant.resource ===
      "hyperpass://fid/4294967472/app/example-app/item/publish-key" &&
    grant.proof.consentId === d.consent.id &&
    grant.proof.receiptHash === d.receipt.hash);
  const verified = await Consent.verifyDelegateGrant(grant,
    { can: "publish", app: "example-app", at: now + 10 });
  check("grant verifies publish, seed stripped",
    verified.until === now + 3600 && !("seed" in verified) &&
    verified.scopes.join() === "publish");
  await Consent.verifyDelegateGrant(grant,
      { can: "admin", at: now + 10 })
    .then(() => check("grant wrong scope refused", false),
      e => check("grant wrong scope refused", e.code === "revoked"));
  await Consent.verifyDelegateGrant(grant, { at: now + 7200 })
    .then(() => check("grant expiry refused", false),
      e => check("grant expiry refused", e.code === "expired"));
  await Consent.verifyDelegateGrant(
      { ...grant, signerPub: Consent.b64u(new Uint8Array(32)) },
      { at: now + 10 })
    .then(() => check("grant signerPub tamper refused", false),
      e => check("grant signerPub tamper refused",
        e.code === "bad_grant"));
  const action = await Consent.signDelegateAction(d.seed, {
    can: "publish", resource: grant.resource,
    digest: "sha256:abc", at: now + 20 });
  check("signed publish action verifies",
    (await Consent.verifyDelegateAction(grant, action,
      { can: "publish", digest: "sha256:abc", at: now + 30 }))
      .action.signerDid === grant.signerDid);
  await Consent.verifyDelegateAction(grant, action,
      { can: "publish", digest: "sha256:other", at: now + 30 })
    .then(() => check("action digest mismatch refused", false),
      e => check("action digest mismatch refused",
        e.code === "bad_proof"));
  await Consent.verifyDelegateAction(grant, action,
      { can: "publish", digest: "sha256:abc", at: now + 2000 })
    .then(() => check("stale action refused", false),
      e => check("stale action refused", e.code === "expired"));
  await Consent.verifyDelegateAction(grant, action,
      { can: "publish", at: now + 30 })
    .then(() => check("action without expected digest refused", false),
      e => check("action without expected digest refused",
        e.code === "bad_proof"));
  await Consent.signDelegateAction(d.seed, {
      can: "publish", resource: grant.resource,
      digest: "bad digest", at: now + 20 })
    .then(() => check("weak action digest refused", false),
      e => check("weak action digest refused",
        e.code === "bad_proof"));
  const guard = Consent.createDelegateReplayGuard();
  await Consent.verifyDelegateAction(grant, action,
    { can: "publish", digest: "sha256:abc", at: now + 30,
      replayGuard: guard });
  await Consent.verifyDelegateAction(grant, action,
      { can: "publish", digest: "sha256:abc", at: now + 31,
        replayGuard: guard })
    .then(() => check("action replay refused by guard", false),
      e => check("action replay refused by guard",
        e.code === "replay"));
  const seen = new Set();
  const action2 = await Consent.signDelegateAction(d.seed, {
    can: "publish", resource: grant.resource,
    digest: "sha256:def", at: now + 20 });
  await Consent.verifyDelegateAction(grant, action2,
    { can: "publish", digest: "sha256:def", at: now + 30,
      seenActionKeys: seen });
  await Consent.verifyDelegateAction(grant, action2,
      { can: "publish", digest: "sha256:def", at: now + 31,
        seenActionKeys: seen })
    .then(() => check("action replay refused by seen set", false),
      e => check("action replay refused by seen set",
        e.code === "replay"));
  await Consent.createDelegation(
      { signers: [], consents: [], receipts: [] }, {
        issuerPrivPkcs8: adminPriv, issuerPub: adminPub,
        app: "example-app", item: "publish-key",
        fid: 4294967472, scopes: ["publish"],
        until: now + 31 * 86400, now })
    .then(() => check("delegate expiry over 30 days refused", false),
      e => check("delegate expiry over 30 days refused",
        e.code === "bad_scope"));
  const queued = await Consent.queueRevokeDelegation(
    core4, d.signer.id, now + 150);
  check("offline revoke intent queued in core",
    queued.queued &&
    core4.signers[0].revoke_queued_at === now + 150 &&
    !core4.signers[0].revoked &&
    core4.receipts.at(-1).kind === "revoke-queued");
  const ren = await Consent.renewDelegation(core4, {
    issuerPrivPkcs8: adminPriv, issuerPub: adminPub,
    signerId: d.signer.id, until: now + 86400, now: now + 100 });
  check("renewed UCAN extends grant verify",
    (await Consent.verifyDelegateGrant(grant,
      { can: "publish", ucan: ren.ucan, at: now + 7200 }))
      .until === now + 86400);
  await Consent.revokeDelegation(core4, d.signer.id, now + 200);
  await Consent.verifyDelegateGrant(grant,
      { can: "publish", core: core4, at: now + 300 })
    .then(() => check("revoked grant refused against core", false),
      e => check("revoked grant refused against core",
        e.code === "revoked"));
  await Consent.verifyDelegateGrant(grant,
      { can: "publish", revokedSignerIds: [d.signer.id],
        at: now + 300 })
    .then(() => check("revoked grant refused by id list", false),
      e => check("revoked grant refused by id list",
        e.code === "revoked"));
  // Sealed result opens with recipient key only.
  const recip = await subtle.generateKey(
    { name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
  const recipPub = new Uint8Array(
    await subtle.exportKey("raw", recip.publicKey));
  const { sealReleasePayload } = await import("../app-key.js");
  const sealed = await sealReleasePayload(
    { publicKey: recipPub, requestId: "req-consume-1" },
    new TextEncoder().encode(JSON.stringify(grant)));
  const opened = await Consent.openDelegateResult(sealed,
    { privateKey: recip.privateKey, requestId: "req-consume-1" });
  check("sealed delegate result opens to grant",
    opened.signerPub === grant.signerPub &&
    opened.scopes.join() === "publish");
  await Consent.openDelegateResult(sealed,
      { privateKey: recip.privateKey, requestId: "req-other-99" })
    .then(() => check("sealed result wrong requestId refused", false),
      e => check("sealed result wrong requestId refused",
        e.code === "bad_proof"));
}

// Open verifier status + contributor aggregation: signed sources
// verify independently, duplicates/seed/revoked rejected, quorum
// counts distinct people separately from devices.
{
  const mk = async (fid, sourceLabel) => {
    const core = { signers: [], consents: [], receipts: [] };
    const d = await Consent.createDelegation(core, {
      issuerPrivPkcs8: adminPriv, issuerPub: adminPub,
      app: "example-app", item: "publish-key", fid,
      scopes: ["publish"], until: now + 3 * 86400, now,
      sourceLabel });
    const grant = Consent.buildDelegateGrant({ fid,
      app: "example-app", item: "publish-key", signer: d.signer,
      consent: d.consent, receipt: d.receipt, ucan: d.ucan,
      seed: d.seed, grantedBy: "owner" });
    const action = await Consent.signDelegateAction(d.seed, {
      can: "publish", resource: grant.resource,
      digest: "sha256:shared", at: now + 20 });
    return { core, d, grant, action,
      source: Consent.buildContributorSource({ grant, action,
        source: { label: sourceLabel, device: sourceLabel } }) };
  };
  const a = await mk(4294967472, "Laptop");
  const b = await mk(4294967473, "Phone");
  const a2 = await mk(4294967472, "Tablet");
  check("source label in grant, seed stripped from source",
    a.grant.sourceLabel === "Laptop" &&
    !("seed" in a.source.grant) &&
    a.source.source.device === "Laptop");
  const status = await Consent.delegateGrantStatus(a.grant,
    { can: "publish", at: now + 10 });
  check("grant status expiring with renew-by",
    status.state === "expiring" &&
    status.renewBy === now + 3 * 86400 &&
    status.sourceLabel === "Laptop");
  const agg = await Consent.verifyContributorSources(
    [a.source, b.source, a.source,
     { ...a2.source, grant: { ...a2.source.grant,
         seed: "must-not-travel" } }],
    { can: "publish", app: "example-app", item: "publish-key",
      digest: "sha256:shared", at: now + 30,
      minDistinctFids: 2, minSigners: 2 });
  check("contributor aggregation quorum + duplicate/seed rejected",
    agg.ok && agg.counts.accepted === 2 &&
    agg.counts.distinctFids === 2 &&
    agg.rejected.map(x => x.code).join() ===
      "duplicate,bad_grant", JSON.stringify(agg.rejected));
  const devices = await Consent.verifyContributorSources(
    [a.source, a2.source],
    { can: "publish", digest: "sha256:shared", at: now + 30,
      minDistinctFids: 2, minSigners: 2 });
  check("multi-device counts signers, not extra people",
    !devices.ok && devices.counts.distinctSigners === 2 &&
    devices.counts.distinctFids === 1);
  await Consent.renewDelegation(a.core, {
    issuerPrivPkcs8: adminPriv, issuerPub: adminPub,
    signerId: a.d.signer.id, until: now + 86400, now: now + 40 })
    .then(() => check("renew cannot shorten grant", false),
      e => check("renew cannot shorten grant",
        e.code === "bad_scope"));
  const revokedAgg = await Consent.verifyContributorSources(
    [a.source, b.source],
    { can: "publish", digest: "sha256:shared", at: now + 30,
      revokedSignerIds: [b.d.signer.id], minDistinctFids: 2 });
  check("contributor revoked source rejected, quorum fails",
    !revokedAgg.ok && revokedAgg.rejected[0].code === "revoked");
  const expiredStatus = await Consent.delegateGrantStatus(a.grant,
    { can: "publish", at: now + 4 * 86400 });
  check("grant status expired without throwing",
    expiredStatus.state === "expired" &&
    expiredStatus.code === "expired");
}

// Acting-for: author owns work, sponsor authorizes, operator acts.
{
  const self = Consent.resolveActingFor({ mode: "self" },
    { fid: 4163, name: "Human", app: "example-app",
      sourceLabel: "Laptop" });
  check("actingFor self author=sponsor=approving account",
    self.author.fid === "4163" && self.sponsor.fid === "4163" &&
    self.author.verified && self.operator.label === "Laptop");
  const sponsored = Consent.resolveActingFor({ mode: "agent",
      author: { fid: 4294967310, name: "Agent" },
      sponsor: { fid: 4163, name: "Human" },
      operator: { label: "Runtime" } },
    { fid: 4163, name: "Human", app: "example-app" });
  check("actingFor agent sponsor verified, author claim distinct",
    sponsored.author.fid === "4294967310" &&
    sponsored.author.verified === false &&
    sponsored.sponsor.fid === "4163" &&
    sponsored.sponsor.verified === true &&
    sponsored.operator.label === "Runtime");
  const authorAccount = Consent.resolveActingFor({ mode: "agent",
      author: { fid: 4294967310, name: "Agent" },
      sponsor: { name: "Human" } },
    { fid: 4294967310, name: "Agent", app: "example-app" });
  check("actingFor agent author verified, sponsor label unproven",
    authorAccount.author.verified === true &&
    authorAccount.sponsor.name === "Human" &&
    authorAccount.sponsor.verified === false);
  const createdAgent = Consent.resolveActingFor({ mode: "agent",
      author: { name: "Agent" }, sponsor: { name: "Human" } },
    { fid: 4294967310, name: "Agent", app: "example-app",
      authorIsAccount: true });
  check("actingFor created agent account is verified author",
    createdAgent.author.fid === "4294967310" &&
    createdAgent.author.verified === true &&
    createdAgent.sponsor.verified === false);
  const chosenSponsor = Consent.resolveActingFor({ mode: "agent",
      author: { fid: 4294967310, name: "Peel" },
      sponsor: { fid: 4163, name: "Kevin" },
      operator: { label: "sandbox" } },
    { fid: 4294967472, name: "GIJOE", app: "example-app" });
  check("actingFor authenticated account becomes chosen sponsor",
    chosenSponsor.author.fid === "4294967310" &&
    chosenSponsor.author.name === "Peel" &&
    chosenSponsor.author.verified === false &&
    chosenSponsor.sponsor.fid === "4294967472" &&
    chosenSponsor.sponsor.name === "GIJOE" &&
    chosenSponsor.sponsor.verified === true &&
    chosenSponsor.requestedSponsor.fid === "4163" &&
    chosenSponsor.requestedSponsor.name === "Kevin" &&
    chosenSponsor.sponsorChanged === true &&
    chosenSponsor.operator.label === "sandbox");
  const nameOnlySponsor = Consent.resolveActingFor({ mode: "agent",
      author: { fid: 4294967310, name: "Peel" },
      sponsor: { name: "Kevin" },
      operator: { label: "sandbox" } },
    { fid: 4294967460, name: "Lola Petticrew Fan Club",
      app: "example-app" });
  check("actingFor name-only sponsor resolves to authenticated account",
    nameOnlySponsor.sponsor.fid === "4294967460" &&
    nameOnlySponsor.sponsor.name ===
      "Lola Petticrew Fan Club" &&
    nameOnlySponsor.requestedSponsor.name === "Kevin" &&
    nameOnlySponsor.sponsorChanged === true);
  const namesOnly = Consent.resolveActingFor({ mode: "agent",
      author: { name: "Peel" }, sponsor: { name: "Kevin" } },
    { fid: 4294967460, name: "Lola Petticrew Fan Club",
      app: "example-app" });
  check("actingFor names-only author stays claim, account sponsors",
    namesOnly.author.name === "Peel" &&
    namesOnly.author.fid === null &&
    namesOnly.author.verified === false &&
    namesOnly.sponsor.fid === "4294967460");
  let noAccount = false;
  try { Consent.resolveActingFor({ mode: "agent",
      author: { fid: 4294967310 }, sponsor: { fid: 4163 } },
    { app: "example-app" }); }
  catch (e) { noAccount = e.code === "bad_grant" &&
    /choose a sponsor account/.test(e.message); }
  check("actingFor no authenticated account cannot sponsor",
    noAccount);
  const core = { signers: [], consents: [], receipts: [] };
  const d = await Consent.createDelegation(core, {
    issuerPrivPkcs8: adminPriv, issuerPub: adminPub,
    app: "example-app", item: "publish-key", fid: 4163,
    scopes: ["publish"], until: now + 86400, now,
    sourceLabel: "Runtime", actingFor: sponsored });
  const grant = Consent.buildDelegateGrant({ fid: 4163,
    app: "example-app", item: "publish-key", signer: d.signer,
    consent: d.consent, receipt: d.receipt, ucan: d.ucan,
    seed: d.seed, grantedBy: "owner" });
  const live = await Consent.verifyDelegateGrant(grant,
    { can: "publish", at: now + 10, actingForMode: "agent",
      authorFid: 4294967310, sponsorFid: 4163, core });
  check("actingFor grant/core/verifier roles roundtrip",
    live.actingFor.author.name === "Agent" &&
    core.signers[0].acting_for.sponsor.verified === true);
  await Consent.verifyDelegateGrant(grant,
      { can: "publish", at: now + 10, authorFid: 4163 })
    .then(() => check("actingFor author mismatch refused", false),
      e => check("actingFor author mismatch refused",
        e.code === "bad_grant"));
  const action = await Consent.signDelegateAction(d.seed, {
    can: "publish", resource: grant.resource,
    digest: "sha256:agent", at: now + 20 });
  const agg = await Consent.verifyContributorSources(
    [Consent.buildContributorSource({ grant, action })],
    { can: "publish", digest: "sha256:agent", at: now + 30 });
  check("contributor source counts author separately",
    agg.ok && agg.accepted[0].authorFid === "4294967310" &&
    agg.accepted[0].sponsorFid === "4163" &&
    agg.counts.distinctAuthorFids === 1);
}


// Human invite and agent request converge on one exact request.
{
  const recipient = new Uint8Array(65); recipient[0] = 4;
  recipient.fill(7, 1);
  const target = new Uint8Array(32).fill(9);
  const termInput = { kind: "setup", mode: "anchor",
    app: "example-app", item: "main-key", label: "Main key",
    purpose: "Publish for you", sourceLabel: "Runtime",
    scopes: ["publish"], until: now + 7 * 86400,
    actingFor: { mode: "agent",
      author: { fid: "4294967310", name: "Agent" },
      sponsor: { fid: "4163", name: "Human" },
      operator: { label: "Runtime" } } };
  const dest = { requestId: "exact-request-1",
    publicKey: Consent.b64u(recipient),
    targetPub: Consent.b64u(target), sequence: 3,
    expires: (now + 300) * 1000 };
  const invite = await Consent.createAgentInvite(termInput,
    { inviteId: "inv_test123456", now });
  const claimed = await Consent.claimAgentInvite(invite, dest,
    { now });
  const agent = await Consent.createAgentRequest(
    { ...termInput, ...dest }, { now });
  const strip = r => ({ ...r, initiation: undefined });
  check("human invite claim and agent request converge",
    JSON.stringify(strip(claimed)) === JSON.stringify(strip(agent)) &&
    claimed.initiation.initiatedBy === "human" &&
    agent.initiation.initiatedBy === "agent" &&
    claimed.initiation.inviteId === "inv_test123456" &&
    claimed.initiation.requestDigest !==
      agent.initiation.requestDigest);
  check("exact claimed request verifies",
    (await Consent.verifyExactRequest(claimed, { now }))
      .requestDigest === claimed.initiation.requestDigest);
  const altered = [
    ["destination app", { ...claimed, app: "other-app" }],
    ["destination key", { ...claimed,
      publicKey: Consent.b64u(new Uint8Array(65).fill(4)) }],
    ["target key", { ...claimed,
      targetPub: Consent.b64u(new Uint8Array(32).fill(8)) }],
    ["scope", { ...claimed, scopes: ["publish", "admin"] }],
    ["grant expiry", { ...claimed, until: claimed.until + 86400 }],
    ["request expiry", { ...claimed,
      expires: claimed.expires + 60000 }],
    ["sponsor", { ...claimed, actingFor: { ...claimed.actingFor,
      sponsor: { fid: "999", name: "Human" } } }],
    ["author", { ...claimed, actingFor: { ...claimed.actingFor,
      author: { fid: "999", name: "Agent" } } }],
    ["operator", { ...claimed, actingFor: { ...claimed.actingFor,
      operator: { label: "Other runtime" } } }],
  ];
  for (const [name, bad] of altered) {
    let refused = false;
    try { await Consent.verifyExactRequest(bad, { now }); }
    catch (e) { refused = e.code === "bad_proof"; }
    check("exact request altered " + name + " refused", refused);
  }
  let inviteAltered = false;
  try {
    await Consent.claimAgentInvite({ ...invite,
      terms: { ...invite.terms, scopes: ["admin"] } }, dest,
      { now });
  } catch (e) { inviteAltered = e.code === "bad_proof"; }
  check("human invite altered scope refused at claim",
    inviteAltered);
  const noSponsorTerms = { ...termInput,
    actingFor: { mode: "agent", author: termInput.actingFor.author,
      operator: termInput.actingFor.operator } };
  const noSponsorInvite = await Consent.createAgentInvite(
    noSponsorTerms, { inviteId: "inv_nosponsor1", now });
  const noSponsorAgent = await Consent.createAgentRequest(
    { ...noSponsorTerms, ...dest }, { now });
  check("sponsor optional context in invite and agent request",
    noSponsorInvite.terms.actingFor.sponsor === null &&
    noSponsorAgent.actingFor.sponsor === null &&
    !!(await Consent.verifyExactRequest(noSponsorAgent,
      { now })));
  const core = { signers: [], consents: [], receipts: [] };
  const d = await Consent.createDelegation(core, {
    issuerPrivPkcs8: adminPriv, issuerPub: adminPub,
    app: claimed.app, item: claimed.item, fid: 4163,
    scopes: claimed.scopes, until: claimed.until, now,
    sourceLabel: claimed.sourceLabel,
    actingFor: Consent.resolveActingFor(claimed.actingFor,
      { fid: 4163, name: "Human", app: claimed.app }),
    initiation: claimed.initiation });
  const grant = Consent.buildDelegateGrant({ fid: 4163,
    app: claimed.app, item: claimed.item, signer: d.signer,
    consent: d.consent, receipt: d.receipt, ucan: d.ucan,
    seed: d.seed, grantedBy: "owner" });
  const live = await Consent.verifyDelegateGrant(grant,
    { can: "publish", at: now + 10, core,
      initiatedBy: "human", inviteId: "inv_test123456",
      requestDigest: claimed.initiation.requestDigest });
  check("initiation carried grant/core/UCAN verifier",
    live.initiation.requestDigest ===
      claimed.initiation.requestDigest &&
    core.signers[0].initiation.inviteId === "inv_test123456" &&
    core.consents[0].initiation.initiatedBy === "human");
}

console.log(failures ? failures + " FAILURES" : "ALL PASS");
process.exit(failures ? 1 : 0);
