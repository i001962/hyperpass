// Bound-site format: full backup parse, binding verify, push
// co-signatures, co-signed record, composer headers, relay verify.
// Format verified live against bound throwaway on crop.top
// 2026-12-20 (Ed-only 403, co-signed 200).
// Run: cd tests && node site-bound.test.mjs
import assert from "node:assert";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import * as B from "../site-bound.js";
import * as SK from "../site-key.js";
import * as M from "../site-mldsa.js";
import * as D from "../site-delegation.js";
import { publishSite, loadOrCreateIncrementor, IDENTITY_FILES }
  from "../composer/composer.mjs";
import { verifyPushSignature, relaySitePush }
  from "../cloudflare/src/site-push.js";

const entropy = crypto.getRandomValues(new Uint8Array(32));
const siteKey = await SK.deriveSiteKey(entropy, 0, {});
const mlDsaKey = await M.deriveSiteMlDsaKey(entropy, 0, ml_dsa65);
const binding = await M.createSiteBinding({
  siteKey, mlDsaKey, mlDsa65: ml_dsa65,
  created: 1797810074, sequence: 1 });

// Full backup round-trip: Ed PKCS8 + ML-DSA PKCS8 + binding block.
const pemBlock = (label, der) => "-----BEGIN " + label + "-----\n" +
  Buffer.from(der).toString("base64").replace(/(.{64})/g, "$1\n") +
  "\n-----END " + label + "-----\n";
const edSeed = await SK.deriveSiteKeySeed(entropy, 0, {});
const mlSeed = await M.deriveMlDsaSeed(entropy, 0);
const backup = pemBlock("PRIVATE KEY", Buffer.concat([
    Buffer.from("302e020100300506032b657004220420", "hex"), edSeed])) +
  pemBlock("PRIVATE KEY", Buffer.concat([
    Buffer.alloc(22), mlSeed])) +
  pemBlock("CROPTOP BINDING", binding.cbor);
const parsed = B.parseFullSiteKeyBackup(backup);
assert.deepEqual(parsed.edSeed, edSeed);
assert.deepEqual(parsed.mlDsaSeed, mlSeed);
assert.deepEqual(parsed.binding, binding.cbor);
assert.throws(() => B.parseFullSiteKeyBackup(
  pemBlock("PRIVATE KEY", edSeed)), /not a full site key backup/);

const verified = await B.verifyBinding(binding.cbor, ml_dsa65);
assert.ok(verified, "binding verifies");
assert.deepEqual(verified.edPublicKey, siteKey.publicKey);
assert.deepEqual(verified.mlDsaPublicKey, mlDsaKey.publicKey);

// Push co-signatures verify under the live host format.
const cid = "bafybeic4ripirwnerewyxmypcltws7pnajul4a6iv6sevo7q4d5dnabydu";
const time = Math.floor(Date.now() / 1000);
const { edSig, mlSig } = await B.signBoundPush({
  siteKey, mlDsa65: ml_dsa65, mlDsaSecretKey: mlDsaKey.secretKey,
  binding: binding.cbor, ipns: siteKey.ipnsName, cid,
  sequence: 7, time });
const tuple = new TextEncoder().encode(
  `croptop-push\ncrop.top\n${siteKey.ipnsName}\n${cid}\n7\n${time}`);
const payload = await B.authorizationPayload(binding.cbor, tuple);
const edKey = await crypto.subtle.importKey(
  "raw", siteKey.publicKey, { name: "Ed25519" }, false, ["verify"]);
assert.ok(await crypto.subtle.verify(
  { name: "Ed25519" }, edKey, edSig, payload), "ed auth payload");
assert.ok(ml_dsa65.verify(mlSig,
  Buffer.concat([Buffer.from("croptop-site-push-v1\0"), payload]),
  mlDsaKey.publicKey,
  { context: new TextEncoder().encode("croptop-site-push-v1") }),
  "mldsa push sig");

// Relay verifier accepts authorization payload, rejects bare tuple
// sig when a binding header is present.
const b64 = b => Buffer.from(b).toString("base64");
assert.equal(await verifyPushSignature({
  ipns: siteKey.ipnsName, cid, seq: 7, time,
  sigB64: b64(edSig), bindingB64: b64(binding.cbor) }), null);
const bareSig = new Uint8Array(await crypto.subtle.sign(
  { name: "Ed25519" }, siteKey.privateKey, tuple));
assert.equal(await verifyPushSignature({
  ipns: siteKey.ipnsName, cid, seq: 7, time,
  sigB64: b64(bareSig), bindingB64: b64(binding.cbor) }),
  "bad signature");

// Co-signed record: envelope fields 8+9, data carries ML-DSA sig
// that verifies over the ipns-ml-dsa-65-v1 transcript.
const validity = new Date(Date.now() + 30 * 86400e3)
  .toISOString().replace(/\.\d{3}Z$/, ".000000000Z");
const envelope = await B.signBoundRecord({
  siteKey, mlDsa65: ml_dsa65, mlDsaSecretKey: mlDsaKey.secretKey,
  ipns: siteKey.ipnsName, cid, sequence: 7, validity });
assert.equal(envelope[0], 0x42, "field 8 first");
assert.equal(B.ipnsNameBytes(siteKey.ipnsName).length, 40,
  "name bytes keep leading 0x01");
assert.ok(envelope.length > 3400 && envelope.length < 3600);

// Composer: binding in files -> intent names hash, oracle gets
// binding bytes, push carries Binding + Sig-MLDSA headers; relay
// forwards them to the host.
const storage = { m: new Map(),
  getItem(k) { return this.m.get(k) ?? null; },
  setItem(k, v) { this.m.set(k, v); } };
const incrementor = await loadOrCreateIncrementor(storage);
const cert = { v: 1, id: "boundcert", scope: "site.publish",
  ipns: siteKey.ipnsName, app: "site-composer",
  origin: "https://hyperpass.castrater.xyz",
  incrementorPub: incrementor.pubB64url,
  issuedAt: Date.now(), expiresAt: Date.now() + 86400e3 };
const identity = { fid: 1, sitePublish: { ipns: siteKey.ipnsName,
  delegation: { cert, sig: await D.signCert(siteKey.privateKey, cert) },
  expiresAt: cert.expiresAt } };
const files = new Map([
  ["planet.json", new TextEncoder().encode("{}")],
  ["index.html", new TextEncoder().encode("<h1>x</h1>")],
  [IDENTITY_FILES[0], binding.cbor],
]);
let hostHeaders = null;
const sdk = { async request(req) {
  assert.ok(req.bindingB64, "oracle receives binding bytes");
  assert.equal(req.intent.bindingHash,
    B.bytesToHex(await B.sha256(binding.cbor)));
  const authError = await D.authorizeIntent({ cert,
    sig: identity.sitePublish.delegation.sig, intent: req.intent,
    intentSig: req.intentSig, app: "site-composer",
    origin: "https://hyperpass.castrater.xyz" });
  assert.equal(authError, null);
  const t = Math.floor(Date.now() / 1000);
  const sigs = await B.signBoundPush({ siteKey, mlDsa65: ml_dsa65,
    mlDsaSecretKey: mlDsaKey.secretKey, binding: binding.cbor,
    ipns: siteKey.ipnsName, cid: req.cid, sequence: req.sequence,
    time: t });
  const env = await B.signBoundRecord({ siteKey, mlDsa65: ml_dsa65,
    mlDsaSecretKey: mlDsaKey.secretKey, ipns: siteKey.ipnsName,
    cid: req.cid, sequence: req.sequence, validity });
  return { ipns: siteKey.ipnsName, cid: req.cid,
    sequence: req.sequence, time: t,
    recordB64: D.b64std(env), pushSigB64: D.b64std(sigs.edSig),
    mldsaSigB64: D.b64std(sigs.mlSig),
    bindingB64: D.b64std(binding.cbor), delegationId: cert.id };
} };
const fetchFn = async (url, opts = {}) => {
  if (String(url).includes("/api/host-keys/") ||
      String(url).includes("/api/site-record/") &&
      !opts.method)
    return Response.json({ sequence: 6 });
  if (String(url).endsWith("/api/site-push")) {
    // Run the real relay verifier + forwarder against a fake host.
    const req = new Request("https://hyperpass.castrater.xyz" +
      "/api/site-push", opts);
    const out = await relaySitePush(req, async (hostUrl, hostOpts) => {
      hostHeaders = hostOpts.headers;
      return Response.json({ ok: true });
    });
    return Response.json(out.body, { status: out.status });
  }
  if (String(url).endsWith("/api/site-record"))
    return Response.json({ sequence: 7 });
  return Response.json({ sequence: 6 });
};
const result = await publishSite({ sdk, fetchFn, identity,
  incrementor, files, cid, rootBlock: null });
assert.equal(result.sequence, 7);
assert.ok(hostHeaders["X-Croptop-Binding"], "binding header forwarded");
assert.ok(hostHeaders["X-Croptop-Sig-MLDSA"], "mldsa header forwarded");
assert.equal(Buffer.from(hostHeaders["X-Croptop-Sig-MLDSA"],
  "base64").length, 3309);

// Oracle without ML-DSA half -> plain import message, no push.
const sdkNoMl = { async request(req) {
  return { ipns: siteKey.ipnsName, cid: req.cid,
    sequence: req.sequence, time: Math.floor(Date.now() / 1000),
    recordB64: D.b64std(envelope), pushSigB64: D.b64std(edSig),
    delegationId: cert.id };
} };
await assert.rejects(publishSite({ sdk: sdkNoMl, fetchFn, identity,
  incrementor, files, cid, rootBlock: null }),
  /Import your full site key backup/);

console.log("site-bound.test.mjs PASS");
