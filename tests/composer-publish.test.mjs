// Composer publish exact sequence: loadExistingSite preserves the
// Croptop identity file, renderSite keeps it, publishSite headers
// pass the real Worker verifier, a bound host refuses a push that
// drops the binding (Kevin's 403), and a sequence reserved by a
// failed attempt is bumped instead of stranding the draft.
// Run: cd tests && node composer-publish.test.mjs
import assert from "node:assert";
import {
  IDENTITY_FILES, loadExistingSite, loadOrCreateIncrementor,
  publishSite, renderSite,
} from "../composer/composer.mjs";
import { relaySitePush, verifyPushSignature }
  from "../cloudflare/src/site-push.js";
import * as D from "../site-delegation.js";
import * as SK from "../site-key.js";
import * as starter from "../site-starter.js";

const BINDING = IDENTITY_FILES[0];
const bindingBytes = new Uint8Array(5406).fill(7);

const entropy = crypto.getRandomValues(new Uint8Array(32));
const key = await SK.deriveSiteKey(entropy, 0, {});
const storage = { m: new Map(),
  getItem(k) { return this.m.get(k) ?? null; },
  setItem(k, v) { this.m.set(k, v); } };
const incrementor = await loadOrCreateIncrementor(storage);
const cert = { v: 1, id: "testcert", scope: "site.publish",
  ipns: key.ipnsName, app: "site-composer",
  origin: "https://hyperpass.castrater.xyz",
  incrementorPub: incrementor.pubB64url,
  issuedAt: Date.now(), expiresAt: Date.now() + 86400e3 };
const identity = { fid: 4294967461, sitePublish: { ipns: key.ipnsName,
  delegation: { cert, sig: await D.signCert(key.privateKey, cert) },
  expiresAt: cert.expiresAt } };

// loadExistingSite carries the binding through.
const planet = { name: "Probe", ipns: key.ipnsName, articles: [] };
const existing = await loadExistingSite(async url => {
  if (url.endsWith("/planet.json")) return Response.json(planet);
  if (url.endsWith(BINDING))
    return new Response(bindingBytes, { status: 200 });
  return new Response("not here", { status: 404 });
}, key.ipnsName);
assert.deepEqual(existing.assets.get(BINDING), bindingBytes,
  "binding preserved on load");

// Kevin's ag4vz site: binding exists, succession does not, and
// crop.top's 404 carries no CORS header, so the browser fetch
// throws instead of returning 404. Succession is optional: load
// must succeed with the binding preserved.
const cors404 = await loadExistingSite(async url => {
  if (url.endsWith("/planet.json")) return Response.json(planet);
  if (url.endsWith(BINDING))
    return new Response(bindingBytes, { status: 200 });
  throw new TypeError("Failed to fetch");
}, key.ipnsName);
assert.deepEqual(cors404.assets.get(BINDING), bindingBytes,
  "CORS-masked succession 404 does not refuse the load");
assert.equal(cors404.assets.has(IDENTITY_FILES[1]), false,
  "absent succession stays absent");

// Transient succession failure retries and preserves the file.
let successionTries = 0;
const successionBytes = new TextEncoder().encode("succession-fixture");
const retried = await loadExistingSite(async url => {
  if (url.endsWith("/planet.json")) return Response.json(planet);
  if (url.endsWith(BINDING))
    return new Response(bindingBytes, { status: 200 });
  if (++successionTries === 1)
    return new Response("bad gateway", { status: 502 });
  return new Response(successionBytes, { status: 200 });
}, key.ipnsName);
assert.deepEqual(retried.assets.get(IDENTITY_FILES[1]), successionBytes,
  "transient succession failure retried and preserved");

// Binding unreadable on a bound site refuses plainly; on an
// unbound site it loads (the push is the only thing at risk, and
// a refusal there keeps the draft).
const bindingDown = bound => async url => {
  if (url.endsWith("/planet.json")) return Response.json(planet);
  if (url.includes("/api/host-keys/"))
    return Response.json({ ipns: key.ipnsName, bound });
  throw new TypeError("Failed to fetch");
};
await assert.rejects(
  loadExistingSite(bindingDown(true), key.ipnsName),
  /identity file.*could not be loaded.*draft is still saved/s,
  "bound site with unreadable binding refuses");
const unbound = await loadExistingSite(bindingDown(false), key.ipnsName);
assert.equal(unbound.assets.has(BINDING), false,
  "unbound site loads without a binding");

// renderSite keeps it in the folder that gets hashed and pushed.
const bundle = new Map([["planet.json",
  new TextEncoder().encode(JSON.stringify({ articles: [] }))]]);
const fakeStarter = { renderStarter: async () => ({
  files: new Map([["index.html", new TextEncoder().encode("<h1>x</h1>")]]),
  siteId: "TEST-SITE", name: "Probe" }) };
const { files } = await renderSite({ starter: fakeStarter, bundle,
  planet, assets: existing.assets, ipns: key.ipnsName, fid: identity.fid });
assert.deepEqual(files.get(BINDING), bindingBytes,
  "binding preserved through render");
const { cid, root } = await starter.unixfsFolderCid(files);

// Oracle: same signing lines as auth.html handleSitePublish, with
// the Worker sequence reservation simulated (first attempt's
// sequence is already reserved by the failed publish).
let reservedSeq = 46;
const sdk = { async request(req) {
  if (req.sequence <= reservedSeq)
    throw new Error("publish sequence must increase, last reserved is " +
      reservedSeq);
  reservedSeq = req.sequence;
  const authError = await D.authorizeIntent({ cert,
    sig: identity.sitePublish.delegation.sig, intent: req.intent,
    intentSig: req.intentSig, app: "site-composer",
    origin: "https://hyperpass.castrater.xyz" });
  assert.equal(authError, null);
  const time = Math.floor(Date.now() / 1000);
  const validity = new Date(Date.now() + 30 * 86400e3).toISOString()
    .replace(/\.\d{3}Z$/, ".000000000Z");
  const record = await SK.signIpnsRecord(key, {
    value: "/ipfs/" + req.cid, validity, sequence: req.sequence,
    ttlNs: 300_000_000_000 });
  // Bound: oracle co-signs the authorization payload and returns
  // the ML-DSA half + binding for the push headers.
  let pushSig, extra = {};
  if (req.bindingB64) {
    const B = await import("../site-bound.js");
    const binding = D.unb64(req.bindingB64);
    const payload = await B.authorizationPayload(binding,
      D.croptopPushMessage(cert.ipns, req.cid, req.sequence, time));
    pushSig = new Uint8Array(await crypto.subtle.sign(
      { name: "Ed25519" }, key.privateKey, payload));
    extra = { mldsaSigB64: D.b64std(new Uint8Array(3309)),
      bindingB64: D.b64std(binding) };
  } else {
    pushSig = new Uint8Array(await crypto.subtle.sign(
      { name: "Ed25519" }, key.privateKey,
      D.croptopPushMessage(cert.ipns, req.cid, req.sequence, time)));
  }
  return { ipns: cert.ipns, cid: req.cid, sequence: req.sequence, time,
    recordB64: D.b64std(SK.ipnsRecordEnvelope(record)),
    pushSigB64: D.b64std(pushSig), delegationId: cert.id, ...extra };
} };

// Bound host: worker forwards host headers (X-Croptop-*);
// verifies the push signature like host.go, then
// refuses a folder without the binding file as "bad signature".
const hostFetch = async (url, opts) => {
  const h = opts.headers;
  const err = await verifyPushSignature({ ipns: h["X-Croptop-Ipns"],
    cid: h["X-Croptop-Cid"], seq: Number(h["X-Croptop-Seq"]),
    time: Number(h["X-Croptop-Time"]), sigB64: h["X-Croptop-Sig"],
    bindingB64: h["X-Croptop-Binding"] });
  if (err) return Response.json({ error: err }, { status: 403 });
  const form = opts.body;
  if (!form.has("file:" + BINDING))
    return new Response("bad signature\n", { status: 403 });
  assert.deepEqual(
    new Uint8Array(await form.get("file:" + BINDING).arrayBuffer()),
    bindingBytes, "binding bytes reach host unchanged");
  return Response.json({ ok: true, files: 3 });
};

const fetchFn = async (url, opts = {}) => {
  const u = new URL(url);
  if (u.pathname.startsWith("/api/host-keys/"))
    return Response.json({ ipns: key.ipnsName, sequence: 45, bound: true });
  if (u.pathname.startsWith("/api/site-record/") &&
      (opts.method || "GET") === "GET")
    return Response.json({ name: key.ipnsName, sequence: 2 });
  if (u.pathname === "/api/site-push") {
    const r = await relaySitePush(new Request(url, opts), hostFetch);
    return Response.json(r.body, { status: r.status });
  }
  if (u.pathname === "/api/site-record")
    return Response.json({ name: key.ipnsName, sequence: reservedSeq });
  return new Response("nf", { status: 404 });
};

// Host head 45 + record 2 -> sequence 46, already reserved by the
// failed attempt; publish must bump to 47 and land.
const out = await publishSite({ sdk, fetchFn, identity, incrementor,
  files, cid, rootBlock: root && root.block });
assert.equal(out.sequence, 47, "reserved sequence bumped");
assert.equal(out.cid, cid);

// Dropping the binding reproduces Kevin's 403 with the retry hint.
const dropped = new Map(files);
dropped.delete(BINDING);
const droppedCid = (await starter.unixfsFolderCid(dropped)).cid;
await assert.rejects(
  publishSite({ sdk, fetchFn, identity, incrementor,
    files: dropped, cid: droppedCid }),
  /403.*bad signature.*identity file/s,
  "bound host refusal names the identity file fix");

console.log("composer-publish: all pass");
