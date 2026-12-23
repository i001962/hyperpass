// Per-user starter render + UnixFS CID + host-push signature.
// Run: node tests/site-starter.test.mjs
import fs from "node:fs";
import path from "node:path";
import assert from "node:assert";
import { renderStarter, unixfsFolderCid, hostPushMessage }
  from "../site-starter.js";
import { deriveSiteKey } from "../site-key.js";
import { verifyPushSignature } from "../cloudflare/src/site-push.js";

const ROOT = path.resolve(import.meta.dirname, "..");
const bundle = new Map();
const manifest = JSON.parse(fs.readFileSync(
  path.join(ROOT, "site-starter/manifest.json"), "utf8"));
for (const p of manifest.files)
  bundle.set(p, new Uint8Array(fs.readFileSync(
    path.join(ROOT, "site-starter", p))));

const key = await deriveSiteKey(new Uint8Array(32).fill(7), 0);
const opts = { ipnsName: key.ipnsName, fid: 4294967461,
  displayName: "Publisher-1" };
const a = await renderStarter(bundle, opts);
const b = await renderStarter(bundle, opts);
const dec = new TextDecoder();
const planet = JSON.parse(dec.decode(a.files.get("planet.json")));
assert.equal(planet.ipns, key.ipnsName, "planet ipns = derived k51");
assert.equal(planet.name, "Publisher-1");
await assert.rejects(renderStarter(bundle, { ...opts, displayName: "" }),
  /finish your profile before creating your site/,
  "no Your site default");
assert.match(planet.id, /^[0-9A-F-]{36}$/);
assert.equal(planet.id, a.siteId);
const settings = JSON.parse(dec.decode(a.files.get("templateSettings.json")));
assert.equal(settings.hyperpassOwnerFid, "4294967461");
assert.equal(settings.hyperpassApp, "publisher-1");
assert.equal(settings.hyperpassComments, true);
const index = dec.decode(a.files.get("index.html"));
assert.ok(index.includes(key.ipnsName), "index carries k51");
assert.ok(!index.includes("__HP_"), "no tokens left in index");
// Template FTUE modal copy option 2: existing Farcaster ID counts,
// Use my existing ID primary, Get a new ID secondary, intent routing
// preserved via data-ftue have/get on every rendered template page.
for (const page of ["index.html", "page1.html",
    "EC10A559-AADD-4B87-B210-442075713EB9/index.html"]) {
  const html = dec.decode(a.files.get(page));
  assert.ok(html.includes("<h2 id=\"ftue-title\">Your ID for Publisher-1</h2>"),
    page + " FTUE headline");
  assert.ok(html.includes(
    "One ID works across Hypersnap sites. Your existing Farcaster ID counts."),
    page + " FTUE body");
  assert.ok(html.indexOf(
      'class="ftue-primary" data-ftue="have">Use my existing ID') > -1 &&
    html.indexOf('class="ftue-primary" data-ftue="have">Use my existing ID') <
      html.indexOf('class="ftue-secondary" data-ftue="get">Get a new ID'),
    page + " FTUE existing primary before new secondary");
  assert.ok(html.includes('label:"Connect with Hypersnap"') &&
    html.includes('b.textContent="Connect with Hypersnap"'),
    page + " pill + configure label Connect with Hypersnap");
  assert.ok(html.includes("providerPending=0") &&
    html.includes("dialog.showModal()"),
    page + " openFtue heals stale providerPending");
}
const welcome = planet.articles[0];
assert.ok(welcome.content.includes(
  "https://crop.top/9E6717AF-A8EF-4475-8FC8-CB3BC64E7846/"),
  "welcome post download link");
assert.ok(/adopt/i.test(welcome.content), "welcome post adopt steps");
for (const [p, bytes] of a.files)
  assert.ok(!dec.decode(bytes).includes("__HP_"), "token left in " + p);

// Determinism: same user renders byte-identical folder + CID.
const cidA = (await unixfsFolderCid(a.files)).cid;
const cidB = (await unixfsFolderCid(b.files)).cid;
assert.equal(cidA, cidB, "render determinism");
assert.match(cidA, /^bafybei[0-9a-z]+$/);

// Known vector: Croptop-published folder (omit starter, binding incl.)
// hashes to this CID under kubo add -r -H --cid-version=1.
const omitRoot = "/home/hatch/workspace/publisher1-starter/omit";
if (fs.existsSync(omitRoot)) {
  const files = new Map();
  const walk = d => { for (const e of fs.readdirSync(d, { withFileTypes: true })) {
    const p = path.join(d, e.name);
    e.isDirectory() ? walk(p)
      : files.set(path.relative(omitRoot, p),
          new Uint8Array(fs.readFileSync(p))); } };
  walk(omitRoot);
  assert.equal((await unixfsFolderCid(files)).cid,
    "bafybeifzoozuitcq33lr6irynzrzz26rqjcixcxk2vhqmmsdxyfam7uraq",
    "unixfs CID known vector");
}

// Host-push signature: crop.top domain verifies, eth.sucks does not
// (the old sandbox 403 signed the wrong domain).
const time = Math.floor(Date.now() / 1000);
const sign = async domain => Buffer.from(new Uint8Array(
  await crypto.subtle.sign({ name: "Ed25519" }, key.privateKey,
    hostPushMessage(domain, key.ipnsName, cidA, 3, time)))).toString("base64");
assert.equal(await verifyPushSignature({ ipns: key.ipnsName, cid: cidA,
  seq: 3, time, sigB64: await sign("crop.top") }), null);
assert.equal(await verifyPushSignature({ ipns: key.ipnsName, cid: cidA,
  seq: 3, time, sigB64: await sign("eth.sucks") }), "bad signature");

console.log("site-starter PASS", cidA);
