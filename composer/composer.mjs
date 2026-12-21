// Site composer logic: planet article editing, starter render,
// sequence lookup, and the publish flow (Hyperpass site.publish ->
// host push -> IPNS record store). No DOM here; index.html wires the
// UI, test.mjs drives this module in node with a mock SDK and relay.
//
// The composer never sees the site key. It holds one Ed25519
// "incrementor" key of its own (non-extractable IndexedDB CryptoKey)
// and asks
// Hyperpass, under a scoped delegation, to sign each publish intent.

import { signIntent, bytesToB64url } from "./composer-intent.mjs";

export const APP = "site-composer";
export const SCOPES = [
  "cast.publish", "reaction.like", "link.follow", "link.unfollow",
  "site.publish",
];
export const ORIGIN = "https://hyperpass.castrater.xyz";
export const MAX_IMAGE_BYTES = 2 * 1024 * 1024;
export const MAX_PUSH_BYTES = 8 * 1024 * 1024;
export const INCREMENTOR_STORAGE_KEY = "site-composer-incrementor";

const enc = new TextEncoder();
const dec = new TextDecoder();

// Croptop/Planet timestamps count seconds from 2001-01-01.
export const appleTime = (nowMs = Date.now()) =>
  nowMs / 1000 - 978307200;

export const siteUrl = ipns => "https://" + ipns + ".crop.top/";

function mb(bytes) {
  return (bytes / (1024 * 1024)).toFixed(1).replace(/\.0$/, "") + " MB";
}

// --- incrementor key -------------------------------------------------
// Generated in the composer, stored as a non-extractable CryptoKey
// in IndexedDB. This key can only ask Hyperpass to publish under
// the delegation the user granted; it is not the site key and
// cannot publish on its own. Legacy plaintext JWK in localStorage
// is imported non-extractable once and deleted. Node tests have no
// IndexedDB, so the key is memory-only there; browsers never fall
// back to plaintext storage.

let incrementorMemory = null;
function incrementorDb() {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open("hyperpass-composer", 1);
    req.onupgradeneeded = () => req.result.createObjectStore("keys");
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}
async function incrementorDbGet() {
  const db = await incrementorDb();
  return new Promise((resolve, reject) => {
    const r = db.transaction("keys").objectStore("keys")
      .get(INCREMENTOR_STORAGE_KEY);
    r.onsuccess = () => resolve(r.result || null);
    r.onerror = () => reject(r.error);
  });
}
async function incrementorDbPut(rec) {
  const db = await incrementorDb();
  await new Promise((resolve, reject) => {
    const r = db.transaction("keys", "readwrite").objectStore("keys")
      .put(rec, INCREMENTOR_STORAGE_KEY);
    r.onsuccess = () => resolve();
    r.onerror = () => reject(r.error);
  });
  const back = await incrementorDbGet();
  if (!back || !back.privateKey || back.privateKey.extractable)
    throw new Error("incrementor key did not persist non-extractable");
}
async function importJwk(jwk, usages) {
  return crypto.subtle.importKey(
    "jwk", jwk, { name: "Ed25519" }, false, usages);
}
async function saveIncrementor(rec) {
  incrementorMemory = rec;
  try { await incrementorDbPut(rec); } catch { /* memory-only */ }
  return rec;
}

export async function loadOrCreateIncrementor(storage) {
  if (incrementorMemory) return incrementorMemory;
  try {
    const saved = await incrementorDbGet();
    if (saved && saved.privateKey && !saved.privateKey.extractable) {
      incrementorMemory = saved;
      try { storage.removeItem(INCREMENTOR_STORAGE_KEY); } catch {}
      return saved;
    }
  } catch { /* IndexedDB unavailable: migrate/generate memory-only */ }
  const raw = storage.getItem(INCREMENTOR_STORAGE_KEY);
  if (raw) {
    try {
      const j = JSON.parse(raw);
      const privateKey = await importJwk(j.privateJwk, ["sign"]);
      const publicKey = await crypto.subtle.importKey(
        "jwk", j.publicJwk, { name: "Ed25519" }, true, ["verify"]);
      const rec = { privateKey, publicKey, pubB64url: j.pubB64url };
      await saveIncrementor(rec);
      storage.removeItem(INCREMENTOR_STORAGE_KEY);
      return rec;
    } catch {
      try { storage.removeItem(INCREMENTOR_STORAGE_KEY); } catch {}
      /* fall through and make a fresh key; delegation re-consents */
    }
  }
  const pair = await crypto.subtle.generateKey(
    { name: "Ed25519" }, false, ["sign", "verify"]);
  const pubRaw = new Uint8Array(
    await crypto.subtle.exportKey("raw", pair.publicKey));
  return saveIncrementor({ privateKey: pair.privateKey,
    publicKey: pair.publicKey, pubB64url: bytesToB64url(pubRaw) });
}

export async function connectComposer(sdk, incrementor) {
  return sdk.connect({
    app: APP,
    scopes: SCOPES,
    sitePublish: { incrementorPub: incrementor.pubB64url },
  });
}

// The delegation certificate id the intent must name. Slice 1 owns the
// cert shape; accept the obvious spellings in one place.
export function delegationCertId(identity) {
  const sp = identity && identity.sitePublish;
  const cert = sp && sp.delegation && sp.delegation.cert;
  return (cert && (cert.id ?? cert.certId)) ??
    (sp && sp.delegationId) ?? null;
}

// --- articles --------------------------------------------------------

export function newArticleId() {
  return crypto.randomUUID().toUpperCase();
}

export function createArticle({ title = "", body = "", now = Date.now() } = {}) {
  const id = newArticleId();
  return {
    articleType: 0,
    attachments: [],
    cids: {},
    content: body,
    contentRendered: markdownToHtml(body),
    created: appleTime(now),
    externalLink: "",
    hasAudio: false,
    hasVideo: false,
    heroImage: "",
    heroImageFilename: "",
    heroImageHeight: 0,
    heroImageURL: "",
    heroImageWidth: 0,
    id,
    link: "/" + id + "/",
    slug: "",
    tags: {},
    title,
  };
}

const IMAGE_EXT = /\.(png|jpe?g|gif|webp|avif)$/i;

export function safeAttachmentName(name) {
  const base = String(name || "image").split(/[\\/]/).pop()
    .replace(/[^A-Za-z0-9._-]+/g, "-").replace(/^-+/, "");
  return base || "image";
}

export function validateImage(name, bytes) {
  if (!IMAGE_EXT.test(name || ""))
    throw new Error("That file does not look like an image. " +
      "Pick a PNG, JPG, GIF, WebP or AVIF image.");
  if (bytes.length > MAX_IMAGE_BYTES)
    throw new Error("That image is " + mb(bytes.length) +
      ". Images can be up to 2 MB. Pick a smaller one.");
}

export function checkPushSize(files) {
  let total = 0;
  for (const bytes of files.values()) total += bytes.length;
  if (total > MAX_PUSH_BYTES)
    throw new Error("Your site is " + mb(total) +
      " right now, and one publish can send up to 8 MB. " +
      "Remove an image or two, then publish again.");
  return total;
}

// Minimal markdown -> HTML for planet.json contentRendered. The
// template also renders from content; this keeps the stored field
// honest for other readers (Croptop adopt, RSS, simple.html).
export function markdownToHtml(md) {
  const esc = s => s.replace(/&/g, "&amp;").replace(/</g, "&lt;")
    .replace(/>/g, "&gt;").replace(/"/g, "&quot;");
  const inline = s => esc(s)
    .replace(/!\[([^\]]*)\]\(([^)\s]+)\)/g, '<img alt="$1" src="$2">')
    .replace(/\[([^\]]+)\]\(([^)\s]+)\)/g, '<a href="$2">$1</a>')
    .replace(/`([^`]+)`/g, "<code>$1</code>")
    .replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>")
    .replace(/\*([^*]+)\*/g, "<em>$1</em>");
  const out = [];
  let list = null, fence = null;
  const closeList = () => {
    if (list) { out.push(list === "ul" ? "</ul>" : "</ol>"); list = null; }
  };
  for (const line of String(md || "").split("\n")) {
    if (fence !== null) {
      if (/^```/.test(line)) {
        out.push("<pre><code>" + esc(fence.join("\n")) + "</code></pre>");
        fence = null;
      } else fence.push(line);
      continue;
    }
    if (/^```/.test(line)) { closeList(); fence = []; continue; }
    const h = line.match(/^(#{1,3})\s+(.*)$/);
    const ul = line.match(/^\s*[-*]\s+(.*)$/);
    const ol = line.match(/^\s*\d+[.)]\s+(.*)$/);
    if (h) {
      closeList();
      out.push("<h" + h[1].length + ">" + inline(h[2]) +
        "</h" + h[1].length + ">");
    } else if (ul || ol) {
      const kind = ul ? "ul" : "ol";
      if (list !== kind) { closeList(); out.push("<" + kind + ">"); list = kind; }
      out.push("<li>" + inline((ul || ol)[1]) + "</li>");
    } else if (!line.trim()) closeList();
    else { closeList(); out.push("<p>" + inline(line) + "</p>"); }
  }
  if (fence !== null)
    out.push("<pre><code>" + esc(fence.join("\n")) + "</code></pre>");
  closeList();
  return out.join("\n") + (out.length ? "\n" : "");
}

// --- attachment CIDs -------------------------------------------------
// Croptop planet.json cids are kubo-default CIDv0 (dag-pb UnixFS,
// 256 KiB chunks, fanout 174) of the attachment file. Verified
// against the starter bundle cover image in test.mjs when present.

function varint(n) {
  n = BigInt(n); const out = [];
  while (n >= 128n) { out.push(Number(n & 127n) | 128); n >>= 7n; }
  out.push(Number(n)); return out;
}
const concat = parts => {
  const out = new Uint8Array(parts.reduce((a, p) => a + p.length, 0));
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
};
const fieldBytes = (num, bytes) => concat([
  new Uint8Array(varint((num << 3) | 2)),
  new Uint8Array(varint(bytes.length)), bytes]);
const fieldVar = (num, n) =>
  new Uint8Array([...varint(num << 3), ...varint(n)]);
function unixfsData(type, data, filesize, blocksizes) {
  const parts = [fieldVar(1, type)];
  if (data && data.length) parts.push(fieldBytes(2, data));
  if (filesize !== undefined) parts.push(fieldVar(3, filesize));
  for (const b of blocksizes || []) parts.push(fieldVar(4, b));
  return concat(parts);
}
const B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
function base58(bytes) {
  let n = 0n;
  for (const b of bytes) n = n * 256n + BigInt(b);
  let s = "";
  while (n > 0n) { s = B58[Number(n % 58n)] + s; n /= 58n; }
  for (const b of bytes) { if (b === 0) s = "1" + s; else break; }
  return s;
}
async function sha256(bytes) {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
}

export async function attachmentCid(bytes) {
  const CHUNK = 262144, FANOUT = 174;
  const leaf = async chunk => {
    const node = fieldBytes(1, unixfsData(2, chunk, chunk.length));
    return { hash: concat([new Uint8Array([0x12, 0x20]),
      await sha256(node)]), tsize: node.length, size: chunk.length };
  };
  if (bytes.length <= CHUNK) return base58((await leaf(bytes)).hash);
  let level = [];
  for (let i = 0; i < bytes.length; i += CHUNK)
    level.push(await leaf(bytes.slice(i, i + CHUNK)));
  while (level.length > 1) {
    const next = [];
    for (let i = 0; i < level.length; i += FANOUT) {
      const group = level.slice(i, i + FANOUT);
      const size = group.reduce((a, c) => a + c.size, 0);
      const links = group.map(c => fieldBytes(2, concat([
        fieldBytes(1, c.hash), fieldBytes(2, new Uint8Array(0)),
        fieldVar(3, c.tsize)])));
      const node = concat([...links, fieldBytes(1,
        unixfsData(2, null, size, group.map(c => c.size)))]);
      next.push({ hash: concat([new Uint8Array([0x12, 0x20]),
        await sha256(node)]),
        tsize: node.length + group.reduce((a, c) => a + c.tsize, 0),
        size });
    }
    level = next;
  }
  return base58(level[0].hash);
}

// Fill in the derived fields of one article before rendering:
// rendered HTML, attachment CIDs, hero image pointing at the site.
export async function finalizeArticle(article, ipns, assets) {
  const out = { ...article };
  out.contentRendered = markdownToHtml(out.content || "");
  out.link = "/" + out.id + "/";
  out.attachments = [...(out.attachments || [])];
  out.cids = {};
  for (const name of out.attachments) {
    const bytes = assets.get(out.id + "/" + name);
    if (!bytes)
      throw new Error("The image " + name + " on \"" +
        (out.title || "Untitled post") +
        "\" is missing on this phone. Attach it again, then publish.");
    out.cids[name] = await attachmentCid(bytes);
  }
  const hero = out.attachments.find(n => IMAGE_EXT.test(n));
  if (hero) {
    const url = siteUrl(ipns) + out.id + "/" + hero;
    out.heroImage = url;
    out.heroImageURL = url;
    out.heroImageFilename = hero;
    if (!out.heroImageWidth) out.heroImageWidth = 0;
    if (!out.heroImageHeight) out.heroImageHeight = 0;
  } else {
    out.heroImage = ""; out.heroImageURL = ""; out.heroImageFilename = "";
    out.heroImageWidth = 0; out.heroImageHeight = 0;
  }
  return out;
}

// --- starter bundle + existing site ----------------------------------

export async function loadStarterBundle(fetchFn, origin = ORIGIN, starter) {
  const manifestRes = await fetchFn(origin + "/site-starter/manifest.json");
  if (!manifestRes.ok)
    throw new Error("Could not load the site template (" +
      manifestRes.status + "). Check your connection and try again.");
  const manifest = await manifestRes.json();
  const bundle = new Map();
  await Promise.all(manifest.files.map(async path => {
    let r = await fetchFn(origin + "/site-starter/" + path);
    if (!r.ok && starter && starter.STARTER_SOURCE_CID)
      r = await fetchFn("https://" + starter.STARTER_SOURCE_CID +
        ".crop.top/" + path);
    if (!r.ok) throw new Error("Site template file missing: " + path);
    bundle.set(path, new Uint8Array(await r.arrayBuffer()));
  }));
  return bundle;
}

// Identity files a Croptop-published site carries in its folder.
// The host binds the site to its binding.cbor (ML-DSA co-signer);
// a push that drops it is refused 403 "bad signature" even though
// the croptop-push signature itself verifies. Preserve both files
// byte for byte through load, draft, and render.
export const IDENTITY_FILES = [
  ".well-known/croptop/binding.cbor",
  ".well-known/croptop/succession.cbor",
];

// Read the live site back so edits start from what is published.
// Returns null when nothing is published yet.
export async function loadExistingSite(fetchFn, ipns, origin = ORIGIN) {
  let planet;
  try {
    const r = await fetchFn(siteUrl(ipns) + "planet.json",
      { cache: "no-store" });
    if (!r.ok) return null;
    planet = await r.json();
  } catch { return null; }
  if (!planet || !Array.isArray(planet.articles)) return null;
  const assets = new Map();
  // Identity files: binding.cbor is the one the host enforces, and
  // only on a bound site. succession.cbor is optional (most sites
  // never rotate keys, so it simply does not exist). A missing file
  // is hard to tell from a network failure in the browser: crop.top
  // serves the file with CORS headers but its 404 has none, so the
  // fetch throws instead of returning 404. So: retry once for a
  // transient failure, treat succession as absent if it still will
  // not load, and refuse only when the host says the site is bound
  // and the binding itself cannot be read.
  const fetchIdentity = async path => {
    for (let attempt = 0; attempt < 2; attempt++) {
      try {
        const r = await fetchFn(siteUrl(ipns) + path,
          { cache: "no-store" });
        if (r.ok) return new Uint8Array(await r.arrayBuffer());
        if (r.status === 404) return null;
      } catch { /* CORS-masked 404 or transient; retry once */ }
    }
    return undefined; // could not load; caller decides
  };
  for (const path of IDENTITY_FILES) {
    const bytes = await fetchIdentity(path);
    if (bytes) { assets.set(path, bytes); continue; }
    if (bytes === null) continue; // absent, fine for both files
    if (!path.endsWith("binding.cbor")) continue; // succession optional
    // Binding unreadable: only a bound host will refuse the push.
    let bound = false;
    try {
      const r = await fetchFn(origin + "/api/host-keys/" + ipns);
      if (r.ok) bound = !!(await r.json()).bound;
    } catch { /* unknown; push refusal keeps the draft safe */ }
    if (bound) {
      // One alternate-gateway try before refusing.
      try {
        const r = await fetchFn("https://" + ipns +
          ".ipns.dweb.link/" + path, { cache: "no-store" });
        if (r.ok) {
          assets.set(path, new Uint8Array(await r.arrayBuffer()));
          continue;
        }
      } catch { /* fall through to the plain refusal */ }
      throw new Error("Your published site identity file (" + path +
        ") could not be loaded, so publishing now would be refused. " +
        "Check your connection and sign in again. Your draft is " +
        "still saved on this phone.");
    }
  }
  for (const article of planet.articles) {
    for (const name of article.attachments || []) {
      const r = await fetchFn(siteUrl(ipns) + article.id + "/" + name,
        { cache: "no-store" });
      if (!r.ok)
        throw new Error("Your published site lists an image (" + name +
          ") that could not be loaded, so publishing now could drop " +
          "it. Check your connection and sign in again.");
      assets.set(article.id + "/" + name,
        new Uint8Array(await r.arrayBuffer()));
    }
  }
  return { planet, assets };
}

export function starterPlanet(bundle, displayName) {
  const planet = JSON.parse(dec.decode(bundle.get("planet.json")));
  const name = String(displayName || "").trim();
  if (!name)
    throw new Error("Finish your profile before creating your site.");
  planet.name = name;
  return planet;
}

export function starterAssets(bundle, planet) {
  const assets = new Map();
  for (const article of planet.articles || [])
    for (const name of article.attachments || []) {
      const bytes = bundle.get(article.id + "/" + name);
      if (bytes) assets.set(article.id + "/" + name, bytes);
    }
  return assets;
}

// --- render ----------------------------------------------------------
// starter: the site-starter.js module from the Hyperpass origin
// (renderStarter + unixfsFolderCid). bundle: Map<path, bytes>.
// planet: the edited planet object. assets: Map<"<id>/<file>", bytes>.
// Returns { files, planet } ready for CID + push. The rendered site
// uses the cp-hs-hp starter template: comments and follow are baked
// in with the owner FID and app by renderStarter.

export async function renderSite(
  { starter, bundle, planet, assets, ipns, fid, displayName,
    now = Date.now() }) {
  const name = planet.name && !planet.name.includes("__HP_") &&
      planet.name !== "Your site"
    ? planet.name : String(displayName || "").trim();
  if (!name)
    throw new Error("Finish your profile before creating your site.");
  const rendered = await starter.renderStarter(bundle, {
    ipnsName: ipns, fid, displayName: name,
  });
  const files = new Map(rendered.files);

  const articles = [];
  for (const article of planet.articles || [])
    articles.push(await finalizeArticle(article, ipns, assets));

  const planetOut = {
    ...planet,
    about: planet.about ||
      "Your site, your ID. Hypersnap is the state, " +
      "Hyperpass is the login.",
    articles,
    croptopGateway: "crop.top",
    croptopStorage: "hosted",
    id: planet.id && !String(planet.id).includes("__HP_")
      ? planet.id : rendered.siteId,
    ipns,
    name,
    tags: planet.tags || {},
    updated: appleTime(now),
  };

  // Article pages: the template reads planet.json and
  // <id>/article.json at runtime; each article folder also carries
  // its own page cloned from the starter article page.
  const bundlePlanet = JSON.parse(dec.decode(bundle.get("planet.json")));
  const starterArticleId = bundlePlanet.articles &&
    bundlePlanet.articles[0] && bundlePlanet.articles[0].id;
  const keep = new Set(articles.map(a => a.id));
  if (starterArticleId && !keep.has(starterArticleId))
    for (const path of [...files.keys()])
      if (path.startsWith(starterArticleId + "/")) files.delete(path);

  for (const article of articles) {
    const dir = article.id + "/";
    files.set(dir + "article.json",
      enc.encode(JSON.stringify(article, null, 2) + "\n"));
    files.set(dir + "article.md",
      enc.encode((article.title || "") + "\n\n" +
        (article.content || "") + "\n"));
    for (const page of ["index.html", "simple.html"]) {
      if (files.has(dir + page) || !starterArticleId) continue;
      const tpl = files.get(starterArticleId + "/" + page) ||
        bundle.get(starterArticleId + "/" + page);
      if (tpl)
        files.set(dir + page, enc.encode(
          dec.decode(tpl).split(starterArticleId).join(article.id)));
    }
    for (const name of article.attachments)
      files.set(dir + name, assets.get(dir + name));
  }

  // Identity files ride along unchanged; dropping the binding is
  // what made bound hosts refuse the push as "bad signature".
  for (const path of IDENTITY_FILES)
    if (assets.has(path)) files.set(path, assets.get(path));

  files.set("planet.json",
    enc.encode(JSON.stringify(planetOut, null, 2) + "\n"));
  return { files, planet: planetOut };
}

// --- publish ---------------------------------------------------------

// Next sequence must beat both the host head and the stored record.
export async function nextSequence(fetchFn, origin, ipns) {
  const read = async path => {
    try {
      const r = await fetchFn(origin + path);
      if (!r.ok) return 0;
      const j = await r.json();
      return Number(j && j.sequence) || 0;
    } catch { return 0; }
  };
  const [hostSeq, recordSeq] = await Promise.all([
    read("/api/host-keys/" + ipns),
    read("/api/site-record/" + ipns),
  ]);
  return Math.max(hostSeq, recordSeq) + 1;
}

// The host push headers and the record store take standard base64
// (that is what the Hyperpass publish flow sends); slice 1 may hand
// back base64url, so normalize here.
export function toStandardB64(s) {
  const t = String(s).replace(/-/g, "+").replace(/_/g, "/");
  return t.padEnd(Math.ceil(t.length / 4) * 4, "=");
}

async function relayError(r, what) {
  let detail = "";
  try {
    const j = await r.json();
    detail = j && j.error ? ": " + j.error : "";
  } catch { /* keep the status only */ }
  return new Error(what + " failed (" + r.status + ")" + detail +
    ". Your draft is still here; try Publish again.");
}

// Order matters and is tested: ask Hyperpass to sign (site.publish),
// push the files to the host, then store the signed record.
export async function publishSite({
  sdk, fetchFn, origin = ORIGIN, identity, incrementor,
  files, cid, rootBlock, log = () => {}, now = Date.now(),
}) {
  checkPushSize(files);
  const ipns = identity && identity.sitePublish &&
    identity.sitePublish.ipns;
  if (!ipns)
    throw new Error("Sign in again so Hyperpass can name your site.");
  const certId = delegationCertId(identity);
  if (!certId)
    throw new Error("Hyperpass did not grant site publishing. " +
      "Sign in again and allow publishing your site.");

  // The oracle reserves the sequence before signing. If an earlier
  // attempt reserved this sequence and then failed sending files,
  // the same sequence is refused as already reserved; bump past
  // the reserved number and sign again instead of stranding the
  // draft on a sequence that can never publish.
  // A bound site (published from Croptop) needs the ML-DSA
  // co-signature too. Name the binding in the signed intent and
  // send its bytes to the oracle; it co-signs only if it holds the
  // matching ML-DSA key (imported full backup, or derived).
  const binding = files.get(IDENTITY_FILES[0]) || null;
  let bindingHash = null, bindingB64 = null;
  if (binding) {
    const digest = new Uint8Array(
      await crypto.subtle.digest("SHA-256", binding));
    bindingHash = [...digest]
      .map(b => b.toString(16).padStart(2, "0")).join("");
    let bin = "";
    for (let i = 0; i < binding.length; i += 0x8000)
      bin += String.fromCharCode(...binding.subarray(i, i + 0x8000));
    bindingB64 = btoa(bin);
  }

  let sequence = await nextSequence(fetchFn, origin, ipns);
  let signed = null, time = Math.floor(now / 1000);
  for (let attempt = 0; attempt < 4 && !signed; attempt++) {
    time = Math.floor(Date.now() / 1000);
    const intent = { certId, ipns, cid, sequence, time,
      ...(bindingHash ? { bindingHash } : {}) };
    const intentSig = await signIntent(incrementor.privateKey, intent);
    log("Asking Hyperpass to sign this publish…");
    try {
      signed = await sdk.request({
        type: "site.publish", app: APP, cid, sequence, intent, intentSig,
        ...(bindingB64 ? { bindingB64 } : {}),
      });
    } catch (e) {
      const m = /sequence must increase, last reserved is (\d+)/
        .exec(String(e && e.message || e));
      if (!m) throw e;
      sequence = Number(m[1]) + 1;
      log("That publish number was already used by an earlier " +
        "attempt. Signing again with the next one…");
    }
  }
  if (!signed)
    throw new Error("Hyperpass could not sign this publish. " +
      "Your draft is still here; try Publish again.");
  if (!signed || !signed.recordB64 || !signed.pushSigB64)
    throw new Error("Hyperpass did not return a signed publish. " +
      "Your draft is still here; try Publish again.");

  const outSeq = signed.sequence ?? sequence;
  const outTime = signed.time ?? time;
  const outCid = signed.cid || cid;
  const outIpns = signed.ipns || ipns;

  if (binding && (!signed.mldsaSigB64 || !signed.bindingB64))
    throw new Error("This site was published from Croptop and is " +
      "bound to a second key Hyperpass does not hold yet. Import " +
      "your full site key backup in Hyperpass Settings, More " +
      "backup options, then publish again. Your draft is still here.");

  log("Sending your site files…");
  const form = new FormData();
  for (const [path, bytes] of files)
    form.append("file:" + path, new Blob([bytes]),
      path.split("/").pop());
  if (rootBlock)
    form.append("block:" + outCid, new Blob([rootBlock]), outCid);
  const pushRes = await fetchFn(origin + "/api/site-push", {
    method: "POST",
    body: form,
    headers: {
      "X-Croptop-Ipns": outIpns,
      "X-Croptop-Cid": outCid,
      "X-Croptop-Seq": String(outSeq),
      "X-Croptop-Time": String(outTime),
      "X-Croptop-Sig": toStandardB64(signed.pushSigB64),
      "X-Croptop-Record": toStandardB64(signed.recordB64),
      ...(signed.bindingB64
        ? { "X-Croptop-Binding": toStandardB64(signed.bindingB64),
            "X-Croptop-Sig-MLDSA": toStandardB64(signed.mldsaSigB64) }
        : {}),
    },
  });
  if (!pushRes.ok) {
    const err = await relayError(pushRes, "Sending your files");
    if (/bad signature/.test(err.message) &&
        !IDENTITY_FILES.some(p => files.has(p)))
      err.message += " This site may carry an identity file from " +
        "Croptop that this draft does not have yet. Reload this " +
        "page, sign in with the same account so your draft and " +
        "the identity file load together, then Publish again.";
    throw err;
  }

  log("Pointing your site address at the new version…");
  const recordRes = await fetchFn(origin + "/api/site-record", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      name: outIpns, record: toStandardB64(signed.recordB64),
    }),
  });
  if (!recordRes.ok)
    throw await relayError(recordRes, "Updating your site address");

  return { ipns: outIpns, cid: outCid, sequence: outSeq,
    shareUrl: siteUrl(outIpns) };
}
