// Pako v0.1 — Personal App Key Ownership.
// Sealed, local-first bundle: identity + consents + passkey recovery
// + app extensions. Spec: docs/pako.md (SPEC + wire envelope).
// Browser + Node 18+ (WebCrypto). No dependencies.
//
// Crypto: suite pako1-aesgcm-pbkdf2. Random bundle key; per-unlock
// KEK via HKDF-SHA256 domain "pako1-kek" over PBKDF2(password /
// recovery code) or passkey PRF output; core key HKDF "pako1-core";
// per-item keys wrapped under HKDF "pako1-item-wrap". Raw PRF /
// PBKDF2 output is never an AEAD key directly. AES-GCM everywhere,
// random nonce per seal, AAD binds routing headers (JCS).
// Manifest signed by a bundle-admin Ed25519 key whose private half
// lives inside core ciphertext; owner.proof is an opaque custody
// signature over the bundle binding, verified by clients that can
// recover the custody address (Hyperpass profile: hypersnap-fid).
(function (root, factory) {
  const api = factory();
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  root.Pako = api;
})(typeof self !== "undefined" ? self : globalThis, function () {
  "use strict";
  const subtle = globalThis.crypto.subtle;
  const enc = new TextEncoder(), dec = new TextDecoder();
  const SUITE = "pako1-aesgcm-pbkdf2";
  const MAX_BUNDLE = 10 * 1024 * 1024, MAX_ITEM = 1024 * 1024, MAX_LABEL = 128;
  const PBKDF2_ITERATIONS = 600000;

  class PakoError extends Error {
    constructor(code, message) { super(message || code); this.code = code; }
  }
  const fail = (code, msg) => { throw new PakoError(code, msg); };

  // ---- bytes / base64url (no padding) ----
  const rand = n => globalThis.crypto.getRandomValues(new Uint8Array(n));
  function b64u(bytes) {
    let s = "";
    for (let i = 0; i < bytes.length; i += 0x8000)
      s += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
    return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }
  function unb64u(s) {
    if (typeof s !== "string" || !/^[A-Za-z0-9_-]*$/.test(s))
      fail("bad_version", "invalid base64url");
    const b = atob(s.replace(/-/g, "+").replace(/_/g, "/") +
      "=".repeat((4 - s.length % 4) % 4));
    return Uint8Array.from(b, c => c.charCodeAt(0));
  }
  const concat = (...parts) => {
    const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
    let o = 0; for (const p of parts) { out.set(p, o); o += p.length; }
    return out;
  };

  // ---- ids: prefix + 128-bit random base32 (26 chars, RFC4648 lower) ----
  const B32 = "abcdefghijklmnopqrstuvwxyz234567";
  function newId(prefix) {
    const b = rand(16); let bits = 0, val = 0, out = "";
    for (const byte of b) {
      val = (val << 8) | byte; bits += 8;
      while (bits >= 5) { out += B32[(val >>> (bits - 5)) & 31]; bits -= 5; }
    }
    if (bits > 0) out += B32[(val << (5 - bits)) & 31];
    return prefix + "_" + out.slice(0, 26);
  }

  // ---- canonical JSON (RFC 8785 JCS subset) ----
  // Sorted keys, NFC strings, integers only in signed structs.
  function jcs(v) {
    if (v === null) return "null";
    if (typeof v === "boolean") return v ? "true" : "false";
    if (typeof v === "number") {
      if (!Number.isInteger(v)) fail("bad_version", "non-integer in signed struct");
      return String(v);
    }
    if (typeof v === "string") return JSON.stringify(v.normalize("NFC"));
    if (Array.isArray(v)) return "[" + v.map(jcs).join(",") + "]";
    if (typeof v === "object") {
      return "{" + Object.keys(v).sort()
        .filter(k => v[k] !== undefined)
        .map(k => JSON.stringify(k.normalize("NFC")) + ":" + jcs(v[k]))
        .join(",") + "}";
    }
    fail("bad_version", "unserializable value in signed struct");
  }
  const jcsBytes = v => enc.encode(jcs(v));

  // ---- plaintext frame: uint32_be(len) || utf8_json || zero pad ----
  function frame(obj) {
    const body = enc.encode(JSON.stringify(obj));
    const total = 4 + body.length;
    const bucket = total <= 1024 ? 1024 : total <= 4096 ? 4096
      : total <= 16384 ? 16384 : Math.ceil(total / 16384) * 16384;
    const out = new Uint8Array(bucket);
    new DataView(out.buffer).setUint32(0, body.length);
    out.set(body, 4);
    return out;
  }
  function unframe(bytes) {
    if (bytes.length < 4) fail("decrypt_failed", "short frame");
    const len = new DataView(bytes.buffer, bytes.byteOffset).getUint32(0);
    if (4 + len > bytes.length) fail("decrypt_failed", "bad frame length");
    return JSON.parse(dec.decode(bytes.subarray(4, 4 + len)));
  }

  // ---- keys ----
  async function hkdf(ikm, salt, info) {
    const key = await subtle.importKey("raw", ikm, "HKDF", false, ["deriveBits"]);
    return new Uint8Array(await subtle.deriveBits(
      { name: "HKDF", hash: "SHA-256", salt, info: enc.encode(info) }, key, 256));
  }
  async function pbkdf2(secret, salt, iterations) {
    const key = await subtle.importKey("raw", enc.encode(secret),
      "PBKDF2", false, ["deriveBits"]);
    return new Uint8Array(await subtle.deriveBits(
      { name: "PBKDF2", hash: "SHA-256", salt, iterations }, key, 256));
  }
  const aesKey = raw => subtle.importKey("raw", raw, "AES-GCM", false,
    ["encrypt", "decrypt"]);
  async function seal(rawKey, plain, aadObj) {
    const nonce = rand(12);
    const ct = new Uint8Array(await subtle.encrypt(
      { name: "AES-GCM", iv: nonce, additionalData: jcsBytes(aadObj) },
      await aesKey(rawKey), plain));
    return { nonce: b64u(nonce), ciphertext: b64u(ct) };
  }
  async function open(rawKey, box, aadObj) {
    try {
      return new Uint8Array(await subtle.decrypt(
        { name: "AES-GCM", iv: unb64u(box.nonce),
          additionalData: jcsBytes(aadObj) },
        await aesKey(rawKey), unb64u(box.ciphertext)));
    } catch (e) { fail("decrypt_failed", "sealed box did not open"); }
  }
  const sha256 = async bytes =>
    new Uint8Array(await subtle.digest("SHA-256", bytes));

  // Unlock entry -> KEK. kind: password | recovery-code | passkey-prf.
  // secret: string for password/recovery-code, Uint8Array PRF output
  // for passkey-prf.
  async function kekFor(entry, secret) {
    const salt = unb64u(entry.salt);
    let ikm;
    if (entry.kind === "passkey-prf") {
      if (!(secret instanceof Uint8Array)) fail("bad_kdf", "PRF output required");
      ikm = secret;
    } else if (entry.kind === "password" || entry.kind === "recovery-code") {
      if (typeof secret !== "string" || !secret)
        fail("bad_kdf", "secret required");
      const kdf = entry.kdf || {};
      if (kdf.name !== "pbkdf2-sha256") fail("bad_kdf", "unknown kdf");
      ikm = await pbkdf2(secret, unb64u(kdf.salt), kdf.iterations);
    } else fail("bad_kdf", "unknown unlock kind " + entry.kind);
    return hkdf(ikm, salt, "pako1-kek");
  }
  async function makeUnlock(spec, bundleKey, bundleId) {
    const entry = { id: newId("ulk"), kind: spec.kind, salt: b64u(rand(16)) };
    if (spec.kind === "passkey-prf") entry.credential_id = spec.credential_id;
    else entry.kdf = { name: "pbkdf2-sha256", salt: b64u(rand(16)),
      iterations: spec.iterations || PBKDF2_ITERATIONS };
    const kek = await kekFor(entry, spec.secret);
    entry.wrapped_bundle_key = await seal(kek, bundleKey,
      { bundle_id: bundleId, unlock_id: entry.id, kind: entry.kind });
    return entry;
  }

  const ownerIdOf = owner => owner.type === "hypersnap-fid"
    ? "fid:" + owner.fid : owner.type + ":" + (owner.id || owner.custody || "");
  const coreAad = (env, updatedAt) => ({ bundle_id: env.bundle_id,
    owner_id: ownerIdOf(env.owner), updated_at: updatedAt });
  const itemAad = (env, item) => ({ app: item.app, bundle_id: env.bundle_id,
    export_policy: item.export_policy, item_id: item.id,
    owner_id: ownerIdOf(env.owner), tombstone: !!item.tombstone,
    type: item.type, updated_at: item.updated_at, version: item.version });

  async function sealCore(env, bundleKey, core, now) {
    const key = await hkdf(bundleKey, unb64u(env.bundle_salt), "pako1-core");
    const box = await seal(key, frame(core), coreAad(env, now));
    return { updated_at: now, nonce: box.nonce, ciphertext: box.ciphertext };
  }
  async function sealItem(env, bundleKey, item, now) {
    const header = { id: item.id || newId("itm"), app: item.app,
      type: item.type, version: item.version || 1,
      export_policy: item.export_policy || "allow",
      tombstone: false, updated_at: now };
    const label = String(item.label || "").slice(0, MAX_LABEL);
    const plain = frame({ label, payload: item.payload });
    if (plain.length > MAX_ITEM) fail("too_large", "item over 1 MB");
    const itemKey = rand(32);
    const wrapKey = await hkdf(bundleKey, unb64u(env.bundle_salt),
      "pako1-item-wrap");
    header.wrapped_item_key = await seal(wrapKey, itemKey,
      { bundle_id: env.bundle_id, item_id: header.id });
    const box = await seal(itemKey, plain, itemAad(env, header));
    header.nonce = box.nonce; header.ciphertext = box.ciphertext;
    return header;
  }

  async function manifestFor(env, adminPriv, now) {
    const itemHashes = {};
    for (const item of env.items)
      itemHashes[item.id] = item.tombstone ? b64u(await sha256(new Uint8Array(0)))
        : b64u(await sha256(unb64u(item.ciphertext)));
    const manifest = { version: 1, bundle_id: env.bundle_id, updated_at: now,
      core_hash: b64u(await sha256(unb64u(env.core_ciphertext.ciphertext))),
      item_hashes: itemHashes, signer: "bundle-admin" };
    const key = await subtle.importKey("pkcs8", adminPriv,
      { name: "Ed25519" }, false, ["sign"]);
    manifest.signature = b64u(new Uint8Array(
      await subtle.sign({ name: "Ed25519" }, key, jcsBytes(manifest))));
    return manifest;
  }
  async function verifyManifest(env) {
    const m = env.manifest;
    if (!m || m.bundle_id !== env.bundle_id) fail("bad_proof", "manifest bundle mismatch");
    const coreHash = b64u(await sha256(unb64u(env.core_ciphertext.ciphertext)));
    if (coreHash !== m.core_hash) fail("bad_proof", "core hash mismatch");
    for (const item of env.items) {
      const h = item.tombstone ? b64u(await sha256(new Uint8Array(0)))
        : b64u(await sha256(unb64u(item.ciphertext)));
      if (m.item_hashes[item.id] !== h)
        fail("bad_proof", "item hash mismatch " + item.id);
    }
    if (Object.keys(m.item_hashes).length !== env.items.length)
      fail("bad_proof", "manifest item count mismatch");
    const { signature, ...unsigned } = m;
    const key = await subtle.importKey("raw", unb64u(env.admin_pub),
      { name: "Ed25519" }, false, ["verify"]);
    const ok = await subtle.verify({ name: "Ed25519" }, key,
      unb64u(signature), jcsBytes(unsigned));
    if (!ok) fail("bad_proof", "manifest signature invalid");
    return true;
  }

  function checkEnvelope(env) {
    if (!env || typeof env !== "object") fail("bad_version", "not a bundle");
    if (env.pako !== 1) fail("bad_version", "unsupported pako version");
    if (env.suite !== SUITE) fail("bad_version", "unsupported suite");
    if (!env.bundle_id || !env.owner || !Array.isArray(env.unlock) ||
        !env.core_ciphertext || !Array.isArray(env.items) || !env.manifest)
      fail("bad_version", "incomplete envelope");
    if (JSON.stringify(env).length > MAX_BUNDLE)
      fail("too_large", "bundle over 10 MB");
    return env;
  }

  // create({owner, unlock:[{kind,secret,credential_id}], core, items,
  //         ownerProof}) -> envelope. Core gets admin_key injected.
  async function create(opts) {
    const now = opts.now || Math.floor(Date.now() / 1000);
    const bundleKey = rand(32);
    const admin = await subtle.generateKey({ name: "Ed25519" }, true,
      ["sign", "verify"]);
    const adminPub = new Uint8Array(await subtle.exportKey("raw", admin.publicKey));
    const adminPriv = new Uint8Array(await subtle.exportKey("pkcs8", admin.privateKey));
    const core = { signers: [], consents: [], ...(opts.core || {}),
      admin_key: b64u(adminPriv) };
    const env = { pako: 1, bundle_id: opts.bundle_id || newId("bnd"),
      suite: SUITE, created_at: now, updated_at: now,
      owner: { ...opts.owner }, bundle_salt: b64u(rand(16)),
      admin_pub: b64u(adminPub), unlock: [], items: [] };
    if (opts.ownerProof) env.owner.proof = await opts.ownerProof(env);
    for (const spec of opts.unlock || [])
      env.unlock.push(await makeUnlock(spec, bundleKey, env.bundle_id));
    if (!env.unlock.length) fail("bad_kdf", "at least one unlock required");
    env.core_ciphertext = await sealCore(env, bundleKey, core, now);
    for (const item of opts.items || [])
      env.items.push(await sealItem(env, bundleKey, item, now));
    env.manifest = await manifestFor(env, adminPriv, now);
    return env;
  }

  // unlock(env, {kind, secret}) -> {core, items:[{...header,label,payload}],
  //   bundleKey, adminPriv} — bundleKey stays in memory only.
  async function unlock(env, credential) {
    checkEnvelope(env);
    await verifyManifest(env);
    const entry = env.unlock.find(u => u.kind === credential.kind &&
      (!credential.credential_id || u.credential_id === credential.credential_id));
    if (!entry) fail("bad_kdf", "no " + credential.kind + " unlock in bundle");
    const kek = await kekFor(entry, credential.secret);
    const bundleKey = await open(kek, entry.wrapped_bundle_key,
      { bundle_id: env.bundle_id, unlock_id: entry.id, kind: entry.kind });
    const coreKey = await hkdf(bundleKey, unb64u(env.bundle_salt), "pako1-core");
    const core = unframe(await open(coreKey, env.core_ciphertext,
      coreAad(env, env.core_ciphertext.updated_at)));
    const wrapKey = await hkdf(bundleKey, unb64u(env.bundle_salt),
      "pako1-item-wrap");
    const items = [];
    for (const header of env.items) {
      if (header.tombstone) { items.push({ ...header, label: null, payload: null }); continue; }
      const itemKey = await open(wrapKey, header.wrapped_item_key,
        { bundle_id: env.bundle_id, item_id: header.id });
      const body = unframe(await open(itemKey, header, itemAad(env, header)));
      items.push({ ...header, label: body.label, payload: body.payload });
    }
    return { core, items, bundleKey,
      adminPriv: core.admin_key ? unb64u(core.admin_key) : null };
  }

  // Reseal after mutation. Unknown items (headers we never decrypted
  // or do not understand) pass through byte-identical: callers keep
  // env.items entries they did not touch.
  async function reseal(env, opened, opts) {
    const now = (opts && opts.now) || Math.floor(Date.now() / 1000);
    env.updated_at = now;
    env.core_ciphertext = await sealCore(env, opened.bundleKey, opened.core, now);
    env.manifest = await manifestFor(env, opened.adminPriv, now);
    return env;
  }
  async function addItem(env, opened, item, now) {
    const header = await sealItem(env, opened.bundleKey, item,
      now || Math.floor(Date.now() / 1000));
    env.items = env.items.filter(i => i.id !== header.id).concat(header);
    return reseal(env, opened, { now: header.updated_at });
  }
  async function tombstoneItem(env, opened, itemId, now) {
    const at = now || Math.floor(Date.now() / 1000);
    env.items = env.items.map(i => i.id === itemId
      ? { id: i.id, app: i.app, type: i.type, version: i.version,
          export_policy: i.export_policy, tombstone: true, updated_at: at,
          wrapped_item_key: null, nonce: null, ciphertext: null } : i);
    return reseal(env, opened, { now: at });
  }

  // Consent-gated item release: app gets only its own item, only
  // with a live consent for that item/action.
  function releaseItem(opened, app, itemId, action, now) {
    const at = now || Math.floor(Date.now() / 1000);
    const item = opened.items.find(i => i.id === itemId);
    if (!item || item.tombstone) fail("revoked", "item gone");
    if (item.app !== app) fail("revoked", "item belongs to another app");
    const consent = (opened.core.consents || []).find(c =>
      c.app === app && c.item_id === itemId && c.action === action &&
      !c.revoked && (!c.until || c.until > at) &&
      (!c.scopes || c.scopes.includes(action)));
    if (!consent) fail("revoked", "no live consent for this item");
    return { id: item.id, app: item.app, type: item.type,
      version: item.version, label: item.label, payload: item.payload,
      consent_id: consent.id };
  }
  function grantConsent(core, spec, now) {
    const consent = { id: spec.id || newId("con"), app: spec.app,
      item_id: spec.item_id, action: spec.action,
      granted_by: spec.granted_by || "owner",
      granted_at: now || Math.floor(Date.now() / 1000),
      until: spec.until || 0, revoked: false };
    if (spec.ucan) consent.ucan = spec.ucan;
    if (spec.scopes) consent.scopes = spec.scopes.slice();
    if (spec.signer_id) consent.signer_id = spec.signer_id;
    if (spec.resource) consent.resource = spec.resource;
    core.consents = (core.consents || []).concat(consent);
    return consent;
  }
  function revokeConsent(core, consentId, now) {
    core.consents = (core.consents || []).map(c => c.id === consentId
      ? { ...c, revoked: true, revoked_at: now || Math.floor(Date.now() / 1000) } : c);
  }
  function revokeSigner(core, signerId, now, reason) {
    core.signers = (core.signers || []).map(s => s.id === signerId
      ? { ...s, revoked: true, revoked_at: now || Math.floor(Date.now() / 1000),
          ...(reason ? { reason } : {}) } : s);
  }

  // Recovery: new bundle key + new admin key, signers marked revoked,
  // items re-wrapped. Owner identity unchanged. Caller supplies fresh
  // unlock specs (new passkey PRF / password / recovery code).
  async function rotate(env, opened, unlockSpecs, now) {
    const at = now || Math.floor(Date.now() / 1000);
    const tombstoneIds = new Set(env.items.filter(i => i.tombstone).map(i => i.id));
    const liveItems = opened.items.filter(i => !i.tombstone && !tombstoneIds.has(i.id))
      .map(i => ({ id: i.id, app: i.app, type: i.type, version: i.version,
        export_policy: i.export_policy, label: i.label, payload: i.payload }));
    const tombstones = env.items.filter(i => i.tombstone);
    const core = { ...opened.core,
      signers: (opened.core.signers || []).map(s =>
        ({ ...s, revoked: true, revoked_at: at, reason: "recovery-rotate" })) };
    delete core.admin_key;
    const fresh = await create({ owner: env.owner, unlock: unlockSpecs,
      core, items: liveItems, bundle_id: env.bundle_id, now: at });
    fresh.created_at = env.created_at;
    const openedFresh = await unlock(fresh, unlockSpecs[0]);
    fresh.items = fresh.items.concat(tombstones);
    return reseal(fresh, openedFresh, { now: at });
  }

  // Merge two envelopes of the same bundle: newer item updated_at
  // wins, tombstone/revoked beats active when newer, unknown items
  // merge by id. Core comes from the newer manifest. Result must be
  // resealed by whoever holds the bundle key + admin key.
  function merge(a, b) {
    checkEnvelope(a); checkEnvelope(b);
    if (a.bundle_id !== b.bundle_id) fail("conflict", "different bundles");
    const newer = a.manifest.updated_at >= b.manifest.updated_at ? a : b;
    const byId = new Map();
    for (const env of [a, b]) for (const item of env.items) {
      const old = byId.get(item.id);
      if (!old || item.updated_at > old.updated_at ||
          (item.updated_at === old.updated_at && item.tombstone && !old.tombstone))
        byId.set(item.id, item);
    }
    return { ...newer, items: [...byId.values()],
      updated_at: Math.max(a.updated_at, b.updated_at) };
  }

  return { SUITE, PakoError, create, unlock, reseal, addItem,
    tombstoneItem, releaseItem, grantConsent, revokeConsent,
    revokeSigner, rotate, merge, verifyManifest, checkEnvelope,
    jcs, newId, b64u, unb64u };
});
