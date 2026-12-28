// Generic Pako app-key release/seal requests.
//
// Hyperpass knows only: account, app namespace, opaque item
// type/label, purpose text supplied by the app, recipient key,
// expiry. It does not know what the item means or what the app
// does with it. The app owns item meaning and payload format.
//
// SDK overlay fragment:
//   #app-key=<base64url JSON {v:1,kind:"release"|"seal"|"delegate"|"anchor"|"setup",
//     app,item,label,purpose,requestId,publicKey,expires,payload,sdkId}>
// "anchor" is a delegate grant for a caller-held delegate key:
// scopes+until plus targetPub/targetName + sequence; Hyperpass
// signs one anchor record with the sealed main item (app/item)
// pointing at the delegate name and releases the grant document
// (no seed) sealed to the recipient. "setup" mode "anchor" runs
// the FTUE sequence first. See docs/anchor-grant.md.
// "setup" is the FTUE sequence in one request: account first
// (profile name/picture, then passkey, register, backup reminder),
// then the app item (create+seal opaque bytes when none exists),
// then approve release (mode:"release", permanent copy) or scoped
// delegation (mode:"delegate", scopes+until). Optional payload is
// the opaque item bytes to seal when creating; absent, Hyperpass
// creates random opaque bytes. The app owns what the item means
// and everything after the result (its own setup, posts, theme).
// Release seals the opaque item bytes to the recipient:
// ephemeral ECDH P-256, HKDF-SHA256 salt=requestId
// info="hyperpass-release-app-key-v1", AES-256-GCM nonce
// prepended, AAD=requestId. Result returns by postMessage to
// the SDK: {publicKey, ciphertext} base64url.

export function b64urlEncode(bytes) {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_")
    .replace(/=+$/, "");
}

export function b64urlDecode(text) {
  const s = String(text || "").replace(/-/g, "+").replace(/_/g, "/");
  const padded = s + "=".repeat((4 - s.length % 4) % 4);
  const bin = atob(padded);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

const clean = (v, max) => String(v || "")
  .replace(/[<>"']/g, "").trim().slice(0, max);

// Acting-for roles for scoped grants. `self` is act-for-me:
// author and sponsor are the approving account. `agent` is
// act-as-agent: the author identity owns the work, a human
// sponsor authorizes it, and the operator/runtime acts. Names
// and FIDs here are request claims until auth resolves them
// against the unlocked account (see docs/acting-for.md).
export function normalizeActingFor(value) {
  if (value === undefined || value === null) return null;
  if (typeof value !== "object" || Array.isArray(value)) return false;
  const mode = value.mode === undefined ? "self" : value.mode;
  if (!["self", "agent"].includes(mode)) return false;
  const party = v => {
    if (v === undefined || v === null) return null;
    if (typeof v !== "object" || Array.isArray(v)) return false;
    const fid = v.fid === undefined || v.fid === null || v.fid === ""
      ? null : String(v.fid);
    if (fid && !/^\d{1,19}$/.test(fid)) return false;
    const name = clean(v.name || v.displayName, 80) || null;
    return fid || name ? { fid, name } : null;
  };
  const author = party(value.author), sponsor = party(value.sponsor);
  if (author === false || sponsor === false) return false;
  const operatorLabel = clean(
    value.operator && (value.operator.label || value.operator.name), 80) ||
    null;
  if (mode === "agent" && !author) return false;
  return { mode, author, sponsor,
    operator: operatorLabel ? { label: operatorLabel } : null };
}

export function normalizeInitiation(value) {
  if (value === undefined || value === null) return null;
  if (typeof value !== "object" || Array.isArray(value)) return false;
  const initiatedBy = value.initiatedBy;
  if (!["agent", "human"].includes(initiatedBy)) return false;
  const inviteId = value.inviteId == null ? null
    : String(value.inviteId);
  const inviteDigest = value.inviteDigest == null ? null
    : String(value.inviteDigest).toLowerCase();
  const requestDigest = String(value.requestDigest || "")
    .toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(requestDigest)) return false;
  if (initiatedBy === "human") {
    if (!/^[A-Za-z0-9_-]{8,128}$/.test(inviteId || "") ||
        !/^[0-9a-f]{64}$/.test(inviteDigest || "")) return false;
  } else if (inviteId !== null || inviteDigest !== null) return false;
  return { initiatedBy, inviteId, inviteDigest, requestDigest };
}

export function normalizeInviteContext(value) {
  if (value === undefined || value === null) return null;
  if (typeof value !== "object" || Array.isArray(value) ||
      (value.destination != null &&
        (typeof value.destination !== "object" ||
         Array.isArray(value.destination)))) return false;
  const out = {
    label: clean(value.label || value.title, 128) || null,
    detail: clean(value.detail || value.summary, 280) || null,
    destination: value.destination ? {
      label: clean(value.destination.label ||
        value.destination.name, 128) || null,
      id: clean(value.destination.id, 128) || null,
    } : null,
  };
  if (out.destination && !out.destination.label &&
      !out.destination.id) out.destination = null;
  return out.label || out.detail || out.destination ? out : null;
}

export function parseAppKeyFragment(hash) {
  if (!hash || !hash.startsWith("#app-key=")) return { error: "none" };
  let j;
  try {
    j = JSON.parse(new TextDecoder().decode(
      b64urlDecode(hash.slice("#app-key=".length))));
  } catch (e) {
    return { error: "This app-key request is damaged. Try again." };
  }
  if (!j || j.v !== 1 || !["release", "seal", "delegate", "anchor",
      "anchor-renew", "setup"].includes(j.kind) ||
      typeof j.app !== "string" ||
      !/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(j.app) ||
      typeof j.item !== "string" ||
      !/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(j.item) ||
      typeof j.requestId !== "string" ||
      !/^[A-Za-z0-9_-]{8,128}$/.test(j.requestId) ||
      typeof j.sdkId !== "string" || !j.sdkId)
    return { error: "This app-key request is not recognized. Try again." };
  let expires = Number(j.expires);
  if (!Number.isFinite(expires) || expires <= 0)
    return { error: "This app-key request has no expiry. Try again." };
  if (expires < 1e12) expires *= 1000;
  const req = { kind: j.kind, app: j.app, item: j.item,
    label: clean(j.label, 128) || j.item,
    sourceLabel: clean(j.sourceLabel, 80),
    purpose: clean(j.purpose, 200),
    displayName: clean(j.displayName, 32),
    requestId: j.requestId, expires, sdkId: j.sdkId };
  const actingFor = normalizeActingFor(j.actingFor);
  if (actingFor === false)
    return { error: "This request has bad author details. Try again." };
  if (actingFor) req.actingFor = actingFor;
  const initiation = normalizeInitiation(j.initiation);
  if (initiation === false)
    return { error: "This request has bad initiation details. Try again." };
  if (initiation) req.initiation = initiation;
  const context = normalizeInviteContext(j.context);
  if (context === false)
    return { error: "This request has bad context details. Try again." };
  if (context) req.context = context;
  if (j.kind === "setup") {
    req.mode = j.mode === undefined ? "release" : j.mode;
    if (!["release", "delegate", "anchor", "anchor-renew"].includes(req.mode))
      return { error: "This setup request has a bad mode. Try again." };
  }
  if (j.kind === "release" || j.kind === "delegate" ||
      (j.kind === "anchor" || j.kind === "anchor-renew") || j.kind === "setup") {
    let pub;
    try { pub = b64urlDecode(j.publicKey); } catch (e) { pub = null; }
    if (!pub || pub.length !== 65 || pub[0] !== 0x04)
      return { error: "This app-key request has a bad recipient key. Try again." };
    req.publicKey = pub;
    if (j.kind === "delegate" || (j.kind === "anchor" || j.kind === "anchor-renew") ||
        (j.kind === "setup" &&
          (req.mode === "delegate" || (req.mode === "anchor" || req.mode === "anchor-renew")))) {
      if (!Array.isArray(j.scopes) || !j.scopes.length ||
          j.scopes.length > 16 ||
          j.scopes.some(x => typeof x !== "string" || !x ||
            x.length > 64 || /[<>"']/.test(x)))
        return { error: "This delegation request has no scopes. Try again." };
      let until = Number(j.until);
      if (!Number.isFinite(until) || until <= 0)
        return { error: "This delegation request has no expiry. Try again." };
      if (until < 1e12) until *= 1000;
      if (until <= Date.now() || until > Date.now() + 30 * 86400000)
        return { error: "This delegation expiry is out of range. Try again." };
      req.scopes = j.scopes.slice();
      req.until = Math.floor(until / 1000);
    }
    if ((j.kind === "anchor" || j.kind === "anchor-renew") ||
        (j.kind === "setup" && (req.mode === "anchor" || req.mode === "anchor-renew"))) {
      let tPub = null;
      if (j.targetPub !== undefined) {
        try { tPub = b64urlDecode(j.targetPub); } catch (e) {}
        if (!tPub || tPub.length !== 32)
          return { error: "This anchor request has a bad delegate key. Try again." };
        req.targetPub = tPub;
      }
      if (j.targetName !== undefined) {
        if (typeof j.targetName !== "string" ||
            !/^k51[0-9a-z]{20,100}$/.test(j.targetName))
          return { error: "This anchor request has a bad delegate name. Try again." };
        req.targetName = j.targetName;
      }
      if (!req.targetPub && !req.targetName)
        return { error: "This anchor request names no delegate key. Try again." };
      const sequence = Number(j.sequence);
      if (!Number.isSafeInteger(sequence) || sequence < 1)
        return { error: "This anchor request has no sequence. Try again." };
      req.sequence = sequence;
    }
    if (j.kind === "setup" && j.payload !== undefined) {
      if (typeof j.payload !== "string" || !j.payload ||
          j.payload.length > 90000)
        return { error: "This setup payload is damaged. Try again." };
      try { req.payloadBytes = b64urlDecode(j.payload); }
      catch (e) { return { error: "This setup payload is damaged. Try again." }; }
      if (!req.payloadBytes.length || req.payloadBytes.length > 65536)
        return { error: "This setup payload is too large. Try again." };
    }
  } else {
    if (typeof j.payload !== "string" || !j.payload ||
        j.payload.length > 90000)
      return { error: "This app-key request has no payload to seal. Try again." };
    try { req.payloadBytes = b64urlDecode(j.payload); }
    catch (e) { return { error: "This app-key payload is damaged. Try again." }; }
    if (!req.payloadBytes.length || req.payloadBytes.length > 65536)
      return { error: "This app-key payload is too large. Try again." };
  }
  const scoped = j.kind === "delegate" || j.kind === "anchor" ||
    j.kind === "anchor-renew" || (j.kind === "setup" &&
      ["delegate", "anchor", "anchor-renew"].includes(req.mode));
  if (req.actingFor && !scoped)
    return { error: "Author details need a scoped permission request." };
  if (req.initiation && (!scoped || !req.actingFor ||
      req.actingFor.mode !== "agent"))
    return { error: "Initiation details need an agent permission request." };
  return { req };
}

export function appKeyExpired(req, now = Date.now()) {
  return !req || now > req.expires;
}

// Seal opaque item bytes to the recipient key. Returns the exact
// result object: {publicKey, ciphertext}, both base64url,
// ciphertext is nonce || AES-256-GCM ciphertext+tag.
export async function sealReleasePayload(req, bytes) {
  const subtle = globalThis.crypto.subtle;
  const peer = await subtle.importKey("raw", req.publicKey,
    { name: "ECDH", namedCurve: "P-256" }, false, []);
  const eph = await subtle.generateKey(
    { name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
  const shared = await subtle.deriveBits(
    { name: "ECDH", public: peer }, eph.privateKey, 256);
  const hkdf = await subtle.importKey("raw", shared, "HKDF", false,
    ["deriveKey"]);
  const key = await subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256",
      salt: new TextEncoder().encode(req.requestId),
      info: new TextEncoder().encode("hyperpass-release-app-key-v1") },
    hkdf, { name: "AES-GCM", length: 256 }, false, ["encrypt"]);
  const nonce = globalThis.crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await subtle.encrypt(
    { name: "AES-GCM", iv: nonce,
      additionalData: new TextEncoder().encode(req.requestId) },
    key, bytes));
  const sealed = new Uint8Array(nonce.length + ct.length);
  sealed.set(nonce); sealed.set(ct, nonce.length);
  const rawPub = new Uint8Array(
    await subtle.exportKey("raw", eph.publicKey));
  return { publicKey: b64urlEncode(rawPub),
    ciphertext: b64urlEncode(sealed) };
}
