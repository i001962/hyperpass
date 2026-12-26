// Sealed site-key handoff to a local app (Croptop adopt).
//
// The requesting app on this computer opens Hyperpass with
//   #adopt=<base64url JSON {v:1,id,publicKey,callback,expires}>
// publicKey is its raw P-256 ECDH public key. After the user
// unlocks their encrypted backup and explicitly approves, the site
// key is sealed to that key (ephemeral ECDH P-256, HKDF-SHA256
// salt=id info="croptop-adopt-v1", AES-256-GCM, nonce prepended,
// AAD=id) and POSTed to the callback, which must be loopback.
// Nothing here runs before that explicit approval.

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

const LOOPBACK = new Set(["127.0.0.1", "localhost", "[::1]", "::1"]);

// Parse and validate an #adopt= fragment. Returns { req } or
// { error } with a plain reason; never throws on bad input.
export function parseAdoptFragment(hash) {
  if (!hash || !hash.startsWith("#adopt=")) return { error: "none" };
  let j;
  try {
    j = JSON.parse(new TextDecoder().decode(
      b64urlDecode(hash.slice("#adopt=".length))));
  } catch (e) {
    return { error: "This adopt link is damaged. Start Adopt again in Croptop." };
  }
  if (!j || j.v !== 1 || typeof j.id !== "string" ||
      !/^[A-Za-z0-9_-]{8,128}$/.test(j.id))
    return { error: "This adopt link is not recognized. Start Adopt again in Croptop." };
  let pub;
  try { pub = b64urlDecode(j.publicKey); } catch (e) { pub = null; }
  if (!pub || pub.length !== 65 || pub[0] !== 0x04)
    return { error: "This adopt link has a bad key. Start Adopt again in Croptop." };
  let cb;
  try { cb = new URL(j.callback); } catch (e) { cb = null; }
  if (!cb || cb.protocol !== "http:" || !LOOPBACK.has(cb.hostname) ||
      cb.pathname !== "/v0/croptop/adopt/handoff/" + j.id + "/complete")
    return { error: "This adopt link does not point back to Croptop on this computer, so nothing was sent." };
  // expires may be epoch seconds or milliseconds.
  let expires = Number(j.expires);
  if (!Number.isFinite(expires) || expires <= 0)
    return { error: "This adopt link has no expiry. Start Adopt again in Croptop." };
  if (expires < 1e12) expires *= 1000;
  return { req: { id: j.id, publicKey: pub, callback: cb.href, expires } };
}

export function adoptExpired(req, now = Date.now()) {
  return !req || now > req.expires;
}

// Seal {name, pem} to the requester's key. Returns the exact JSON
// body to POST: {publicKey, ciphertext}, both base64url, ciphertext
// is nonce || AES-256-GCM ciphertext+tag.
export async function sealAdoptPayload(req, payload) {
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
      salt: new TextEncoder().encode(req.id),
      info: new TextEncoder().encode("croptop-adopt-v1") },
    hkdf, { name: "AES-GCM", length: 256 }, false, ["encrypt"]);
  const nonce = globalThis.crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await subtle.encrypt(
    { name: "AES-GCM", iv: nonce,
      additionalData: new TextEncoder().encode(req.id) },
    key, new TextEncoder().encode(JSON.stringify(payload))));
  const sealed = new Uint8Array(nonce.length + ct.length);
  sealed.set(nonce); sealed.set(ct, nonce.length);
  const rawPub = new Uint8Array(
    await subtle.exportKey("raw", eph.publicKey));
  return { publicKey: b64urlEncode(rawPub),
    ciphertext: b64urlEncode(sealed) };
}
