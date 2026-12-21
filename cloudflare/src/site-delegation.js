// Scoped site-publish delegation. The site key stays in the bundle
// and in a sealed leaf on the Hyperpass origin; an app holds only an
// incrementor keypair plus this site-signed certificate. The cert
// alone cannot move the IPNS pointer: publishing needs an intent
// signed by the incrementor key, checked by the auth-origin oracle
// (which holds the sealed site-key leaf) and by the Worker (which
// holds revocation + the monotonic sequence guard).
//
// Encodings: incrementorPub, cert sig, intent sig, and revoke sig
// are base64url without padding. The IPNS record and croptop-push
// signature the oracle returns are standard base64, matching the
// existing X-Croptop-Record / X-Croptop-Sig headers.
// Times: cert issuedAt/expiresAt are ms since epoch; intent and
// revoke time are seconds since epoch (the croptop-push convention).

const enc = new TextEncoder();

export const SITE_PUBLISH_SCOPE = "site.publish";
export const MAX_DELEGATION_MS = 31 * 86400e3;
export const INTENT_FRESH_SEC = 600;

export function b64url(bytes) {
  let s = "";
  for (const b of new Uint8Array(bytes)) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
export function b64std(bytes) {
  let s = "";
  for (const b of new Uint8Array(bytes)) s += String.fromCharCode(b);
  return btoa(s);
}
// Accepts base64url or standard base64, padded or not. Returns null
// on anything else instead of throwing into callers' error paths.
export function unb64(value) {
  if (typeof value !== "string" || !/^[A-Za-z0-9+/_-]+={0,2}$/.test(value))
    return null;
  try {
    const raw = atob(value.replace(/-/g, "+").replace(/_/g, "/"));
    return Uint8Array.from(raw, c => c.charCodeAt(0));
  } catch { return null; }
}

// k51 name -> Ed25519 public key inside its identity multihash.
// Same decoding as cloudflare/src/site-record.js; duplicated here so
// this module stands alone in browser, Worker, and Node.
export function publicKeyFromIpnsName(name) {
  if (typeof name !== "string" || !/^k51[0-9a-z]+$/.test(name)) return null;
  let n = 0n;
  for (const c of name.slice(1))
    n = n * 36n + BigInt("0123456789abcdefghijklmnopqrstuvwxyz".indexOf(c));
  const bytes = [];
  while (n > 0n) { bytes.unshift(Number(n & 255n)); n >>= 8n; }
  if (bytes.length !== 40 || bytes[0] !== 1 || bytes[1] !== 0x72 ||
      bytes[2] !== 0 || bytes[3] !== 36 || bytes[4] !== 8 || bytes[5] !== 1 ||
      bytes[6] !== 0x12 || bytes[7] !== 32) return null;
  return new Uint8Array(bytes.slice(8));
}

export function shortIpns(name) {
  const s = String(name || "");
  return s.length > 18 ? s.slice(0, 10) + "…" + s.slice(-6) : s;
}

const cleanField = v => typeof v === "string" && v.length > 0 &&
  v.length <= 256 && !/[\n\r]/.test(v);

export function canonicalCert(cert) {
  return [
    "hyperpass-site-delegation-v1",
    "id=" + cert.id,
    "scope=" + cert.scope,
    "ipns=" + cert.ipns,
    "app=" + cert.app,
    "origin=" + cert.origin,
    "incrementorPub=" + cert.incrementorPub,
    "issuedAt=" + cert.issuedAt,
    "expiresAt=" + cert.expiresAt,
  ].join("\n");
}
export function canonicalIntent(intent) {
  const lines = [
    "hyperpass-site-publish-intent-v1",
    "certId=" + intent.certId,
    "ipns=" + intent.ipns,
    "cid=" + intent.cid,
    "sequence=" + intent.sequence,
    "time=" + intent.time,
  ];
  // Bound sites name the binding the oracle must co-sign for, so a
  // compromised app tab cannot swap bindings under a signed intent.
  if (intent.bindingHash) lines.push("binding=" + intent.bindingHash);
  return lines.join("\n");
}
export function canonicalRevoke(revoke) {
  return [
    "hyperpass-site-delegation-revoke-v1",
    "certId=" + revoke.certId,
    "ipns=" + revoke.ipns,
    "time=" + revoke.time,
  ].join("\n");
}
// The host push message crop.top verifies. Must stay byte-identical
// to site-starter.js hostPushMessage("crop.top", ...).
export function croptopPushMessage(ipns, cid, sequence, time) {
  return enc.encode(`croptop-push\ncrop.top\n${ipns}\n${cid}\n${sequence}\n${time}`);
}

export function certShapeError(cert) {
  if (!cert || typeof cert !== "object") return "missing delegation certificate";
  if (cert.v !== 1) return "unsupported delegation version";
  if (!cleanField(cert.id) || cert.id.length > 64) return "bad delegation id";
  if (cert.scope !== SITE_PUBLISH_SCOPE) return "delegation scope is not site.publish";
  if (!publicKeyFromIpnsName(cert.ipns)) return "bad site address in delegation";
  if (!cleanField(cert.app) || cert.app.length > 64) return "bad app in delegation";
  if (!cleanField(cert.origin) ||
      !/^https:\/\/[^\s/]+(:\d+)?$/.test(cert.origin) &&
      !/^http:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/.test(cert.origin))
    return "bad origin in delegation";
  const pub = unb64(cert.incrementorPub);
  if (!pub || pub.length !== 32) return "bad incrementor public key";
  if (!Number.isSafeInteger(cert.issuedAt) ||
      !Number.isSafeInteger(cert.expiresAt) ||
      cert.expiresAt <= cert.issuedAt)
    return "bad delegation times";
  if (cert.expiresAt - cert.issuedAt > MAX_DELEGATION_MS)
    return "delegation lasts too long";
  return null;
}

async function edVerify(publicKey, sigB64, message) {
  const sig = unb64(sigB64);
  if (!sig || sig.length !== 64 || !publicKey) return false;
  try {
    const key = await crypto.subtle.importKey("raw", publicKey,
      { name: "Ed25519" }, false, ["verify"]);
    return await crypto.subtle.verify({ name: "Ed25519" }, key, sig,
      typeof message === "string" ? enc.encode(message) : message);
  } catch { return false; }
}
async function edSign(privateKey, message) {
  const sig = await crypto.subtle.sign({ name: "Ed25519" }, privateKey,
    typeof message === "string" ? enc.encode(message) : message);
  return b64url(new Uint8Array(sig));
}

export const signCert = (privateKey, cert) => edSign(privateKey, canonicalCert(cert));
export const signIntent = (privateKey, intent) => edSign(privateKey, canonicalIntent(intent));
export const signRevoke = (privateKey, revoke) => edSign(privateKey, canonicalRevoke(revoke));

// Returns null when the cert is well-formed, unexpired, and signed
// by the site key inside its own k51 name; else a plain error.
export async function verifyCert(cert, sig, now = Date.now()) {
  const shape = certShapeError(cert);
  if (shape) return shape;
  if (cert.issuedAt > now + INTENT_FRESH_SEC * 1000)
    return "delegation is not valid yet";
  if (cert.expiresAt <= now) return "site publishing permission expired";
  const ok = await edVerify(publicKeyFromIpnsName(cert.ipns), sig, canonicalCert(cert));
  return ok ? null : "delegation signature does not match the site";
}

export async function verifyIntent(cert, intent, intentSig, now = Date.now()) {
  if (!intent || typeof intent !== "object") return "missing publish intent";
  if (intent.certId !== cert.id) return "publish intent is for a different delegation";
  if (intent.ipns !== cert.ipns) return "publish intent is for a different site";
  if (!/^(bafy|Qm)[a-zA-Z0-9]+$/.test(intent.cid || "")) return "bad site content id";
  if (!Number.isSafeInteger(intent.sequence) || intent.sequence < 1)
    return "bad publish sequence";
  if (intent.bindingHash !== undefined &&
      !/^[0-9a-f]{64}$/.test(intent.bindingHash))
    return "bad site binding in publish intent";
  if (!Number.isSafeInteger(intent.time) ||
      Math.abs(Math.floor(now / 1000) - intent.time) > INTENT_FRESH_SEC)
    return "publish intent is stale, try again";
  const ok = await edVerify(unb64(cert.incrementorPub), intentSig,
    canonicalIntent(intent));
  return ok ? null : "publish intent signature does not match";
}

// Full authorization check shared by the auth oracle and the Worker.
// app/origin are checked only when the caller knows them (the oracle
// does, from the proven host origin; the Worker trusts the cert).
export async function authorizeIntent({ cert, sig, intent, intentSig,
    app, origin, now = Date.now() }) {
  const certError = await verifyCert(cert, sig, now);
  if (certError) return certError;
  if (app !== undefined && cert.app !== app)
    return "delegation is for a different app";
  if (origin !== undefined && cert.origin !== origin)
    return "delegation is for a different site origin";
  return verifyIntent(cert, intent, intentSig, now);
}

export async function verifyRevoke(revoke, revokeSig, now = Date.now()) {
  if (!revoke || !cleanField(revoke.certId) || revoke.certId.length > 64)
    return "bad delegation id";
  if (!publicKeyFromIpnsName(revoke.ipns)) return "bad site address";
  if (!Number.isSafeInteger(revoke.time) ||
      Math.abs(Math.floor(now / 1000) - revoke.time) > INTENT_FRESH_SEC)
    return "revoke request is stale, try again";
  const ok = await edVerify(publicKeyFromIpnsName(revoke.ipns), revokeSig,
    canonicalRevoke(revoke));
  return ok ? null : "revoke signature does not match the site";
}

// Worker-side state per site address: registered delegations plus
// the highest reserved sequence. Pure transitions so the Durable
// Object and the tests run the exact same decisions. A valid cert
// that was never registered is accepted on first intent (the cert
// signature is the authority; registration is bookkeeping), but a
// revoked id stays revoked even if it was never registered, because
// revoke writes a tombstone.
export function emptyDelegationState() {
  return { delegations: {}, reservedSeq: 0 };
}
export function applyRegister(state, cert, sig) {
  const existing = state.delegations[cert.id];
  if (existing && existing.revoked)
    return { status: 409, error: "site publishing permission was revoked" };
  state.delegations[cert.id] = { cert, sig, revoked: false };
  return { status: 200, ok: true, delegationId: cert.id, ipns: cert.ipns,
    expiresAt: cert.expiresAt };
}
export function applyRevoke(state, certId) {
  const existing = state.delegations[certId] || {};
  state.delegations[certId] = { ...existing, revoked: true };
  return { status: 200, ok: true, delegationId: certId };
}
export function applyPublishIntent(state, cert, sig, intent) {
  const existing = state.delegations[cert.id];
  if (existing && existing.revoked)
    return { status: 403, error: "site publishing permission was revoked" };
  if (intent.sequence <= state.reservedSeq)
    return { status: 409,
      error: "publish sequence must increase, last reserved is " + state.reservedSeq,
      reservedSeq: state.reservedSeq };
  if (!existing) state.delegations[cert.id] = { cert, sig, revoked: false };
  state.reservedSeq = intent.sequence;
  return { status: 200, ok: true, sequence: intent.sequence };
}
