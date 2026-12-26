// Generic app-key release handoff for native apps.
//
// The app generates an ephemeral P-256 recipient keypair and a
// requestId, registers {app, item, label, purpose, requestId,
// publicKey, expires} here, and opens the returned approveUrl in
// the system browser. Hyperpass web (trusted origin, passkey
// there) shows consent, seals the chosen item's bytes to the
// recipient key (ECDH + HKDF salt=requestId, AES-GCM AAD=requestId,
// see app-key.js), and posts only ciphertext back. The app polls
// with a receipt secret and decrypts locally. No custody, no
// passkey, no TeamID/AASA in the app; the relay sees ciphertext
// and metadata (app/item/purpose/expiry/timing) only.
//
// Release only: a seal request would carry the app's payload
// through the relay in plaintext, so seal stays SDK-overlay only.
// The hyperpass namespace is forbidden: custody/backup items can
// never be released through a handoff.
export const HANDOFF_MAX_MS = 10 * 60 * 1000;

const clean = (v, max) => String(v || "")
  .replace(/[<>"']/g, "").trim().slice(0, max);

export function validateHandoffRequest(body, now = Date.now()) {
  if (!body || body.kind !== "release")
    return { error: "only release handoffs are supported" };
  if (typeof body.app !== "string" ||
      !/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(body.app) ||
      body.app.toLowerCase() === "hyperpass" ||
      typeof body.item !== "string" ||
      !/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(body.item) ||
      typeof body.requestId !== "string" ||
      !/^[A-Za-z0-9_-]{8,128}$/.test(body.requestId))
    return { error: "bad app, item, or requestId" };
  let pub;
  try {
    const s = String(body.publicKey || "")
      .replace(/-/g, "+").replace(/_/g, "/");
    pub = Uint8Array.from(atob(s + "=".repeat((4 - s.length % 4) % 4)),
      c => c.charCodeAt(0));
  } catch { pub = null; }
  if (!pub || pub.length !== 65 || pub[0] !== 0x04)
    return { error: "bad recipient key" };
  let expires = Number(body.expires);
  if (!Number.isFinite(expires) || expires <= 0)
    return { error: "bad expiry" };
  if (expires < 1e12) expires *= 1000;
  if (expires <= now) return { error: "request already expired" };
  expires = Math.min(expires, now + HANDOFF_MAX_MS);
  return { req: { kind: "release", app: body.app, item: body.item,
    label: clean(body.label, 128) || body.item,
    purpose: clean(body.purpose, 200),
    requestId: body.requestId,
    publicKey: String(body.publicKey), expires } };
}

export function validateHandoffResult(body) {
  if (!body || typeof body !== "object") return { error: "bad result" };
  if (body.error) {
    return ["cancelled", "expired"].includes(body.error)
      ? { status: body.error } : { error: "bad result error" };
  }
  const r = body.result || {};
  const b64u = v => typeof v === "string" &&
    /^[A-Za-z0-9_-]+$/.test(v) && v.length <= 120000;
  if (!b64u(r.publicKey) || !b64u(r.ciphertext))
    return { error: "bad result" };
  let pub;
  try {
    const s = r.publicKey.replace(/-/g, "+").replace(/_/g, "/");
    pub = Uint8Array.from(atob(s + "=".repeat((4 - s.length % 4) % 4)),
      c => c.charCodeAt(0));
  } catch { pub = null; }
  if (!pub || pub.length !== 65 || pub[0] !== 0x04)
    return { error: "bad result key" };
  return { status: "done",
    result: { publicKey: r.publicKey, ciphertext: r.ciphertext } };
}
