// Pairing ECDH public keys travel as raw uncompressed P-256 points
// (65 bytes, 0x04 prefix). The client encodes them base64url without
// padding (auth-crypto.js A.b64), which is 87 chars and routinely
// contains '-' and '_'. Accept that exact shape, plus the standard
// base64 padded spelling, and prove the point is on the curve by
// importing it. The old standard-alphabet-only regex rejected most
// real keys with a 400 at request/claim time.
const PAIRING_PUB_RE =
  /^(?:[A-Za-z0-9_-]{87}|[A-Za-z0-9+/]{87}=)$/;

export async function validPairingPub(value) {
  const s = String(value || "");
  if (!PAIRING_PUB_RE.test(s)) return false;
  let bytes;
  try {
    const std = s.replace(/-/g, "+").replace(/_/g, "/");
    const padded = std + "=".repeat((4 - (std.length % 4)) % 4);
    bytes = Uint8Array.from(atob(padded), (c) => c.charCodeAt(0));
  } catch {
    return false;
  }
  if (bytes.length !== 65 || bytes[0] !== 0x04) return false;
  try {
    await crypto.subtle.importKey(
      "raw", bytes, { name: "ECDH", namedCurve: "P-256" }, false, []);
    return true;
  } catch {
    return false;
  }
}
