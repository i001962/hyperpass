// Publish intent signing for the site composer.
//
// ALIGNED with shipped slice 1 (Hyperpass scoped site-publish signer,
// live v2026.12.20-1918; canonicalIntent in site-delegation.js): the
// intent is exactly these five fields, nothing else:
//
//   { certId, ipns, cid, sequence, time }
//
// Canonical encoding: newline-joined lines, UTF-8, NO trailing
// newline. Exactly:
//
//   hyperpass-site-publish-intent-v1
//   certId=<certId>
//   ipns=<ipns>
//   cid=<cid>
//   sequence=<sequence>
//   time=<time>
//
// The composer signs those bytes with its own Ed25519 incrementor key
// (generated in the composer, stored as JWK in localStorage). The
// signature is base64url without padding. Hyperpass verifies the
// signature against the incrementor public key named in the delegation
// certificate before it signs the IPNS record with the site key, which
// never leaves the user's bundle.
//
// This encoding must stay byte-identical to slice 1's
// canonicalIntent(); test.mjs cross-checks a composer-signed intent
// against slice 1's verifyIntent when the sibling checkout is present.
// Everything else in the composer treats the intent as an opaque
// object plus an opaque signature string.

const enc = new TextEncoder();

// Pick exactly the contract fields, in case callers pass extras.
export function intentFields(intent) {
  const out = {
    certId: intent.certId,
    ipns: intent.ipns,
    cid: intent.cid,
    sequence: intent.sequence,
    time: intent.time,
  };
  if (intent.bindingHash) out.bindingHash = intent.bindingHash;
  return out;
}

// Byte-identical to slice 1 canonicalIntent() in site-delegation.js.
export function canonicalIntent(intent) {
  const lines = [
    "hyperpass-site-publish-intent-v1",
    "certId=" + intent.certId,
    "ipns=" + intent.ipns,
    "cid=" + intent.cid,
    "sequence=" + intent.sequence,
    "time=" + intent.time,
  ];
  if (intent.bindingHash) lines.push("binding=" + intent.bindingHash);
  return lines.join("\n");
}

export function intentBytes(intent) {
  return enc.encode(canonicalIntent(intent));
}

export function bytesToB64url(bytes) {
  let bin = "";
  for (let i = 0; i < bytes.length; i += 0x8000)
    bin += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function b64urlToBytes(s) {
  const b64 = String(s).replace(/-/g, "+").replace(/_/g, "/")
    .padEnd(Math.ceil(String(s).length / 4) * 4, "=");
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

// Sign the intent with the composer incrementor private key.
// Returns base64url (no padding) Ed25519 signature.
export async function signIntent(privateKey, intent) {
  const sig = await crypto.subtle.sign(
    { name: "Ed25519" }, privateKey, intentBytes(intent));
  return bytesToB64url(new Uint8Array(sig));
}

// Verify a base64url intent signature against a public CryptoKey.
// Used by tests; Hyperpass does the real check server-side/in-vault.
export async function verifyIntent(publicKey, intent, sigB64url) {
  try {
    return await crypto.subtle.verify(
      { name: "Ed25519" }, publicKey,
      b64urlToBytes(sigB64url), intentBytes(intent));
  } catch {
    return false;
  }
}
