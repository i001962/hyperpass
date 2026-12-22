// Bound-site publishing: a site published from Croptop carries an
// ML-DSA-65 co-signer binding (.well-known/croptop/binding.cbor) and
// the host is bound to it. A push then needs both signatures, not
// just the Ed25519 site key:
//
//   tuple   = "croptop-push\ncrop.top\n<ipns>\n<cid>\n<seq>\n<time>"
//   payload = "croptop-site-auth-v1\0" || sha256(binding) || tuple
//   X-Croptop-Sig       = Ed25519_sign(payload)
//   X-Croptop-Sig-MLDSA = ML-DSA-65_sign(
//                           "croptop-site-push-v1\0" || payload,
//                           context "croptop-site-push-v1")
//   X-Croptop-Binding   = base64(binding.cbor), and the pushed
//                         folder must carry the same binding file.
//
// Verified live against a bound throwaway site on crop.top
// (2026-12-20): Ed-only pushes 403 "bad signature" even with the
// binding file preserved; the format above returns 200. The IPNS
// record is co-signed the same way (see signBoundRecord).
//
// The ML-DSA secret for a Croptop-bound site lives in Croptop's full
// site key backup (three PEM blocks: Ed25519 PRIVATE KEY, ML-DSA-65
// PRIVATE KEY, CROPTOP BINDING). Hyperpass's own site-key export is
// Ed25519 only, so a site adopted into Croptop and published there
// cannot be published from here until that full backup is imported.
// The ml_dsa65 implementation is injected (vendored ml-dsa65.js in
// the browser, @noble/post-quantum in tests).

const enc = new TextEncoder();
const dec = new TextDecoder();

export const BINDING_PATH = ".well-known/croptop/binding.cbor";

const concat = parts => {
  const out = new Uint8Array(parts.reduce((a, p) => a + p.length, 0));
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
};

export async function sha256(bytes) {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
}
export const bytesToHex = bytes =>
  [...bytes].map(b => b.toString(16).padStart(2, "0")).join("");

// --- minimal CBOR decode for the binding maps -----------------------
function decodeCbor(bytes) {
  let i = 0;
  const read = n => {
    if (i + n > bytes.length) throw new Error("truncated binding");
    const r = bytes.subarray(i, i + n); i += n; return r;
  };
  const head = () => {
    const x = read(1)[0], major = x >> 5, ai = x & 31;
    if (ai < 24) return [major, ai];
    const widths = { 24: 1, 25: 2, 26: 4, 27: 8 };
    if (!(ai in widths)) throw new Error("unsupported binding encoding");
    return [major, Number(BigInt("0x" + [...read(widths[ai])]
      .map(b => b.toString(16).padStart(2, "0")).join("")))];
  };
  const value = () => {
    const [major, n] = head();
    if (major === 0) return n;
    if (major === 2) return read(n).slice();
    if (major === 3) return dec.decode(read(n));
    if (major === 5) {
      const out = {};
      for (let j = 0; j < n; j++) out[value()] = value();
      return out;
    }
    throw new Error("unsupported binding encoding");
  };
  const out = value();
  if (i !== bytes.length) throw new Error("trailing bytes in binding");
  return out;
}

// Parse binding.cbor. Returns the Ed25519 title public key, the
// ML-DSA-65 public key, sequence, and the raw payload/signature
// pieces verification needs. Throws plain errors on bad shapes.
export function parseBinding(binding) {
  const outer = decodeCbor(new Uint8Array(binding));
  const payload = outer[1], edSignature = outer[2],
    mlDsaSignature = outer[3], previousSignature = outer[4];
  if (!payload || edSignature?.length !== 64 ||
      mlDsaSignature?.length !== 3309)
    throw new Error("that binding file is not complete");
  const inner = decodeCbor(payload);
  const title = inner[2];
  if (inner[1] !== 1 || inner[3] !== "ML-DSA-65" ||
      title?.length !== 40 || inner[4]?.length !== 1952 ||
      !(inner[6] > 0))
    throw new Error("that binding file is not a site binding");
  return {
    payload, edSignature, mlDsaSignature, previousSignature,
    edPublicKey: title.subarray(8).slice(),
    mlDsaPublicKey: inner[4],
    created: inner[5], sequence: inner[6],
  };
}

export function bindingTranscript(payload) {
  return concat([enc.encode("croptop-site-binding-v1"), new Uint8Array([0]),
    payload]);
}

// Both binding signatures must verify before we trust an imported
// ML-DSA seed or sign for a bound site.
export async function verifyBinding(binding, mlDsa65) {
  const b = parseBinding(binding);
  const transcript = bindingTranscript(b.payload);
  const edKey = await crypto.subtle.importKey(
    "raw", b.edPublicKey, { name: "Ed25519" }, false, ["verify"]);
  const edOk = await crypto.subtle.verify(
    { name: "Ed25519" }, edKey, b.edSignature, transcript);
  const mlOk = mlDsa65.verify(b.mlDsaSignature, transcript,
    b.mlDsaPublicKey,
    { context: enc.encode("croptop-site-binding-v1") });
  return edOk && mlOk ? b : null;
}

// --- full site key backup (Croptop key export) ----------------------
// Three PEM blocks in order: Ed25519 PKCS8, ML-DSA-65 PKCS8 (seed is
// the trailing 32 bytes), CROPTOP BINDING. Returns seeds + binding;
// caller wipes seeds and never prints them.
export function parseFullSiteKeyBackup(text) {
  const blocks = [...String(text).matchAll(
    /-----BEGIN ([A-Z0-9 ]+)-----([A-Za-z0-9+/=\s]+)-----END \1-----/g)]
    .map(m => ({ label: m[1].trim(),
      der: Uint8Array.from(atob(m[2].replace(/\s/g, "")),
        c => c.charCodeAt(0)) }));
  const keys = blocks.filter(b => b.label === "PRIVATE KEY");
  const binding = blocks.find(b => b.label === "CROPTOP BINDING");
  if (keys.length < 2 || !binding)
    throw new Error("That is not a full site key backup. In Croptop, " +
      "export both site keys, then choose that .pem file or paste the whole text, all three blocks.");
  const ed = keys.find(k => k.der.length === 48);
  const ml = keys.find(k => k.der.length === 54);
  if (!ed || !ml)
    throw new Error("That backup does not hold both site keys. Export both site keys from Croptop again.");
  return {
    edSeed: ed.der.subarray(ed.der.length - 32).slice(),
    mlDsaSeed: ml.der.subarray(ml.der.length - 32).slice(),
    binding: binding.der,
  };
}

// --- bound push signatures ------------------------------------------
export async function authorizationPayload(binding, message) {
  return concat([enc.encode("croptop-site-auth-v1"), new Uint8Array([0]),
    await sha256(binding), message]);
}

// Sign a bound host push. siteKey is the Ed25519 site key object
// ({privateKey}); mlDsaSecretKey from ml_dsa65.keygen(seed).
export async function signBoundPush(
  { siteKey, mlDsa65, mlDsaSecretKey, binding, ipns, cid, sequence, time }) {
  const tuple = enc.encode(
    `croptop-push\ncrop.top\n${ipns}\n${cid}\n${sequence}\n${time}`);
  const payload = await authorizationPayload(binding, tuple);
  const edSig = new Uint8Array(await crypto.subtle.sign(
    { name: "Ed25519" }, siteKey.privateKey, payload));
  const mlSig = mlDsa65.sign(
    concat([enc.encode("croptop-site-push-v1"), new Uint8Array([0]),
      payload]),
    mlDsaSecretKey, { context: enc.encode("croptop-site-push-v1") });
  if (mlSig.length !== 3309)
    throw new Error("ML-DSA-65 signature must be 3309 bytes");
  return { edSig, mlSig };
}

// --- co-signed IPNS record ------------------------------------------
// Record data gains "_ipnsMLDSA65v1": <3309-byte signature> as a
// sixth CBOR entry; the ML-DSA signature covers
// "ipns-ml-dsa-65-v1\0" || nameBytes || "ipns-signature:" || data5,
// where data5 is the plain five-entry record data and nameBytes is
// the base36-decoded IPNS name. Envelope is protobuf fields 8+9
// only. Verified accepted by the bound host (2026-12-20).
function cborHead(major, n) {
  n = BigInt(n);
  if (n < 24n) return [(major << 5) | Number(n)];
  if (n < 256n) return [(major << 5) | 24, Number(n)];
  if (n < 65536n) return [(major << 5) | 25, Number(n >> 8n), Number(n & 255n)];
  if (n < 4294967296n)
    return [(major << 5) | 26, ...[24, 16, 8, 0].map(s => Number((n >> BigInt(s)) & 255n))];
  return [(major << 5) | 27,
    ...[56, 48, 40, 32, 24, 16, 8, 0].map(s => Number((n >> BigInt(s)) & 255n))];
}
const cborBytes = b => [...cborHead(2, b.length), ...b];
const cborText = s => { const b = enc.encode(s); return [...cborHead(3, b.length), ...b]; };
const cborUint = n => cborHead(0, n);

export function ipnsNameBytes(ipns) {
  const alphabet = "0123456789abcdefghijklmnopqrstuvwxyz";
  let n = 0n;
  for (const c of String(ipns).slice(1)) {
    const v = alphabet.indexOf(c);
    if (v < 0) throw new Error("bad site address");
    n = n * 36n + BigInt(v);
  }
  let hex = n.toString(16);
  if (hex.length % 2) hex = "0" + hex;
  return Uint8Array.from(hex.match(/../g), h => parseInt(h, 16));
}

export async function signBoundRecord(
  { siteKey, mlDsa65, mlDsaSecretKey, ipns, cid, sequence, validity }) {
  const core = [
    ...cborText("TTL"), ...cborUint(60_000_000_000),
    ...cborText("Value"), ...cborBytes(enc.encode("/ipfs/" + cid)),
    ...cborText("Sequence"), ...cborUint(sequence),
    ...cborText("Validity"), ...cborBytes(enc.encode(validity)),
  ];
  const tail = [...cborText("ValidityType"), ...cborUint(0)];
  const data5 = new Uint8Array([...cborHead(5, 5), ...core, ...tail]);
  const mlMsg = concat([
    enc.encode("ipns-ml-dsa-65-v1"), new Uint8Array([0]),
    ipnsNameBytes(ipns), enc.encode("ipns-signature:"), data5]);
  const mlSig = mlDsa65.sign(mlMsg, mlDsaSecretKey,
    { context: enc.encode("ipns-ml-dsa-65-v1") });
  if (mlSig.length !== 3309)
    throw new Error("ML-DSA-65 signature must be 3309 bytes");
  const data = new Uint8Array([...cborHead(5, 6), ...core, ...tail,
    ...cborText("_ipnsMLDSA65v1"), ...cborBytes(mlSig)]);
  const edSig = new Uint8Array(await crypto.subtle.sign(
    { name: "Ed25519" }, siteKey.privateKey,
    concat([enc.encode("ipns-signature:"), data])));
  const field = (num, bytes) =>
    [...varint((num << 3) | 2), ...varint(bytes.length), ...bytes];
  return new Uint8Array([...field(8, edSig), ...field(9, data)]);
}
function varint(n) {
  n = BigInt(n); const out = [];
  while (n >= 128n) { out.push(Number(n & 127n) | 128); n >>= 7n; }
  out.push(Number(n)); return out;
}
