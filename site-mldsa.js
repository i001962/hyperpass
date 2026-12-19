// Experimental ML-DSA-65 site branch. See docs/site-key-derivation.md.
// Branch C of one seed: custody owns the FID, Ed25519 owns the IPNS
// title, ML-DSA-65 is the post-quantum co-signer bound to that title.
//
// No ML-DSA implementation is bundled here. Callers inject a FIPS 204
// implementation with the noble post-quantum shape:
//   keygen(seed32) -> { secretKey, publicKey }
//   sign(msg, secretKey, { context, extraEntropy }) -> signature
//   verify(signature, msg, publicKey, { context }) -> boolean
// Key generation from a 32-byte seed is standardised, so any conforming
// implementation derives the same public key from the same entropy.

const enc = new TextEncoder();

export const SITE_MLDSA_LABEL = (index = 0) => `hyperpass/site/mldsa/v1/${index}`;

// Wire domain for the site binding transcript. This string is part of
// the signed bytes in the binding format already in use by site hosts;
// changing it changes every signature.
export const SITE_BINDING_DOMAIN = 'croptop-site-binding-v1';

function checkIndex(index) {
  if (!Number.isSafeInteger(index) || index < 0)
    throw new Error('index must be a non-negative integer');
}

export async function deriveMlDsaSeed(entropy, index = 0) {
  checkIndex(index);
  const base = await crypto.subtle.importKey('raw', entropy, 'HKDF', false, ['deriveBits']);
  return new Uint8Array(await crypto.subtle.deriveBits(
    { name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(0),
      info: enc.encode(SITE_MLDSA_LABEL(index)) },
    base, 256));
}

// Returns the ML-DSA-65 keypair for index. The seed is wiped here;
// the caller owns secretKey and should wipe it when done.
export async function deriveSiteMlDsaKey(entropy, index = 0, mlDsa65) {
  if (!mlDsa65 || typeof mlDsa65.keygen !== 'function')
    throw new Error('an ML-DSA-65 implementation is required');
  const seed = await deriveMlDsaSeed(entropy, index);
  try {
    const { secretKey, publicKey } = mlDsa65.keygen(seed);
    if (publicKey.length !== 1952) throw new Error('ML-DSA-65 public key must be 1952 bytes');
    return { secretKey, publicKey, index };
  } finally {
    seed.fill(0);
  }
}

// Minimal CBOR for the binding maps: unsigned int keys, byte strings,
// one text string. Encoding is canonical for these shapes.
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
const cborUint = n => cborHead(0, n);
const cborBytes = b => [...cborHead(2, b.length), ...b];
const cborText = s => { const b = enc.encode(s); return [...cborHead(3, b.length), ...b]; };
const cborIntMap = entries => new Uint8Array([
  ...cborHead(5, entries.length),
  ...entries.flatMap(([k, v]) => [...cborUint(k), ...v]),
]);

function decodeCbor(bytes) {
  let i = 0;
  const read = n => {
    if (i + n > bytes.length) throw new Error('truncated CBOR');
    const r = bytes.subarray(i, i + n); i += n; return r;
  };
  const head = () => {
    const x = read(1)[0], major = x >> 5, ai = x & 31;
    if (ai < 24) return [major, ai];
    const widths = { 24: 1, 25: 2, 26: 4, 27: 8 };
    if (!(ai in widths)) throw new Error('unsupported CBOR additional info');
    return [major, Number(BigInt('0x' + [...read(widths[ai])]
      .map(b => b.toString(16).padStart(2, '0')).join('')))];
  };
  const value = () => {
    const [major, n] = head();
    if (major === 0) return n;
    if (major === 2) return read(n);
    if (major === 3) return new TextDecoder().decode(read(n));
    if (major === 5) {
      const out = {};
      for (let j = 0; j < n; j++) out[value()] = value();
      return out;
    }
    throw new Error('unsupported CBOR major type ' + major);
  };
  const out = value();
  if (i !== bytes.length) throw new Error('trailing CBOR bytes');
  return out;
}

// Binding payload: version, Ed25519 title as libp2p-key CID bytes,
// algorithm, ML-DSA-65 public key, creation time, sequence.
export function siteBindingPayload({ edPublicKey, mlDsaPublicKey, created, sequence }) {
  if (edPublicKey.length !== 32) throw new Error('Ed25519 public key must be 32 bytes');
  if (mlDsaPublicKey.length !== 1952) throw new Error('ML-DSA-65 public key must be 1952 bytes');
  if (!Number.isSafeInteger(created) || created <= 0)
    throw new Error('created must be a positive unix timestamp');
  if (!Number.isSafeInteger(sequence) || sequence <= 0)
    throw new Error('sequence must be a positive integer');
  const title = new Uint8Array([0x01, 0x72, 0x00, 0x24, 0x08, 0x01, 0x12, 0x20, ...edPublicKey]);
  return cborIntMap([
    [1, cborUint(1)],
    [2, cborBytes(title)],
    [3, cborText('ML-DSA-65')],
    [4, cborBytes(mlDsaPublicKey)],
    [5, cborUint(created)],
    [6, cborUint(sequence)],
  ]);
}

export function siteBindingTranscript(payload) {
  return new Uint8Array([...enc.encode(SITE_BINDING_DOMAIN), 0, ...payload]);
}

// Both keys sign the same transcript. Deterministic ML-DSA signing
// (extraEntropy false) makes the binding byte-reproducible from the
// entropy alone, which is what the test vectors pin. Hedged signing
// produces different bytes that verify the same way.
// Rotating the ML-DSA key: sequence increments and the previous
// ML-DSA key co-signs the new payload in outer key 4, so a host that
// trusted the old key can follow the rotation. Sequence 1 has no
// previous signature; sequence above 1 requires one.
export async function createSiteBinding(
  { siteKey, mlDsaKey, mlDsa65, created, sequence, previousMlDsaKey }) {
  const payload = siteBindingPayload({
    edPublicKey: siteKey.publicKey,
    mlDsaPublicKey: mlDsaKey.publicKey,
    created, sequence,
  });
  const transcript = siteBindingTranscript(payload);
  const edSignature = new Uint8Array(
    await crypto.subtle.sign({ name: 'Ed25519' }, siteKey.privateKey, transcript));
  const mlDsaSignature = mlDsa65.sign(transcript, mlDsaKey.secretKey,
    { context: enc.encode(SITE_BINDING_DOMAIN), extraEntropy: false });
  if (mlDsaSignature.length !== 3309)
    throw new Error('ML-DSA-65 signature must be 3309 bytes');
  if (sequence > 1 && !previousMlDsaKey)
    throw new Error('binding sequence above 1 requires the previous ML-DSA key');
  if (sequence === 1 && previousMlDsaKey)
    throw new Error('binding sequence 1 must not carry a previous signature');
  const entries = [
    [1, cborBytes(payload)],
    [2, cborBytes(edSignature)],
    [3, cborBytes(mlDsaSignature)],
  ];
  let previousSignature;
  if (previousMlDsaKey) {
    previousSignature = mlDsa65.sign(transcript, previousMlDsaKey.secretKey,
      { context: enc.encode(SITE_BINDING_DOMAIN), extraEntropy: false });
    if (previousSignature.length !== 3309)
      throw new Error('ML-DSA-65 signature must be 3309 bytes');
    entries.push([4, cborBytes(previousSignature)]);
  }
  const cbor = cborIntMap(entries);
  return { payload, edSignature, mlDsaSignature, previousSignature, cbor, created, sequence };
}

export async function verifySiteBinding(cbor, mlDsa65, previousPublicKey) {
  const outer = decodeCbor(new Uint8Array(cbor));
  const payload = outer[1], edSignature = outer[2], mlDsaSignature = outer[3];
  const previousSignature = outer[4];
  if (!payload || edSignature?.length !== 64 || mlDsaSignature?.length !== 3309)
    return false;
  const inner = decodeCbor(payload);
  const title = inner[2];
  if (inner[1] !== 1 || inner[3] !== 'ML-DSA-65' || title?.length !== 40 ||
      inner[4]?.length !== 1952 || !(inner[6] > 0))
    return false;
  if ((inner[6] > 1) !== (previousSignature?.length === 3309))
    return false;
  const transcript = siteBindingTranscript(payload);
  const edKey = await crypto.subtle.importKey(
    'raw', title.subarray(8), { name: 'Ed25519' }, false, ['verify']);
  const edOk = await crypto.subtle.verify(
    { name: 'Ed25519' }, edKey, edSignature, transcript);
  const mlDsaOk = mlDsa65.verify(mlDsaSignature, transcript, inner[4],
    { context: enc.encode(SITE_BINDING_DOMAIN) });
  if (!edOk || !mlDsaOk) return false;
  if (previousSignature && previousPublicKey)
    return mlDsa65.verify(previousSignature, transcript, previousPublicKey,
      { context: enc.encode(SITE_BINDING_DOMAIN) });
  return true;
}
