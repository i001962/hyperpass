// Experimental site key derivation. See docs/site-key-derivation.md.
// Two branches, one seed: custody owns the FID, this branch owns the
// IPNS site title. The auth UI derives the read-only site name from
// real bundle entropy; publishing/signing from the UI is not wired.
// No Croptop or host-specific code belongs here.

const enc = new TextEncoder();

export const SITE_KEY_LABEL = (index = 0) => `hyperpass/site/ipns/v1/${index}`;

export function bytesToHex(bytes) {
  return [...new Uint8Array(bytes)].map(b => b.toString(16).padStart(2, '0')).join('');
}

function base36(bytes) {
  let n = 0n;
  for (const b of bytes) n = (n << 8n) | BigInt(b);
  const alphabet = '0123456789abcdefghijklmnopqrstuvwxyz';
  let out = '';
  while (n > 0n) { out = alphabet[Number(n % 36n)] + out; n /= 36n; }
  return out || '0';
}

// Ed25519 public key -> IPNS name. CIDv1, libp2p-key codec (0x72),
// identity multihash wrapping a protobuf-encoded public key, base36.
export function ipnsNameFromPublicKey(publicKey) {
  const pub = new Uint8Array(publicKey);
  if (pub.length !== 32) throw new Error('Ed25519 public key must be 32 bytes');
  const mh = new Uint8Array([0x08, 0x01, 0x12, 0x20, ...pub]);
  return 'k' + base36(new Uint8Array([0x01, 0x72, 0x00, mh.length, ...mh]));
}

function cborHead(major, n) {
  n = BigInt(n);
  if (n < 24n) return [(major << 5) | Number(n)];
  if (n < 256n) return [(major << 5) | 24, Number(n)];
  if (n < 65536n) return [(major << 5) | 25, Number(n >> 8n), Number(n & 255n)];
  if (n < 4294967296n) return [(major << 5) | 26, ...[24, 16, 8, 0].map(s => Number((n >> BigInt(s)) & 255n))];
  return [(major << 5) | 27, ...[56, 48, 40, 32, 24, 16, 8, 0].map(s => Number((n >> BigInt(s)) & 255n))];
}
const cborBytes = b => [...cborHead(2, b.length), ...b];
const cborText = s => { const b = enc.encode(s); return [...cborHead(3, b.length), ...b]; };
const cborUint = n => cborHead(0, n);

// DAG-CBOR record data, key order fixed by the spec.
export function ipnsRecordData({ value, validity, sequence, ttlNs }) {
  const entries = [
    ['TTL', cborUint(ttlNs)],
    ['Value', cborBytes(enc.encode(value))],
    ['Sequence', cborUint(sequence)],
    ['Validity', cborBytes(enc.encode(validity))],
    ['ValidityType', cborUint(0)],
  ];
  return new Uint8Array([...cborHead(5, entries.length),
    ...entries.flatMap(([k, v]) => [...cborText(k), ...v])]);
}

async function ed25519FromSeed(seed) {
  const pkcs8 = new Uint8Array([
    ...Uint8Array.from('302e020100300506032b657004220420'.match(/../g), h => parseInt(h, 16)),
    ...seed,
  ]);
  const privateKey = await crypto.subtle.importKey('pkcs8', pkcs8, { name: 'Ed25519' }, true, ['sign']);
  const jwk = await crypto.subtle.exportKey('jwk', privateKey);
  const publicKey = new Uint8Array([...atob(jwk.x.replace(/-/g, '+').replace(/_/g, '/'))]
    .map(c => c.charCodeAt(0)));
  return { privateKey, publicKey };
}

// Raw HKDF seed for the site branch. Only the delegation leaf
// sealing path asks for this, so the auth origin can sign later
// without the bundle; everyone else uses deriveSiteKey. Whoever
// holds the seed holds the site, same as the PEM. Wipe after use.
export async function deriveSiteKeySeed(entropy, index = 0, opts = {}) {
  if (!Number.isSafeInteger(index) || index < 0) throw new Error('index must be a non-negative integer');
  const base = await crypto.subtle.importKey('raw', entropy, 'HKDF', false, ['deriveBits']);
  return new Uint8Array(await crypto.subtle.deriveBits(
    { name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(0), info: enc.encode(opts.label || SITE_KEY_LABEL(index)) },
    base, 256));
}

export async function siteKeyFromSeed(seed, index = 0) {
  if (!seed || seed.length !== 32) throw new Error('site key seed must be 32 bytes');
  const { privateKey, publicKey } = await ed25519FromSeed(seed);
  return { privateKey, publicKey, ipnsName: ipnsNameFromPublicKey(publicKey), index };
}

// entropy: Uint8Array root material. Returns the site signer for index.
// The seed itself is not returned; callers get a signing key, a public
// key, and the IPNS name. Wipe entropy in the caller when done.
export async function deriveSiteKey(entropy, index = 0, opts = {}) {
  const seed = await deriveSiteKeySeed(entropy, index, opts);
  try { return await siteKeyFromSeed(seed, index); }
  finally { seed.fill(0); }
}

// Read-only display path: derive and return only the public name.
// The signing key is dropped here, never handed to the caller.
export async function deriveSiteName(entropy, index = 0, opts = {}) {
  const { publicKey, ipnsName } = await deriveSiteKey(entropy, index, opts);
  return { publicKey, ipnsName, index };
}

export async function signIpnsRecord(siteKey, { value, validity, sequence, ttlNs }) {
  const data = ipnsRecordData({ value, validity, sequence, ttlNs });
  const toSign = new Uint8Array([...enc.encode('ipns-signature:'), ...data]);
  const signature = new Uint8Array(await crypto.subtle.sign({ name: 'Ed25519' }, siteKey.privateKey, toSign));
  return { data, signature, value, validity, sequence, ttlNs };
}

// Protobuf IpnsEntry envelope (signatureV2 + data), the bytes IPNS
// routing stores. Fields: 1 value, 3 validityType, 4 validity,
// 5 sequence, 6 ttl, 8 signatureV2, 9 data. The public key is not
// included; it is recoverable from the identity-multihash name.
export function ipnsRecordEnvelope(record) {
  const varint = n => {
    n = BigInt(n); const out = [];
    while (n >= 128n) { out.push(Number(n & 127n) | 128); n >>= 7n; }
    out.push(Number(n)); return out;
  };
  const field = (num, bytes) => [...varint((num << 3) | 2), ...varint(bytes.length), ...bytes];
  const fieldVar = (num, n) => [...varint(num << 3), ...varint(n)];
  return new Uint8Array([
    ...field(1, enc.encode(record.value)),
    ...fieldVar(3, 0),
    ...field(4, enc.encode(record.validity)),
    ...fieldVar(5, record.sequence),
    ...fieldVar(6, record.ttlNs),
    ...field(8, record.signature),
    ...field(9, record.data),
  ]);
}

export async function verifyIpnsRecord(publicKey, record) {
  const key = await crypto.subtle.importKey('raw', publicKey, { name: 'Ed25519' }, false, ['verify']);
  const toSign = new Uint8Array([...enc.encode('ipns-signature:'), ...record.data]);
  return crypto.subtle.verify({ name: 'Ed25519' }, key, record.signature, toSign);
}

// PEM export for taking the site to another provider (e.g. Croptop
// adopt --key site.pem). PKCS8 Ed25519 private key. This is full
// control of the site title; the UI must warn before download.
export async function exportSiteKeyPem(entropy, index = 0, opts = {}) {
  const base = await crypto.subtle.importKey('raw', entropy, 'HKDF', false, ['deriveBits']);
  const seed = new Uint8Array(await crypto.subtle.deriveBits(
    { name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(0), info: enc.encode(opts.label || SITE_KEY_LABEL(index)) },
    base, 256));
  const der = new Uint8Array([
    ...Uint8Array.from('302e020100300506032b657004220420'.match(/../g), h => parseInt(h, 16)),
    ...seed]);
  seed.fill(0);
  const b64 = btoa(String.fromCharCode(...der));
  return '-----BEGIN PRIVATE KEY-----\n' +
    b64.replace(/(.{64})/g, '$1\n').replace(/\n$/, '') +
    '\n-----END PRIVATE KEY-----\n';
}

// Parse + verify an exported site key PEM. Returns the IPNS name it
// controls, so the UI can prove the file matches the displayed k51
// before asking the user to save it. Throws on malformed PEM.
export async function parseSiteKeyPem(pem) {
  const m = String(pem).match(/-----BEGIN PRIVATE KEY-----([A-Za-z0-9+/=\s]+)-----END PRIVATE KEY-----/);
  if (!m) throw new Error('not a PRIVATE KEY PEM');
  const der = Uint8Array.from(atob(m[1].replace(/\s/g, '')), c => c.charCodeAt(0));
  const key = await crypto.subtle.importKey('pkcs8', der, { name: 'Ed25519' }, true, ['sign']);
  const jwk = await crypto.subtle.exportKey('jwk', key);
  const publicKey = new Uint8Array([...atob(jwk.x.replace(/-/g, '+').replace(/_/g, '/'))]
    .map(c => c.charCodeAt(0)));
  return { publicKey, ipnsName: ipnsNameFromPublicKey(publicKey) };
}
