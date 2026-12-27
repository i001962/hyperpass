// Generic IPNS anchor records (docs/anchor-grant.md).
//
// A main key sealed in the user's app-key bundle signs ONE
// long-lived IPNS record whose value points at a replaceable
// delegate name (/ipns/<delegate>). The delegate key stays in
// the requesting app and updates content under its own name;
// the main key never moves and is never released. Hyperpass
// constructs the record from validated fields only — it never
// signs caller-supplied bytes with a sealed item.
//
// Record: IPNS v2 envelope (protobuf) with legacy v1 fields
// mirroring the signed DAG-CBOR data, signatureV2 over
// "ipns-signature:" || data. Validity is the grant expiry the
// user chose (capped by the caller), so resolution dies at
// expiry even if the delegate keeps publishing. Renewal and
// revocation are superseding records (sequence + 1) signed the
// same way; see docs/anchor-grant.md.
(function (root, factory) {
  const api = factory();
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  root.Anchor = api;
})(typeof self !== "undefined" ? self : globalThis, function () {
  "use strict";
  const subtle = globalThis.crypto.subtle;
  const enc = new TextEncoder(), dec = new TextDecoder();

  class AnchorError extends Error {
    constructor(code, message) { super(message || code); this.code = code; }
  }
  const fail = (code, msg) => { throw new AnchorError(code, msg); };

  function b64(bytes) {
    let s = "";
    for (let i = 0; i < bytes.length; i += 0x8000)
      s += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
    return btoa(s);
  }
  function b64u(bytes) {
    return b64(bytes).replace(/\+/g, "-").replace(/\//g, "_")
      .replace(/=+$/, "");
  }
  function unb64u(s) {
    // Records travel as standard base64 in POST bodies and
    // base64url in grant metadata. Accept both, padded or not.
    if (typeof s !== "string" ||
        !/^[A-Za-z0-9+/_-]*={0,2}$/.test(s))
      fail("bad_encoding", "invalid base64 record");
    const clean = s.replace(/=+$/, "");
    const b = atob(clean.replace(/-/g, "+").replace(/_/g, "/") +
      "=".repeat((4 - clean.length % 4) % 4));
    return Uint8Array.from(b, c => c.charCodeAt(0));
  }

  // k51 name: CIDv1 libp2p-key identity multihash wrapping the
  // protobuf public key (08 01 12 20 || 32-byte Ed25519 key),
  // base36-lower with the multibase "k" prefix.
  function nameFromPub(pub) {
    if (!pub || pub.length !== 32)
      fail("bad_key", "Ed25519 public key must be 32 bytes");
    const bytes = new Uint8Array([1, 0x72, 0, 36, 8, 1, 0x12, 32, ...pub]);
    let n = 0n;
    for (const b of bytes) n = n * 256n + BigInt(b);
    return "k" + n.toString(36);
  }
  function pubFromName(name) {
    if (typeof name !== "string" || !/^k51[0-9a-z]+$/.test(name))
      return null;
    let n = 0n;
    for (const c of name.slice(1))
      n = n * 36n + BigInt("0123456789abcdefghijklmnopqrstuvwxyz".indexOf(c));
    const bytes = [];
    while (n > 0n) { bytes.unshift(Number(n & 255n)); n >>= 8n; }
    if (bytes.length !== 40 || bytes[0] !== 1 || bytes[1] !== 0x72 ||
        bytes[2] !== 0 || bytes[3] !== 36 || bytes[4] !== 8 ||
        bytes[5] !== 1 || bytes[6] !== 0x12 || bytes[7] !== 32)
      return null;
    return new Uint8Array(bytes.slice(8));
  }

  const PKCS8_PREFIX = [0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05,
    0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20];

  // Main-key item bytes the anchor signer accepts. The item is
  // sealed opaque bytes everywhere else; only this bounded
  // intent interprets it, and only as an Ed25519 seed:
  //   32 bytes  raw seed
  //   64 bytes  seed || public key (public half verified)
  //   48 bytes  PKCS8 DER Ed25519 private key
  //   PEM text  "BEGIN PRIVATE KEY" wrapping that DER
  // Returns a fresh seed copy; the caller zeroes it after use.
  async function seedFromItemBytes(bytes) {
    if (!bytes || !bytes.length)
      fail("bad_key", "main key item is empty");
    let seed = null, wantPub = null;
    if (bytes.length === 32) seed = bytes.slice();
    else if (bytes.length === 64) {
      seed = bytes.slice(0, 32); wantPub = bytes.slice(32);
    } else if (bytes.length === 48 &&
        PKCS8_PREFIX.every((b, i) => bytes[i] === b))
      seed = bytes.slice(16);
    else {
      const text = dec.decode(bytes);
      const m = text.match(
        /-----BEGIN PRIVATE KEY-----([A-Za-z0-9+/=\s]+)-----END PRIVATE KEY-----/);
      if (m) {
        let der;
        try {
          der = Uint8Array.from(atob(m[1].replace(/\s/g, "")),
            c => c.charCodeAt(0));
        } catch (e) { der = null; }
        if (der && der.length === 48 &&
            PKCS8_PREFIX.every((b, i) => der[i] === b))
          seed = der.slice(16);
      }
    }
    if (!seed)
      fail("bad_key", "main key item is not an Ed25519 key " +
        "(32-byte seed, seed+public key, PKCS8, or PEM)");
    if (wantPub) {
      const pub = await pubFromSeed(seed);
      if (!pub.every((b, i) => b === wantPub[i])) {
        seed.fill(0);
        fail("bad_key", "main key public half does not match its seed");
      }
    }
    return seed;
  }

  async function keyFromSeed(seed, extractable) {
    const pkcs8 = new Uint8Array(48);
    pkcs8.set(PKCS8_PREFIX); pkcs8.set(seed, 16);
    try {
      return await subtle.importKey("pkcs8", pkcs8,
        { name: "Ed25519" }, !!extractable, ["sign"]);
    } finally { pkcs8.fill(0); }
  }
  async function pubFromSeed(seed) {
    const key = await keyFromSeed(seed, true);
    const jwk = await subtle.exportKey("jwk", key);
    return unb64u(jwk.x);
  }

  // DAG-CBOR canonical map: keys sorted by (length, bytes):
  // TTL, Value, Sequence, Validity, ValidityType.
  function cborHead(major, n) {
    n = BigInt(n);
    if (n < 24n) return [(major << 5) | Number(n)];
    if (n < 256n) return [(major << 5) | 24, Number(n)];
    if (n < 65536n)
      return [(major << 5) | 25, Number(n >> 8n), Number(n & 255n)];
    if (n < 4294967296n)
      return [(major << 5) | 26, ...[24, 16, 8, 0].map(
        s => Number((n >> BigInt(s)) & 255n))];
    return [(major << 5) | 27, ...[56, 48, 40, 32, 24, 16, 8, 0].map(
      s => Number((n >> BigInt(s)) & 255n))];
  }
  const cborText = s => {
    const b = enc.encode(s); return [...cborHead(3, b.length), ...b];
  };
  const cborBytes = b => [...cborHead(2, b.length), ...b];
  const cborUint = n => cborHead(0, n);

  function recordData({ value, validity, sequence, ttlNs }) {
    return new Uint8Array([0xa5,
      ...cborText("TTL"), ...cborUint(ttlNs),
      ...cborText("Value"), ...cborBytes(enc.encode(value)),
      ...cborText("Sequence"), ...cborUint(sequence),
      ...cborText("Validity"), ...cborBytes(enc.encode(validity)),
      ...cborText("ValidityType"), ...cborUint(0)]);
  }

  function varint(n) {
    n = BigInt(n);
    const out = [];
    do {
      let b = Number(n & 127n); n >>= 7n;
      if (n) b |= 128;
      out.push(b);
    } while (n);
    return out;
  }
  const fieldBytes = (num, bytes) =>
    [...varint((num << 3) | 2), ...varint(bytes.length), ...bytes];
  const fieldVarint = (num, n) => [...varint(num << 3), ...varint(n)];

  const validityString = epochSeconds =>
    new Date(epochSeconds * 1000).toISOString().replace(/\.\d{3}Z$/, "Z");

  // Sign one anchor record. `seed` is the main key seed (the
  // caller zeroes its copy); target is the delegate public key
  // bytes or its k51 name (both, when given, must agree).
  // validityUntil is epoch seconds; ttlSeconds is resolver
  // cache time. Returns public fields plus the record bytes.
  async function signAnchorRecord({ seed, targetPub, targetName,
      sequence, validityUntil, ttlSeconds, now }) {
    const at = now || Math.floor(Date.now() / 1000);
    if (!seed || seed.length !== 32)
      fail("bad_key", "main key seed must be 32 bytes");
    let tPub = targetPub || null;
    if (targetName) {
      const fromName = pubFromName(targetName);
      if (!fromName) fail("bad_target", "delegate name is not a k51 name");
      if (tPub && !tPub.every((b, i) => b === fromName[i]))
        fail("bad_target", "delegate name and public key disagree");
      tPub = fromName;
    }
    if (!tPub || tPub.length !== 32)
      fail("bad_target", "delegate public key must be 32 bytes");
    if (!Number.isSafeInteger(sequence) || sequence < 1)
      fail("bad_sequence", "sequence must be a positive integer");
    if (!Number.isSafeInteger(validityUntil) || validityUntil <= at)
      fail("expired", "anchor validity must be in the future");
    if (validityUntil > at + 366 * 86400)
      fail("expired", "anchor validity is too far out");
    const ttl = ttlSeconds === undefined ? 3600 : ttlSeconds;
    if (!Number.isSafeInteger(ttl) || ttl < 0 || ttl > 7 * 86400)
      fail("bad_ttl", "ttl out of range");
    const pub = await pubFromSeed(seed);
    const name = nameFromPub(pub);
    const tName = nameFromPub(tPub);
    if (tName === name)
      fail("bad_target", "anchor cannot point at its own name");
    const value = "/ipns/" + tName;
    const validity = validityString(validityUntil);
    const ttlNs = BigInt(ttl) * 1000000000n;
    const data = recordData({ value, validity, sequence, ttlNs });
    const key = await keyFromSeed(seed, false);
    const sigV2 = new Uint8Array(await subtle.sign(
      { name: "Ed25519" }, key,
      new Uint8Array([...enc.encode("ipns-signature:"), ...data])));
    const sigV1 = new Uint8Array(await subtle.sign(
      { name: "Ed25519" }, key,
      new Uint8Array([...enc.encode(value),
        ...enc.encode(validity), 0])));
    const record = new Uint8Array([
      ...fieldBytes(1, enc.encode(value)),
      ...fieldVarint(2, 0),
      ...fieldBytes(3, enc.encode(validity)),
      ...fieldVarint(4, sequence),
      ...fieldVarint(5, ttlNs),
      ...fieldBytes(6, sigV1),
      ...fieldBytes(8, sigV2),
      ...fieldBytes(9, data)]);
    return { name, targetName: tName, value, sequence,
      validity, validityUntil, ttlSeconds: ttl, record };
  }

  // Verify an anchor record against its main name: signature,
  // value is a delegate pointer, validity still live. Returns
  // the public fields; throws AnchorError otherwise. This is
  // the check a host/resolver runs before following the pointer.
  async function verifyAnchorRecord(name, record, opts = {}) {
    const pub = pubFromName(name);
    if (!pub) fail("bad_name", "not a k51 name");
    const bytes = record instanceof Uint8Array ? record
      : unb64u(String(record || ""));
    const fields = {};
    let pos = 0;
    const readVarint = () => {
      let v = 0n, shift = 0n;
      while (pos < bytes.length) {
        const b = bytes[pos++];
        v |= BigInt(b & 127) << shift;
        if (!(b & 128)) return v;
        shift += 7n;
        if (shift > 63n) break;
      }
      fail("bad_record", "bad varint");
    };
    while (pos < bytes.length) {
      const tag = readVarint();
      const num = Number(tag >> 3n), wire = Number(tag & 7n);
      if (wire === 0) (fields[num] ||= []).push(readVarint());
      else if (wire === 2) {
        const len = Number(readVarint());
        if (pos + len > bytes.length) fail("bad_record", "truncated");
        (fields[num] ||= []).push(bytes.slice(pos, pos + len));
        pos += len;
      } else fail("bad_record", "unsupported wire type");
    }
    if (!fields[8] || !fields[9])
      fail("bad_record", "record missing signature or data");
    // Minimal DAG-CBOR map read (text keys; uint/byte values).
    const data = fields[9][0];
    let p = 0;
    const head = () => {
      const b = data[p++], major = b >> 5, minor = b & 31;
      let n;
      if (minor < 24) n = minor;
      else if (minor === 24) n = data[p++];
      else if (minor === 25) { n = (data[p] << 8) | data[p + 1]; p += 2; }
      else if (minor === 26) {
        n = data[p] * 2 ** 24 + (data[p + 1] << 16) +
          (data[p + 2] << 8) + data[p + 3]; p += 4;
      } else if (minor === 27) {
        n = Number(BigInt("0x" + [...data.slice(p, p + 8)].map(
          x => x.toString(16).padStart(2, "0")).join(""))); p += 8;
      } else fail("bad_record", "bad cbor head");
      return [major, n];
    };
    const [major, count] = head();
    if (major !== 5) fail("bad_record", "record data is not a map");
    const out = {};
    for (let i = 0; i < count; i++) {
      const [km, klen] = head();
      if (km !== 3) fail("bad_record", "record key is not text");
      const k = dec.decode(data.slice(p, p + klen)); p += klen;
      const [vm, vlen] = head();
      if (vm === 0) out[k] = vlen;
      else if (vm === 2) {
        out[k] = dec.decode(data.slice(p, p + vlen)); p += vlen;
      } else fail("bad_record", "unsupported record value");
    }
    const value = out.Value, sequence = out.Sequence,
      validity = out.Validity;
    if (typeof value !== "string" ||
        !/^\/ipns\/k51[0-9a-z]+$/.test(value) ||
        !pubFromName(value.slice(6)))
      fail("bad_record", "anchor value is not a delegate pointer");
    if (!Number.isSafeInteger(sequence) || sequence < 1)
      fail("bad_record", "bad sequence");
    const validUntilMs = Date.parse(validity);
    if (!validUntilMs) fail("bad_record", "bad validity");
    const at = opts.at || Math.floor(Date.now() / 1000);
    if (validUntilMs <= at * 1000)
      fail("expired", "anchor record expired");
    const key = await subtle.importKey("raw", pub,
      { name: "Ed25519" }, false, ["verify"]);
    const ok = await subtle.verify({ name: "Ed25519" }, key,
      fields[8][0],
      new Uint8Array([...enc.encode("ipns-signature:"), ...data]));
    if (!ok) fail("bad_proof", "signature does not match anchor name");
    return { name, targetName: value.slice(6), value, sequence,
      validity, validityUntil: Math.floor(validUntilMs / 1000) };
  }

  return { AnchorError, b64, b64u, unb64u, nameFromPub, pubFromName,
    seedFromItemBytes, pubFromSeed, signAnchorRecord,
    verifyAnchorRecord };
});
