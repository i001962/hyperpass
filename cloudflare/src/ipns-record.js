// IPNS record intake: verify a signed record against the public key
// inside its k51 name, store it, and push it to delegated routing.
// The signature is the authorization; anyone holding the IPNS key can
// move the pointer. Sequence must increase so old records cannot be
// replayed over newer ones.

const DEFAULT_ROUTING = "https://delegated-ipfs.dev/routing/v1/ipns/";

export function publicKeyFromIpnsName(name) {
  if (!/^k51[0-9a-z]+$/.test(name)) return null;
  let n = 0n;
  for (const c of name.slice(1)) n = n * 36n + BigInt("0123456789abcdefghijklmnopqrstuvwxyz".indexOf(c));
  const bytes = [];
  while (n > 0n) { bytes.unshift(Number(n & 255n)); n >>= 8n; }
  // CIDv1 01, libp2p-key 72, identity mh 00 len, protobuf 08 01 12 20 + key
  if (bytes.length !== 40 || bytes[0] !== 1 || bytes[1] !== 0x72 ||
      bytes[2] !== 0 || bytes[3] !== 36 || bytes[4] !== 8 || bytes[5] !== 1 ||
      bytes[6] !== 0x12 || bytes[7] !== 32) return null;
  return new Uint8Array(bytes.slice(8));
}

function readVarint(bytes, pos) {
  let value = 0n, shift = 0n;
  while (pos < bytes.length) {
    const b = bytes[pos++];
    value |= BigInt(b & 127) << shift;
    if (!(b & 128)) return [value, pos];
    shift += 7n;
    if (shift > 63n) break;
  }
  throw new Error("bad varint");
}

// Minimal protobuf field walk: returns {fieldNumber: [bytes|bigint]}
export function parseEnvelope(bytes) {
  const fields = {};
  let pos = 0;
  while (pos < bytes.length) {
    let tag; [tag, pos] = readVarint(bytes, pos);
    const num = Number(tag >> 3n), wire = Number(tag & 7n);
    if (wire === 0) {
      let v; [v, pos] = readVarint(bytes, pos);
      (fields[num] ||= []).push(v);
    } else if (wire === 2) {
      let len; [len, pos] = readVarint(bytes, pos);
      len = Number(len);
      if (pos + len > bytes.length) throw new Error("truncated field");
      (fields[num] ||= []).push(bytes.slice(pos, pos + len));
      pos += len;
    } else throw new Error("unsupported wire type");
  }
  return fields;
}

// Minimal DAG-CBOR map reader for the record data: text keys, uint
// and byte-string values only, which is all the IPNS spec uses here.
export function parseRecordData(bytes) {
  let pos = 0;
  const head = () => {
    const b = bytes[pos++];
    const major = b >> 5, minor = b & 31;
    let n;
    if (minor < 24) n = minor;
    else if (minor === 24) n = bytes[pos++];
    else if (minor === 25) { n = (bytes[pos] << 8) | bytes[pos + 1]; pos += 2; }
    else if (minor === 26) { n = bytes[pos] * 2 ** 24 + (bytes[pos + 1] << 16) + (bytes[pos + 2] << 8) + bytes[pos + 3]; pos += 4; }
    else if (minor === 27) { n = Number(BigInt("0x" + [...bytes.slice(pos, pos + 8)].map(x => x.toString(16).padStart(2, "0")).join(""))); pos += 8; }
    else throw new Error("bad cbor head");
    return [major, n];
  };
  const [major, count] = head();
  if (major !== 5) throw new Error("record data is not a map");
  const out = {};
  const dec = new TextDecoder();
  for (let i = 0; i < count; i++) {
    const [km, klen] = head();
    if (km !== 3) throw new Error("record key is not text");
    const key = dec.decode(bytes.slice(pos, pos + klen)); pos += klen;
    const [vm, vlen] = head();
    if (vm === 0) out[key] = vlen;
    else if (vm === 2) { out[key] = dec.decode(bytes.slice(pos, pos + vlen)); pos += vlen; }
    else throw new Error("unsupported record value");
  }
  return out;
}

// POST bodies carry standard base64; grant metadata carries
// base64url. Accept both, padded or not, and normalize stored
// records to standard base64. (atob alone rejects - and _.)
export function decodeRecordBase64(record) {
  if (typeof record !== "string" ||
      !/^[A-Za-z0-9+/_-]*={0,2}$/.test(record.trim()))
    return null;
  const clean = record.trim().replace(/=+$/, "");
  if (!clean || clean.length % 4 === 1) return null;
  try {
    const binary = atob(clean.replace(/-/g, "+")
      .replace(/_/g, "/") +
      "=".repeat((4 - clean.length % 4) % 4));
    const bytes = Uint8Array.from(binary,
      c => c.charCodeAt(0));
    return { bytes, normalized: btoa(binary) };
  } catch { return null; }
}

export async function verifyIpnsRecord(name, envelope) {
  const publicKey = publicKeyFromIpnsName(name);
  if (!publicKey) return { error: "bad ipns name" };
  let fields, data;
  try {
    fields = parseEnvelope(envelope);
    if (!fields[8] || !fields[9]) return { error: "record missing signature or data" };
    data = parseRecordData(fields[9][0]);
  } catch (e) {
    return { error: "unparseable record: " + e.message };
  }
  const value = data.Value, sequence = data.Sequence, validity = data.Validity;
  if (typeof value !== "string" || !/^\/(ipfs|ipns)\/[A-Za-z0-9]+$/.test(value))
    return { error: "record value must be an /ipfs/ or /ipns/ path" };
  if (!Number.isSafeInteger(sequence) || sequence < 1)
    return { error: "bad sequence" };
  const validUntil = Date.parse(validity);
  if (!validUntil || validUntil < Date.now() || validUntil > Date.now() + 90 * 86400e3)
    return { error: "validity must be within the next 90 days" };
  const toSign = new Uint8Array([
    ...new TextEncoder().encode("ipns-signature:"), ...fields[9][0],
  ]);
  let ok = false;
  try {
    const key = await crypto.subtle.importKey("raw", publicKey, { name: "Ed25519" }, false, ["verify"]);
    ok = await crypto.subtle.verify({ name: "Ed25519" }, key, fields[8][0], toSign);
  } catch { ok = false; }
  if (!ok) return { error: "signature does not match ipns name" };
  return { value, sequence, validity };
}

export async function pushToRouting(name, envelope, env = {}, fetchImpl = fetch) {
  const base = String(env.IPNS_ROUTING_BASE || DEFAULT_ROUTING);
  if (!/^https:\/\//.test(base)) return false;
  const r = await fetchImpl(base.replace(/\/?$/, "/") + name, {
    method: "PUT",
    headers: { "content-type": "application/vnd.ipfs.ipns-record" },
    body: envelope,
  });
  return r.ok;
}
