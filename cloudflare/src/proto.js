// Minimal protobuf wire helpers for the fixed Hypersnap messages this
// relay forwards. This is deliberately not a general protobuf runtime.

export function varint(value) {
  let x = BigInt(value);
  const out = [];
  do {
    let b = Number(x & 127n);
    x >>= 7n;
    if (x) b |= 128;
    out.push(b);
  } while (x);
  return Uint8Array.from(out);
}

export function concat(...parts) {
  const length = parts.reduce((n, p) => n + p.length, 0);
  const out = new Uint8Array(length);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

const tag = (field, wire) => varint(field * 8 + wire);
export const pVar = (field, value) => concat(tag(field, 0), varint(value));
export const pBytes = (field, bytes) =>
  concat(tag(field, 2), varint(bytes.length), bytes);
export const pString = (field, value) =>
  pBytes(field, new TextEncoder().encode(value));
export const pBool = (field, value) => pVar(field, value ? 1 : 0);

// Decode into Map<field, Array<{wire, value}>>. Varints are BigInt;
// length-delimited values stay Uint8Array so callers decide whether a
// field is bytes, text, packed numbers, or a nested message.
export function decode(bytes) {
  const fields = new Map();
  let offset = 0;
  const readVarint = () => {
    let value = 0n;
    let shift = 0n;
    while (offset < bytes.length) {
      const b = bytes[offset++];
      value |= BigInt(b & 127) << shift;
      if (!(b & 128)) return value;
      shift += 7n;
      if (shift > 70n) throw new Error("protobuf varint too long");
    }
    throw new Error("truncated protobuf varint");
  };

  while (offset < bytes.length) {
    const key = readVarint();
    const field = Number(key >> 3n);
    const wire = Number(key & 7n);
    let value;
    if (wire === 0) {
      value = readVarint();
    } else if (wire === 2) {
      const length = Number(readVarint());
      if (offset + length > bytes.length) throw new Error("truncated protobuf field");
      value = bytes.slice(offset, offset + length);
      offset += length;
    } else if (wire === 5) {
      value = bytes.slice(offset, offset + 4);
      offset += 4;
    } else if (wire === 1) {
      value = bytes.slice(offset, offset + 8);
      offset += 8;
    } else {
      throw new Error(`unsupported protobuf wire type ${wire}`);
    }
    if (!fields.has(field)) fields.set(field, []);
    fields.get(field).push({ wire, value });
  }
  return fields;
}

export const first = (fields, field) => fields.get(field)?.[0]?.value;
export const all = (fields, field) => (fields.get(field) || []).map((x) => x.value);
export const asNumber = (value, fallback = 0) =>
  value === undefined ? fallback : Number(value);
export const asString = (value) =>
  value === undefined ? undefined : new TextDecoder().decode(value);
export const asHex = (value) =>
  value === undefined
    ? undefined
    : [...value].map((b) => b.toString(16).padStart(2, "0")).join("");

export function packedNumbers(value) {
  if (!value) return [];
  const out = [];
  let offset = 0;
  while (offset < value.length) {
    let n = 0n;
    let shift = 0n;
    while (offset < value.length) {
      const b = value[offset++];
      n |= BigInt(b & 127) << shift;
      if (!(b & 128)) break;
      shift += 7n;
    }
    out.push(Number(n));
  }
  return out;
}

export function fromHex(hex) {
  const clean = String(hex).replace(/^0x/, "");
  if (!/^[0-9a-fA-F]*$/.test(clean) || clean.length % 2) {
    throw new Error("invalid hex");
  }
  return Uint8Array.from(clean.match(/../g) || [], (x) => parseInt(x, 16));
}
