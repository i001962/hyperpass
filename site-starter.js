// Per-user starter site render + UnixFS folder CID, browser-side.
// The starter bundle in site-starter/ carries __HP_*__ tokens; render
// rewrites them for one user (derived k51, fresh stable site id,
// display name, owner FID/app template settings) so planet.json ipns
// always matches the IPNS name that points at the folder. No host or
// partner branding beyond the starter content itself.

const enc = new TextEncoder();
const dec = new TextDecoder();

export function starterAppSlug(displayName, fid) {
  const slug = String(displayName || "").toLowerCase()
    .replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 40);
  return slug || ("site-" + fid);
}

// Stable per-user site id: UUID-shaped, derived from the k51 so a
// re-publish renders the same site, not a new one each tap.
export async function starterSiteId(ipnsName) {
  const h = new Uint8Array(await crypto.subtle.digest("SHA-256",
    enc.encode("hyperpass/starter-site-id/v1/" + ipnsName)));
  const hex = [...h.slice(0, 16)].map(b => b.toString(16).padStart(2, "0")).join("");
  return (hex.slice(0, 8) + "-" + hex.slice(8, 12) + "-4" + hex.slice(13, 16) +
    "-8" + hex.slice(17, 20) + "-" + hex.slice(20, 32)).toUpperCase();
}

// files: Map<path, Uint8Array> of the tokenized bundle (no manifest).
// Returns a new Map with tokens rewritten and planet.json fields set.
// The published starter source folder carries sandbox literals;
// tokenize them so local bundle and gateway source render identically.
const SOURCE_LITERALS = [
  ["k51qzi5uqu5dg95c30retwm1u48x5ai3l9kxjdhkjqoysrtw2vajdm3stk92vt", "__HP_IPNS__"],
  ["1B84C868-9EBC-48B2-BE11-88D4A6C6BF40", "__HP_SITE_ID__"],
  ["Publisher-1", "__HP_NAME__"], ["publisher-1", "__HP_APP__"],
  ["4294967461", "__HP_FID__"],
];
export const STARTER_SOURCE_CID =
  "bafybeide3b7kk3zdqum3jezwg3m5msgoan4b7ph374pgqdillof6xms3dq";

export async function renderStarter(files, { ipnsName, fid, displayName }) {
  const name = String(displayName || "").trim();
  if (!name) throw new Error("finish your profile before creating your site");
  const app = starterAppSlug(name, fid);
  const siteId = await starterSiteId(ipnsName);
  const tokens = {
    "__HP_IPNS__": ipnsName, "__HP_SITE_ID__": siteId,
    "__HP_NAME__": name, "__HP_APP__": app, "__HP_FID__": String(fid),
  };
  const out = new Map();
  for (const [path, bytes] of files) {
    let text = null;
    try { text = dec.decode(bytes); } catch { /* binary */ }
    if (text !== null && (text.includes("__HP_") ||
        SOURCE_LITERALS.some(([lit]) => text.includes(lit)))) {
      for (const [lit, tok] of SOURCE_LITERALS) text = text.split(lit).join(tok);
      for (const [k, v] of Object.entries(tokens)) text = text.split(k).join(v);
      out.set(path, enc.encode(text));
    } else out.set(path, bytes);
  }
  // planet.json: ipns must be the derived name (adopt checks it
  // against the key), id/name/about are this user's.
  const planet = JSON.parse(dec.decode(out.get("planet.json")));
  planet.ipns = ipnsName;
  planet.id = siteId;
  planet.name = name;
  planet.about = name + ". Your site, your ID. Croptop is the CMS, Hypersnap is " +
    "the state, Hyperpass is the login.";
  out.set("planet.json", enc.encode(JSON.stringify(planet, null, 2) + "\n"));
  const settings = JSON.parse(dec.decode(out.get("templateSettings.json")));
  settings.hyperpassOwnerFid = String(fid);
  settings.hyperpassApp = app;
  settings.hyperpassComments = true;
  out.set("templateSettings.json",
    enc.encode(JSON.stringify(settings, null, 2) + "\n"));
  return { files: out, siteId, app, name };
}

// --- UnixFS / dag-pb CID (kubo folder format) ---
// Chunk 256KiB, balanced tree fanout 174, dag-pb nodes, sha2-256,
// CIDv1. Matches `ipfs add -r --cid-version=1` for these files;
// pinned by a known-vector test against a Croptop-published folder.

function varint(n) {
  n = BigInt(n); const out = [];
  while (n >= 128n) { out.push(Number(n & 127n) | 128); n >>= 7n; }
  out.push(Number(n)); return out;
}
function concatBytes(parts) {
  const out = new Uint8Array(parts.reduce((a, p) => a + p.length, 0));
  let o = 0; for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
}
const fieldBytes = (num, bytes) => concatBytes([
  new Uint8Array(varint((num << 3) | 2)),
  new Uint8Array(varint(bytes.length)), bytes]);
const fieldVar = (num, n) => [...varint(num << 3), ...varint(n)];

// UnixFS Data: 1 Type, 2 Data, 3 filesize, 4 blocksizes[]
function unixfsData(type, data, filesize, blocksizes) {
  const parts = [new Uint8Array(fieldVar(1, type))];
  if (data && data.length) parts.push(fieldBytes(2, data));
  if (filesize !== undefined) parts.push(new Uint8Array(fieldVar(3, filesize)));
  for (const b of blocksizes || []) parts.push(new Uint8Array(fieldVar(4, b)));
  return concatBytes(parts);
}
// PBLink: 1 Hash (multihash), 2 Name, 3 Tsize. PBNode: 2 Links, 1 Data
// (kubo serializes links before data).
function pbNode(links, data) {
  const parts = [];
  for (const l of links) {
    const link = concatBytes([fieldBytes(1, l.hash),
      fieldBytes(2, enc.encode(l.name || "")),
      new Uint8Array(fieldVar(3, l.tsize))]);
    parts.push(fieldBytes(2, link));
  }
  parts.push(fieldBytes(1, data));
  return concatBytes(parts);
}

async function sha256(bytes) {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
}
async function nodeId(block) {
  const digest = await sha256(block);
  return { hash: new Uint8Array([0x01, 0x70, 0x12, 0x20, ...digest]),
    tsize: block.length, block };
}

const CHUNK = 262144, FANOUT = 174;

async function rawNode(bytes) {
  const digest = await sha256(bytes);
  return { hash: new Uint8Array([0x01, 0x55, 0x12, 0x20, ...digest]),
    tsize: bytes.length, size: bytes.length };
}
async function fileNode(bytes) {
  if (bytes.length <= CHUNK) return rawNode(bytes);
  let level = [];
  for (let i = 0; i < bytes.length; i += CHUNK)
    level.push(await rawNode(bytes.slice(i, i + CHUNK)));
  while (level.length > 1) {
    const next = [];
    for (let i = 0; i < level.length; i += FANOUT) {
      const group = level.slice(i, i + FANOUT);
      const size = group.reduce((a, c) => a + c.size, 0);
      const data = unixfsData(2, null, size, group.map(c => c.size));
      const links = group.map(c => ({ hash: c.hash, name: "", tsize: c.tsize }));
      const node = await nodeId(pbNode(links, data));
      node.tsize += group.reduce((a, c) => a + c.tsize, 0);
      next.push({ ...node, size });
    }
    level = next;
  }
  return level[0];
}

async function dirNode(entries) {
  // entries: [{name, node}] sorted by name, kubo link order
  const links = entries.map(e => ({ hash: e.node.hash, name: e.name,
    tsize: e.node.tsize }));
  const node = await nodeId(pbNode(links, unixfsData(1)));
  node.tsize += entries.reduce((a, e) => a + e.node.tsize, 0);
  return node;
}

function base32(bytes) {
  const alphabet = "abcdefghijklmnopqrstuvwxyz234567";
  let bits = 0, value = 0, out = "";
  for (const b of bytes) {
    value = (value << 8) | b; bits += 8;
    while (bits >= 5) { out += alphabet[(value >>> (bits - 5)) & 31]; bits -= 5; }
  }
  if (bits > 0) out += alphabet[(value << (5 - bits)) & 31];
  return out;
}
export const cidFromHash = hash => "b" + base32(hash);

// files: Map<path, Uint8Array>. Returns {cid, root} for the folder.
export async function unixfsFolderCid(files) {
  const tree = new Map();
  for (const [path, bytes] of files) {
    const parts = path.split("/");
    let cur = tree;
    for (const part of parts.slice(0, -1)) {
      if (!cur.has(part)) cur.set(part, new Map());
      cur = cur.get(part);
    }
    cur.set(parts[parts.length - 1], bytes);
  }
  async function build(map) {
    const entries = [];
    for (const name of [...map.keys()].sort()) {
      const v = map.get(name);
      entries.push({ name, node: v instanceof Map ? await build(v)
        : await fileNode(v) });
    }
    return dirNode(entries);
  }
  const root = await build(tree);
  return { cid: cidFromHash(root.hash), root };
}

export function hostPushMessage(domain, ipnsName, cid, sequence, time) {
  return enc.encode(`croptop-push\n${domain}\n${ipnsName}\n${cid}\n${sequence}\n${time}`);
}
