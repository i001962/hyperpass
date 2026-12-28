// Optional bridge for embeds unable to fetch public images directly.
// AVATAR_HOSTS: empty = off, comma list = exact hosts, "*" = any public
// HTTPS host behind the guards below (profile pictures are arbitrary URLs).
const LIMIT = 2 * 1024 * 1024;
const TIMEOUT_MS = 8000;
const MAX_REDIRECTS = 3;

function publicHost(hostname) {
  const host = hostname.toLowerCase();
  if (!host || host.endsWith(".")) return false;
  if (host.includes(":")) return false; // IPv6 literal
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) return false; // IPv4 literal
  if (/^\d+$/.test(host)) return false; // numeric literal forms
  if (host === "localhost" || host.endsWith(".localhost")) return false;
  if (host.endsWith(".local") || host.endsWith(".internal") ||
      host.endsWith(".home.arpa") || host.endsWith(".invalid")) return false;
  return host.includes(".");
}

function allowedTarget(target, hosts) {
  if (target.protocol !== "https:" || target.username || target.password ||
      target.port) return false;
  if (hosts.includes("*")) return publicHost(target.hostname);
  return hosts.includes(target.hostname.toLowerCase());
}

function sniffType(bytes) {
  const ascii = (from, to) =>
    String.fromCharCode(...bytes.subarray(from, to));
  if (bytes.length >= 8 &&
      bytes[0] === 0x89 && ascii(1, 4) === "PNG" &&
      bytes[4] === 0x0d && bytes[5] === 0x0a &&
      bytes[6] === 0x1a && bytes[7] === 0x0a) return "image/png";
  if (bytes.length >= 3 &&
      bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff)
    return "image/jpeg";
  if (bytes.length >= 6 &&
      (ascii(0, 6) === "GIF87a" || ascii(0, 6) === "GIF89a"))
    return "image/gif";
  if (bytes.length >= 12 &&
      ascii(0, 4) === "RIFF" && ascii(8, 12) === "WEBP")
    return "image/webp";
  if (bytes.length >= 12 && ascii(4, 8) === "ftyp" &&
      (ascii(8, 12) === "avif" || ascii(8, 12) === "avis"))
    return "image/avif";
  return null;
}

async function boundedBytes(response) {
  if (!response.body) return null;
  const reader = response.body.getReader();
  const chunks = [];
  let size = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > LIMIT) {
      await reader.cancel();
      return null;
    }
    chunks.push(value);
  }
  const bytes = new Uint8Array(size);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return bytes;
}

export const avatars = {
  matches: (path, method) => path === "/api/pfp" && method === "GET",
  async handle({ url, env, json }) {
    const hosts = String(env.AVATAR_HOSTS || "").split(",")
      .map(h => h.trim().toLowerCase()).filter(Boolean);
    if (!hosts.length) return json(404, { error: "image service disabled" });
    const fid = url.searchParams.get("fid") || "";
    if (!/^\d{1,19}$/.test(fid)) return json(400, { error: "bad fid" });
    const nodeBase = env.HYPERSNAP_NODE || "https://hypersnap.castrater.xyz";
    let ud;
    try {
      ud = await fetch(nodeBase + "/v1/userDataByFid?fid=" + fid,
        { signal: AbortSignal.timeout(TIMEOUT_MS) });
    } catch { return json(502, { error: "node read failed" }); }
    if (!ud.ok) return json(502, { error: "node read failed" });
    const messages = (await ud.json()).messages || [];
    let pfp = null;
    for (const m of messages) {
      const b = m.data && m.data.userDataBody;
      if (b && b.type === "USER_DATA_TYPE_PFP") pfp = b.value;
    }
    if (!pfp) return json(404, { error: "no pfp" });
    let target;
    try { target = new URL(pfp); } catch { return json(502, { error: "bad pfp url" }); }
    if (!allowedTarget(target, hosts))
      return json(403, { error: "image host unavailable" });
    const deadline = new AbortController();
    const timer = setTimeout(() => deadline.abort(), TIMEOUT_MS);
    timer.unref?.();
    let image;
    try {
      for (let hop = 0; ; hop++) {
        image = await fetch(target,
          { redirect: "manual", signal: deadline.signal });
        if (![301, 302, 303, 307, 308].includes(image.status)) break;
        const location = image.headers.get("location");
        if (!location || hop >= MAX_REDIRECTS)
          return json(502, { error: "unsupported image" });
        try { target = new URL(location, target); }
        catch { return json(502, { error: "unsupported image" }); }
        if (!allowedTarget(target, hosts))
          return json(403, { error: "image host unavailable" });
      }
    } catch { clearTimeout(timer); return json(502, { error: "unsupported image" }); }
    const claimed = (image.headers.get("content-type") || "")
      .split(";")[0].trim().toLowerCase();
    if (!image.ok) { clearTimeout(timer); return json(502, { error: "unsupported image" }); }
    let bytes;
    try { bytes = await boundedBytes(image); }
    catch { return json(502, { error: "unsupported image" }); }
    finally { clearTimeout(timer); }
    if (!bytes || !bytes.length)
      return json(502, { error: "invalid image size" });
    const type = sniffType(bytes);
    if (!type || type !== claimed)
      return json(502, { error: "unsupported image" });
    return new Response(bytes, { headers: {
      "content-type": type, "cache-control": "public, max-age=86400",
      "access-control-allow-origin": "*", "x-content-type-options": "nosniff",
      "content-security-policy": "default-src 'none'; sandbox",
    } });
  },
};
