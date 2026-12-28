// Optional bridge for embeds unable to fetch public images directly.
const LIMIT = 2 * 1024 * 1024;
async function boundedImage(response) {
  if (!response.body) return null;
  const reader = response.body.getReader();
  const chunks = [];
  let size = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) return new Blob(chunks);
    size += value.byteLength;
    if (size > LIMIT) {
      await reader.cancel();
      return null;
    }
    chunks.push(value);
  }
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
    const ud = await fetch(nodeBase + "/v1/userDataByFid?fid=" + fid);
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
    if (target.protocol !== "https:" || target.username || target.password ||
        target.port || !hosts.includes(target.hostname))
      return json(403, { error: "image host unavailable" });
    const image = await fetch(target, { redirect: "error", signal: AbortSignal.timeout(8000) });
    const type = (image.headers.get("content-type") || "").split(";")[0].trim().toLowerCase();
    if (!image.ok || !/^image\/(png|jpeg|gif|webp|avif)$/.test(type))
      return json(502, { error: "unsupported image" });
    const body = await boundedImage(image);
    if (!body || !body.size) return json(502, { error: "invalid image size" });
    return new Response(body, { headers: {
      "content-type": type, "cache-control": "public, max-age=86400",
      "access-control-allow-origin": "*", "x-content-type-options": "nosniff",
      "content-security-policy": "default-src 'none'; sandbox",
    } });
  },
};
