// Optional public X attribution. Never an authentication factor.
export const socialProof = {
  matches: (path, method) => path === "/api/x-verify" && method === "POST",
  async handle({ request, hypersnap, json, readJson, verifyEd25519 }) {
    const { fid, url } = await readJson(request);
    if (!/^https:\/\/(x|twitter)\.com\/[A-Za-z0-9_]+\/status\/\d+/.test(String(url))) {
      return json(400, { error: "paste the post URL, like https://x.com/you/status/123" });
    }
    const response = await fetch(
      `https://publish.twitter.com/oembed?url=${encodeURIComponent(url)}`,
    );
    if (!response.ok) return json(502, { error: "could not read that post" });
    const post = await response.json();
    const handle = String(post.author_url || "").replace(/\/$/, "").split("/").pop();
    const match = String(post.html || "").match(/\b([0-9a-fA-F]{128})\b/);
    if (!handle || !match) return json(400, { error: "no proof signature found in that post" });
    const statement = `hypersnap-x-link-v1 fid=${fid} handle=${handle.toLowerCase()}`;
    const signers = await hypersnap.signers(fid);
    for (const signer of signers) {
      if (await verifyEd25519(signer.key, statement, match[1])) {
        return json(200, { verified: true, fid: String(fid), handle, postUrl: url });
      }
    }
    return json(400, { error: `signature in that post does not match FID ${fid} and @${handle}` });
  },
};
