// Relay a signed starter-site push to the crop.top host. The browser
// cannot push directly (crop.top sends no CORS headers), so the auth
// page signs croptop-push for domain crop.top and this Worker verifies
// that signature against the k51 name before forwarding, which keeps
// the relay from being an open upload proxy. The host re-verifies.
import { publicKeyFromIpnsName } from "./site-record.js";

const HOST = "https://crop.top";
const MAX_PUSH = 8 * 1024 * 1024;

export async function verifyPushSignature({ ipns, cid, seq, time, sigB64 }) {
  const publicKey = publicKeyFromIpnsName(ipns || "");
  if (!publicKey || !/^(bafy|Qm)[a-zA-Z0-9]+$/.test(cid || ""))
    return "bad ipns name or cid";
  if (!Number.isSafeInteger(seq) || seq < 1) return "bad sequence";
  if (Math.abs(Date.now() / 1000 - time) > 600) return "stale push time";
  let sig;
  try { sig = Uint8Array.from(atob(sigB64 || ""), c => c.charCodeAt(0)); }
  catch { return "bad signature encoding"; }
  if (sig.length !== 64) return "bad signature length";
  const msg = new TextEncoder().encode(
    `croptop-push\ncrop.top\n${ipns}\n${cid}\n${seq}\n${time}`);
  try {
    const key = await crypto.subtle.importKey("raw", publicKey,
      { name: "Ed25519" }, false, ["verify"]);
    return await crypto.subtle.verify({ name: "Ed25519" }, key, sig, msg)
      ? null : "bad signature";
  } catch { return "bad signature"; }
}

export async function relaySitePush(request, fetchImpl = fetch) {
  const h = k => request.headers.get("X-Croptop-" + k) || "";
  const ipns = h("Ipns"), cid = h("Cid");
  const seq = Number(h("Seq")), time = Number(h("Time"));
  const error = await verifyPushSignature(
    { ipns, cid, seq, time, sigB64: h("Sig") });
  if (error) return { status: 403, body: { error } };
  if (Number(request.headers.get("content-length") || 0) > MAX_PUSH)
    return { status: 413, body: { error: "push too large" } };
  const form = await request.formData();
  const out = new FormData();
  let files = 0;
  for (const [field, value] of form.entries()) {
    if (typeof value === "string") continue;
    if (!field.startsWith("file:") && !field.startsWith("block:")) continue;
    out.append(field, value, value.name || field.slice(5).split("/").pop());
    if (field.startsWith("file:")) files++;
  }
  if (!files) return { status: 400, body: { error: "no files" } };
  const headers = { "X-Croptop-Ipns": ipns, "X-Croptop-Cid": cid,
    "X-Croptop-Seq": String(seq), "X-Croptop-Time": String(time),
    "X-Croptop-Sig": h("Sig") };
  if (h("Record")) headers["X-Croptop-Record"] = h("Record");
  const r = await fetchImpl(HOST + "/v0/host/push",
    { method: "POST", headers, body: out });
  const text = await r.text();
  let body; try { body = JSON.parse(text); }
  catch { body = { error: text.slice(0, 200) || ("host " + r.status) }; }
  return { status: r.status, body };
}

export async function relayHostKeys(name, fetchImpl = fetch) {
  if (!publicKeyFromIpnsName(name || ""))
    return { status: 400, body: { error: "bad site name" } };
  const r = await fetchImpl(HOST + "/v0/host/keys/" + name);
  const text = await r.text();
  let body; try { body = JSON.parse(text); }
  catch { body = { error: text.slice(0, 200) || ("host " + r.status) }; }
  return { status: r.status, body };
}
