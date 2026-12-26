// Relay a signed starter-site push to the site host. The browser
// cannot push directly (host sends no CORS headers), so the auth
// page signs the host push tuple and this Worker verifies that
// signature against the site name before forwarding, which keeps
// the relay from being an open upload proxy. The host re-verifies.
// Client headers are generic X-Site-*; translation to the host's
// own header names happens only here, at the host boundary.
import { publicKeyFromIpnsName } from "./site-record.js";

const HOST = "https://crop.top";
const MAX_PUSH = 8 * 1024 * 1024;

export async function verifyPushSignature(
  { ipns, cid, seq, time, sigB64, bindingB64 }) {
  const publicKey = publicKeyFromIpnsName(ipns || "");
  if (!publicKey || !/^(bafy|Qm)[a-zA-Z0-9]+$/.test(cid || ""))
    return "bad ipns name or cid";
  if (!Number.isSafeInteger(seq) || seq < 1) return "bad sequence";
  if (Math.abs(Date.now() / 1000 - time) > 600) return "stale push time";
  let sig;
  try { sig = Uint8Array.from(atob(sigB64 || ""), c => c.charCodeAt(0)); }
  catch { return "bad signature encoding"; }
  if (sig.length !== 64) return "bad signature length";
  const tuple = new TextEncoder().encode(
    `croptop-push\ncrop.top\n${ipns}\n${cid}\n${seq}\n${time}`);
  // Bound sites sign the authorization payload instead of the bare
  // tuple: "croptop-site-auth-v1\0" || sha256(binding) || tuple.
  // The host verifies the ML-DSA co-signature; we verify the
  // Ed25519 half so the relay is not an open upload proxy.
  let msg = tuple;
  if (bindingB64) {
    let binding;
    try {
      binding = Uint8Array.from(atob(bindingB64), c => c.charCodeAt(0));
    } catch { return "bad binding encoding"; }
    if (binding.length < 100 || binding.length > 16384)
      return "bad binding";
    const digest = new Uint8Array(
      await crypto.subtle.digest("SHA-256", binding));
    const head = new TextEncoder().encode("croptop-site-auth-v1\0");
    msg = new Uint8Array(head.length + digest.length + tuple.length);
    msg.set(head); msg.set(digest, head.length);
    msg.set(tuple, head.length + digest.length);
  }
  try {
    const key = await crypto.subtle.importKey("raw", publicKey,
      { name: "Ed25519" }, false, ["verify"]);
    return await crypto.subtle.verify({ name: "Ed25519" }, key, sig, msg)
      ? null : "bad signature";
  } catch { return "bad signature"; }
}

export async function relaySitePush(request, fetchImpl = fetch) {
  const h = k => request.headers.get("X-Site-" + k) || "";
  const ipns = h("Ipns"), cid = h("Cid");
  const seq = Number(h("Seq")), time = Number(h("Time"));
  const error = await verifyPushSignature(
    { ipns, cid, seq, time, sigB64: h("Sig"),
      bindingB64: h("Binding") || undefined });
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
  // Bound-site co-signature headers ride along untouched; the host
  // is the verifier for the ML-DSA half.
  for (const k of ["Binding", "Sig-MLDSA", "Succession"])
    if (h(k)) headers["X-Croptop-" + k] = h(k);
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
  // Host has never seen this name (fresh site): expected, not an
  // error. Answer 200 found:false so first publish logs no 404.
  if (r.status === 404)
    return { status: 200, body: { found: false, bound: false, sequence: 0 } };
  if (r.ok) body = { found: true, ...body };
  return { status: r.status, body };
}
