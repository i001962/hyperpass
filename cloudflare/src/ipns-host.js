// Generic IPNS host adapter. No host, tuple, or header names are
// baked in: deployment config supplies them (see
// docs/ipns-host-adapter.md). Unset IPNS_HOST_BASE fails closed.
// The caller signs the push tuple with the key inside the IPNS
// name; this relay verifies that signature before forwarding, so
// it is not an open upload proxy. The host re-verifies.
import { publicKeyFromIpnsName } from "./ipns-record.js";

const DEFAULT_TEMPLATE =
  "ipns-host-push\n{domain}\n{name}\n{cid}\n{seq}\n{time}";

export function ipnsHostConfig(env = {}) {
  const base = String(env.IPNS_HOST_BASE || "").replace(/\/+$/, "");
  let url = null;
  try { url = new URL(base); } catch { /* unset/invalid */ }
  if (!url || url.protocol !== "https:" || url.username ||
      url.password || url.search || url.hash)
    return null;
  const path = (v, d) => {
    const p = String(v || d);
    return p.startsWith("/") && !p.includes("..") ? p : d;
  };
  return {
    base: url.origin + (url.pathname === "/" ? "" : url.pathname),
    domain: url.hostname,
    pushPath: path(env.IPNS_HOST_PUSH_PATH, "/push"),
    keysPath: path(env.IPNS_HOST_KEYS_PATH, "/keys/{name}"),
    template: String(env.IPNS_HOST_PUSH_TEMPLATE || DEFAULT_TEMPLATE),
    bindingPrefix: String(env.IPNS_HOST_BINDING_PREFIX || ""),
    headerPrefix: /^[A-Za-z0-9-]+-$/.test(
      String(env.IPNS_HOST_HEADER_PREFIX || ""))
      ? String(env.IPNS_HOST_HEADER_PREFIX) : "X-Ipns-",
    maxPush: Math.min(Math.max(
      Number(env.IPNS_HOST_MAX_PUSH) || 8 * 1024 * 1024, 1024),
      64 * 1024 * 1024),
  };
}

export function pushTuple(cfg, { name, cid, seq, time }) {
  return cfg.template
    .replaceAll("{domain}", cfg.domain)
    .replaceAll("{name}", name)
    .replaceAll("{cid}", cid)
    .replaceAll("{seq}", String(seq))
    .replaceAll("{time}", String(time));
}

export async function verifyPushSignature(cfg,
    { name, cid, seq, time, sigB64, bindingB64 }, now = Date.now()) {
  const publicKey = publicKeyFromIpnsName(name || "");
  if (!publicKey || !/^(bafy|Qm)[a-zA-Z0-9]+$/.test(cid || ""))
    return "bad ipns name or cid";
  if (!Number.isSafeInteger(seq) || seq < 1) return "bad sequence";
  if (Math.abs(now / 1000 - time) > 600) return "stale push time";
  let sig;
  try { sig = Uint8Array.from(atob(sigB64 || ""), c => c.charCodeAt(0)); }
  catch { return "bad signature encoding"; }
  if (sig.length !== 64) return "bad signature length";
  const tuple = new TextEncoder().encode(
    pushTuple(cfg, { name, cid, seq, time }));
  let msg = tuple;
  if (bindingB64) {
    if (!cfg.bindingPrefix) return "binding not configured";
    let binding;
    try {
      binding = Uint8Array.from(atob(bindingB64), c => c.charCodeAt(0));
    } catch { return "bad binding encoding"; }
    if (binding.length < 100 || binding.length > 16384)
      return "bad binding";
    const digest = new Uint8Array(
      await crypto.subtle.digest("SHA-256", binding));
    const head = new TextEncoder().encode(cfg.bindingPrefix);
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

export async function relayIpnsPush(request, env, fetchImpl = fetch) {
  const cfg = ipnsHostConfig(env);
  if (!cfg) return { status: 501, body: { error: "ipns host not configured" } };
  const h = k => request.headers.get("X-Ipns-" + k) || "";
  const name = h("Name"), cid = h("Cid");
  const seq = Number(h("Seq")), time = Number(h("Time"));
  const error = await verifyPushSignature(cfg,
    { name, cid, seq, time, sigB64: h("Sig"),
      bindingB64: h("Binding") || undefined });
  if (error) return { status: 403, body: { error } };
  if (Number(request.headers.get("content-length") || 0) > cfg.maxPush)
    return { status: 413, body: { error: "push too large" } };
  const form = await request.formData();
  const out = new FormData();
  let files = 0, bytes = 0;
  for (const [field, value] of form.entries()) {
    if (typeof value === "string") continue;
    if (!/^(file|block):[A-Za-z0-9._/-]+$/.test(field) ||
        field.includes("..")) continue;
    bytes += value.size || 0;
    if (bytes > cfg.maxPush)
      return { status: 413, body: { error: "push too large" } };
    if (++files > 512) return { status: 413, body: { error: "too many files" } };
    out.append(field, value, value.name || field.split("/").pop());
  }
  if (!files) return { status: 400, body: { error: "no files" } };
  const p = cfg.headerPrefix;
  const headers = { [p + "Name"]: name, [p + "Cid"]: cid,
    [p + "Seq"]: String(seq), [p + "Time"]: String(time),
    [p + "Sig"]: h("Sig") };
  if (h("Record")) headers[p + "Record"] = h("Record");
  for (const k of ["Binding", "Sig-Extra", "Succession"])
    if (h(k)) {
      if (h(k).length > 32768)
        return { status: 413, body: { error: "extra header too large" } };
      headers[p + k] = h(k);
    }
  const r = await fetchImpl(cfg.base + cfg.pushPath,
    { method: "POST", headers, body: out });
  const text = (await r.text()).slice(0, 65536);
  let body; try { body = JSON.parse(text); }
  catch { body = { error: text.slice(0, 200) || ("host " + r.status) }; }
  return { status: r.status, body };
}

export async function relayIpnsKeys(name, env, fetchImpl = fetch) {
  const cfg = ipnsHostConfig(env);
  if (!cfg) return { status: 501, body: { error: "ipns host not configured" } };
  if (!publicKeyFromIpnsName(name || ""))
    return { status: 400, body: { error: "bad ipns name" } };
  const r = await fetchImpl(cfg.base +
    cfg.keysPath.replace("{name}", encodeURIComponent(name)));
  const text = (await r.text()).slice(0, 65536);
  let body; try { body = JSON.parse(text); }
  catch { body = { error: text.slice(0, 200) || ("host " + r.status) }; }
  if (r.status === 404)
    return { status: 200, body: { found: false, sequence: 0 } };
  if (r.ok && body && typeof body === "object")
    body = { found: true, ...body };
  return { status: r.status, body };
}
