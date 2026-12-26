import { test } from "node:test";
import assert from "node:assert/strict";
import { ipnsHostConfig, pushTuple, relayIpnsKeys, relayIpnsPush }
  from "../src/ipns-host.js";

const enc = new TextEncoder();
const CID = "bafybeie5dsld74jmoomvnv4ay7bttqwec23igmbpxfq3ueqkkq7wg57m7u";
function nameFromPub(pub) {
  const bytes = new Uint8Array([1, 0x72, 0, 36, 8, 1, 0x12, 32, ...pub]);
  let n = 0n;
  for (const b of bytes) n = n * 256n + BigInt(b);
  return "k" + n.toString(36);
}
async function fixture(env) {
  const kp = await crypto.subtle.generateKey(
    { name: "Ed25519" }, true, ["sign", "verify"]);
  const pub = new Uint8Array(
    await crypto.subtle.exportKey("raw", kp.publicKey));
  const name = nameFromPub(pub);
  const seq = 7, time = Math.floor(Date.now() / 1000);
  const cfg = ipnsHostConfig(env);
  const tuple = enc.encode(pushTuple(cfg, { name, cid: CID, seq, time }));
  let msg = tuple, bindingB64 = "";
  if (env.IPNS_HOST_BINDING_PREFIX) {
    const binding = new Uint8Array(120).fill(3);
    bindingB64 = Buffer.from(binding).toString("base64");
    const digest = new Uint8Array(
      await crypto.subtle.digest("SHA-256", binding));
    const head = enc.encode(env.IPNS_HOST_BINDING_PREFIX);
    msg = new Uint8Array(head.length + digest.length + tuple.length);
    msg.set(head); msg.set(digest, head.length);
    msg.set(tuple, head.length + digest.length);
  }
  const sig = Buffer.from(new Uint8Array(await crypto.subtle.sign(
    { name: "Ed25519" }, kp.privateKey, msg))).toString("base64");
  const form = new FormData();
  form.append("file:index.html",
    new Blob(["<h1>hi</h1>"], { type: "text/html" }), "index.html");
  const headers = { "X-Ipns-Name": name, "X-Ipns-Cid": CID,
    "X-Ipns-Seq": String(seq), "X-Ipns-Time": String(time),
    "X-Ipns-Sig": sig, "X-Ipns-Sig-Extra": "opaque-extra" };
  if (bindingB64) headers["X-Ipns-Binding"] = bindingB64;
  return { name, request: new Request("https://relay.example/push",
    { method: "POST", headers, body: form }) };
}

test("unconfigured and non-https host fail closed", async () => {
  assert.equal(ipnsHostConfig({}), null);
  assert.equal(ipnsHostConfig(
    { IPNS_HOST_BASE: "http://host.example" }), null);
  const keys = await relayIpnsKeys("k51x", {},
    async () => { throw new Error("must not fetch"); });
  assert.equal(keys.status, 501);
});

test("config tuple and header prefix translate push", async () => {
  const env = { IPNS_HOST_BASE: "https://host.example/base",
    IPNS_HOST_PUSH_PATH: "/upload",
    IPNS_HOST_PUSH_TEMPLATE: "push {domain} {name} {cid} {seq} {time}",
    IPNS_HOST_HEADER_PREFIX: "X-Host-" };
  const { name, request } = await fixture(env);
  let seen;
  const out = await relayIpnsPush(request, env, async (url, init) => {
    seen = { url, headers: init.headers };
    return Response.json({ ok: true });
  });
  assert.equal(out.status, 200);
  assert.equal(seen.url, "https://host.example/base/upload");
  assert.equal(seen.headers["X-Host-Name"], name);
  assert.equal(seen.headers["X-Host-Sig-Extra"], "opaque-extra");
});

test("binding only when prefix configured", async () => {
  const env = { IPNS_HOST_BASE: "https://host.example",
    IPNS_HOST_BINDING_PREFIX: "bind-prefix:" };
  const { request } = await fixture(env);
  const ok = await relayIpnsPush(request, env,
    async () => Response.json({ ok: true }));
  assert.equal(ok.status, 200);
  const { request: unconfigured } = await fixture(env);
  const no = await relayIpnsPush(unconfigured,
    { IPNS_HOST_BASE: "https://host.example" },
    async () => Response.json({ ok: true }));
  assert.equal(no.status, 403);
  assert.match(no.body.error, /binding not configured|bad signature/);
});

test("keys 404 normalizes without bound semantics", async () => {
  const env = { IPNS_HOST_BASE: "https://host.example",
    IPNS_HOST_KEYS_PATH: "/lookup/{name}" };
  const { name } = await fixture(env);
  const fresh = await relayIpnsKeys(name, env, async url => {
    assert.equal(url, "https://host.example/lookup/" + name);
    return Response.json({ error: "not found" }, { status: 404 });
  });
  assert.deepEqual(fresh, { status: 200,
    body: { found: false, sequence: 0 } });
  const found = await relayIpnsKeys(name, env,
    async () => Response.json({ sequence: 7 }));
  assert.deepEqual(found.body, { found: true, sequence: 7 });
});
