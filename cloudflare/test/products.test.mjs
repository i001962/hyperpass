import test from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { avatars } from "../src/services/avatars.js";
import { publishing } from "../src/services/publishing.js";
import { socialProof } from "../src/services/social-proof.js";

const json = (status, value) => Response.json(value, { status });
const services = [avatars, socialProof, publishing];
test("only the hosted composition includes optional integrations", async () => {
  const read = name => readFile(new URL("../" + name, import.meta.url), "utf8");
  const core = await read("src/index.js");
  assert.doesNotMatch(core, /from ["']\.\/(services|ipns-)|publish\.twitter|\/api\/pfp/);
  assert.match(core, /export default createRelay\(\)/);
  assert.ok(core.indexOf("await service.handle") > core.indexOf('"/api/submit"'));
  assert.equal(JSON.parse(await read("wrangler.core.jsonc")).main, "src/index.js");
  assert.equal(JSON.parse(await read("wrangler.jsonc")).main, "src/hosted.js");
});
test("service URLs and methods are disjoint from account APIs", () => {
  for (const [method, path, match] of [
    ["GET", "/api/pfp", avatars], ["POST", "/api/x-verify", socialProof],
    ["GET", "/api/ipns-record/name", publishing], ["POST", "/api/ipns-record", publishing],
    ["POST", "/api/ipns-host/push", publishing], ["GET", "/api/ipns-host/keys/name", publishing],
    ["GET", "/api/bundle/1"], ["POST", "/api/submit"], ["GET", "/api/x-verify"],
    ["GET", "/api/ipns-host/push"], ["POST", "/api/pfp"]
  ]) assert.deepEqual(services.filter(s => s.matches(path, method)), match ? [match] : []);
});
test("image bridge is off without an explicit host list", async () => {
  assert.equal((await avatars.handle({ env: {}, json })).status, 404);
});
const PNG = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 1]);
test("image bridge limits output to small raster files from configured hosts", async t => {
  const url = new URL("https://example.org/api/pfp?fid=42");
  const env = { AVATAR_HOSTS: "images.example.org", HYPERSNAP_NODE: "https://node.example.org" };
  let value = "https://images.example.org/photo";
  let type = "image/png", body = PNG;
  t.mock.method(globalThis, "fetch", async (target, opts) => {
    if (String(target).startsWith(env.HYPERSNAP_NODE))
      return Response.json({ messages: [{ data: { userDataBody: { type: "USER_DATA_TYPE_PFP", value } } }] });
    assert.equal(opts.redirect, "manual");
    return new Response(body, { headers: { "content-type": type } });
  });
  const get = () => avatars.handle({ url, env, json });
  const ok = await get();
  assert.equal(ok.status, 200);
  assert.equal(ok.headers.get("x-content-type-options"), "nosniff");
  assert.match(ok.headers.get("content-security-policy"), /sandbox/);
  type = "image/svg+xml";
  assert.equal((await get()).status, 502);
  type = "image/webp"; // claimed type must match magic bytes
  assert.equal((await get()).status, 502);
  type = "image/png";
  body = new Uint8Array(2097153);
  body.set(PNG);
  assert.equal((await get()).status, 502);
  value = "https://unlisted.example.org/photo";
  assert.equal((await get()).status, 403);
});
test("image bridge star mode allows public hosts behind guards", async t => {
  const url = new URL("https://example.org/api/pfp?fid=42");
  const env = { AVATAR_HOSTS: "*", HYPERSNAP_NODE: "https://node.example.org" };
  let value = "https://cdn.anywhere.example/photo.png";
  let redirectTo = null;
  t.mock.method(globalThis, "fetch", async target => {
    const href = String(target);
    if (href.startsWith(env.HYPERSNAP_NODE))
      return Response.json({ messages: [{ data: { userDataBody: { type: "USER_DATA_TYPE_PFP", value } } }] });
    if (redirectTo && href === value)
      return new Response(null, { status: 302, headers: { location: redirectTo } });
    return new Response(PNG, { headers: { "content-type": "image/png" } });
  });
  const get = () => avatars.handle({ url, env, json });
  assert.equal((await get()).status, 200);
  for (const bad of [
    "https://127.0.0.1/photo.png", "https://[::1]/photo.png",
    "https://localhost/photo.png", "https://box.local/photo.png",
    "https://svc.internal/photo.png", "https://example.org./photo.png",
    "http://cdn.example.org/photo.png", "https://user@cdn.example.org/photo.png",
    "https://cdn.example.org:8443/photo.png",
  ]) {
    value = bad;
    assert.equal((await get()).status, 403, bad);
  }
  value = "https://cdn.example.org/photo.png";
  redirectTo = "https://images.other.example/photo.png";
  assert.equal((await get()).status, 200);
  redirectTo = "https://127.0.0.1/photo.png";
  assert.equal((await get()).status, 403);
  redirectTo = "http://images.other.example/photo.png";
  assert.equal((await get()).status, 403);
});
test("publishing reads only its own namespace", async () => {
  const env = { BUNDLES: { getByName(name) {
    assert.equal(name, "ipns:example");
    return { ipnsGet: async () => null };
  } } };
  const request = new Request("https://example.org/api/ipns-record/example");
  const result = await publishing.handle({ request, url: new URL(request.url), env, json });
  assert.deepEqual(await result.json(), { name: "example", published: false, sequence: 0 });
});
test("social proof rejects unrelated URLs before external reads", async () => {
  const res = await socialProof.handle({ json, readJson: async () => ({ url: "invalid" }) });
  assert.equal(res.status, 400);
});
