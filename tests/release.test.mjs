import { test } from "node:test";
import assert from "node:assert/strict";
import { generateKeyPairSync, sign } from "node:crypto";
import { readFile } from "node:fs/promises";
import { canonical, hashes, check } from "../scripts/release.mjs";
const sdk = await readFile(new URL("../hyperpass.js", import.meta.url), "utf8");
const page = await readFile(new URL("../auth.html", import.meta.url));
const pin = sdk.match(/let authHash = "([0-9a-f]{64})"/)[1];
const { publicKey, privateKey } = generateKeyPairSync("ed25519");
const key = publicKey.export({ format: "jwk" }).x;
const manifest = { format: 2, alg: "Ed25519", version: "test", issued: new Date().toISOString(),
  files: await hashes() };
const signed = m => ({ ...m, sig: sign(null, Buffer.from(canonical(m)), privateKey).toString("base64") });
const source = sdk.slice(sdk.indexOf("async function verifySignerPage()"),
  sdk.indexOf("\n  }", sdk.indexOf("async function verifySignerPage()")) + 4);
const evaluate = new Function("manifestKey", "authHash", "fetch",
  'let authVerified = null, origin = "https://example.org";' + source + ';return verifySignerPage()');
const run = (m, hash = pin) => evaluate(Buffer.from(key, "base64url").toString("base64"), hash,
  async url => url.endsWith(".json") ? Response.json(m) : new Response(page));

test("SDK and offline signer agree on all release entries independent of insertion order", async () => {
  const m = signed(manifest);
  m.files = Object.fromEntries(Object.entries(m.files).reverse());
  assert.equal(await run(m), true);
});
test("SDK requires the signed file list and its own page pin", async () => {
  const m = signed(manifest);
  await assert.rejects(run(manifest), /unsigned/);
  await assert.rejects(run(m, null), /requires/);
  await assert.rejects(run(m, "0".repeat(64)), /pinned/);
  for (const name of Object.keys(m.files)) {
    const changed = structuredClone(m);
    delete changed.files[name];
    await assert.rejects(run(changed), /invalid/);
  }
});
test("production verification rejects a release without the trusted signature", async () => {
  await assert.rejects(check(publicKey), /signed release required/);
});
