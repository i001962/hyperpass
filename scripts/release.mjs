import { readFile, writeFile } from "node:fs/promises";
import { createHash, verify } from "node:crypto";
import { buildOfflinePage } from "../recovery/page.mjs";
const path = name => new URL("../" + name, import.meta.url);
const read = name => readFile(path(name), "utf8");
const digest = (data, algo = "sha256", format = "hex") =>
  createHash(algo).update(data).digest(format);
export const manifestPath = path(".well-known/hyperpass-manifest.json");
const files = ["auth.html", "confirm-export.html", "hyperpass.js", "auth-crypto.js", "account-backup.js", "hypersnap.js",
  "pako.js", "app-key.js", "consent.js", "anchor.js", "qrcode.min.js",
  "bip39.js", "byo-wallet.js", "hyperpass-recovery.download"];

export function canonical(m) {
  return JSON.stringify({
    format: 2, alg: "Ed25519", version: m.version, issued: m.issued,
    files: Object.entries(m.files).sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0)
  });
}
export async function hashes() {
  const result = {};
  for (const file of files)
    result[file] = "sha256:" + digest(file === "hyperpass-recovery.download"
      ? await buildOfflinePage() : await readFile(path(file)));
  return result;
}
export async function pins(write = false) {
  const auth = await read("auth.html");
  const sdk = await read("hyperpass.js");
  const pin = 'let authHash = "' + digest(auth) + '"';
  if (!/let authHash = "[a-f0-9]{64}"/.test(sdk)) throw Error("missing SDK pin");
  const next = sdk.replace(/let authHash = "[a-f0-9]{64}"/, pin);
  const sri = "sha384-" + digest(next, "sha384", "base64");
  const docs = await read("README.md");
  const updated = docs.replace(/integrity="sha384-[A-Za-z0-9+/=]+"/g,
    'integrity="' + sri + '"');
  if (!updated.includes(sri)) throw Error("missing SDK integrity example");
  if (write) {
    await writeFile(path("hyperpass.js"), next);
    await writeFile(path("INTEGRITY.txt"), sri + "\n");
    await writeFile(path("README.md"), updated);
  } else if (sdk !== next || (await read("INTEGRITY.txt")).trim() !== sri ||
             docs !== updated) throw Error("stale SDK or README pins");
  for (const [, src] of auth.matchAll(/<script\b[^>]*\bsrc=["']([^"']+)["']/gi))
    if (!files.includes(src)) throw Error("unlisted signer script " + src);
}
export async function check(publicKey) {
  await pins();
  const m = JSON.parse(await readFile(manifestPath, "utf8"));
  if (m.format !== 2 || m.alg !== "Ed25519" || !m.version || !Date.parse(m.issued))
    throw Error("invalid release metadata");
  if (canonical(m) !== canonical({ ...m, files: await hashes() }))
    throw Error("stale manifest");
  if (publicKey && (!m.sig || !verify(null, Buffer.from(canonical(m)), publicKey,
      Buffer.from(m.sig, "base64")))) throw Error("signed release required");
  return m.version;
}
