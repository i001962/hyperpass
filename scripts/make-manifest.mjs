// Build .well-known/hyperpass-manifest.json for a release.
// Unsigned by default (dev channel). To sign a release, set
// HYPERPASS_RELEASE_KEY to a path containing a PKCS8 Ed25519 private
// key in PEM form, held by the release signer, never in this repo.
import { createHash, createPrivateKey, sign } from "node:crypto";
import { readFile, writeFile, mkdir } from "node:fs/promises";

const files = ["auth.html", "hyperpass.js", "auth-crypto.js", "hypersnap.js", "site-key.js", "pako.js", "app-key.js", "consent.js"];
const hashes = {};
for (const f of files) {
  const data = await readFile(new URL("../" + f, import.meta.url));
  hashes[f] = "sha256:" + createHash("sha256").update(data).digest("hex");
}
const version = process.argv[2] || "dev";
const manifest = { version, files: hashes, issued: new Date().toISOString() };
const canonical = JSON.stringify(manifest, Object.keys(manifest).sort());
if (process.env.HYPERPASS_RELEASE_KEY) {
  const pem = await readFile(process.env.HYPERPASS_RELEASE_KEY, "utf8");
  const key = createPrivateKey(pem);
  manifest.sig = sign(null, Buffer.from(canonical), key).toString("base64");
  manifest.alg = "Ed25519";
}
await mkdir(new URL("../.well-known", import.meta.url), { recursive: true });
await writeFile(new URL("../.well-known/hyperpass-manifest.json", import.meta.url),
  JSON.stringify(manifest, null, 2) + "\n");
console.log(manifest.sig ? "signed manifest" : "unsigned dev manifest", version);
