import { copyFile, cp, mkdir, readFile, rm, writeFile } from "node:fs/promises";
import { createHash } from "node:crypto";
import path from "node:path";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, "../..");
const publicDir = path.resolve(here, "../public");
const assets = [
  "index.html", "auth.html", "confirm-export.html", "sdk-demo.html", "help.html",
  "privacy.html", "terms.html", "hyperpass.js", "byo-wallet.js",
  "auth-crypto.js", "account-backup.js", "hypersnap.js", "bip39.js", "qrcode.min.js",
  "pako.js", "app-key.js", "consent.js", "anchor.js",
  "player.png", "og.png", "logo.jpg", "logo.svg", "logo-inverse.svg",
  "favicon.svg", "favicon.png", "favicon.ico", "apple-touch-icon.png",
  "icon-192.png", "icon-512.png", "avatar.png",
];

await rm(publicDir, { recursive: true, force: true });
await mkdir(publicDir, { recursive: true });
for (const asset of assets) {
  await copyFile(path.join(root, asset), path.join(publicDir, asset));
}
await cp(path.join(root, "brand"), path.join(publicDir, "brand"),
  { recursive: true });
await mkdir(path.join(publicDir, ".well-known"), { recursive: true });
await copyFile(path.join(root, ".well-known/hyperpass-manifest.json"),
  path.join(publicDir, ".well-known/hyperpass-manifest.json"));
// CSP: inline scripts/styles are allowed by exact SHA-256 hash,
// never 'unsafe-inline' for scripts. Hashes are computed from the
// shipped HTML at build time, so a code change cannot silently
// drift from the policy. Style attributes still need
// style-src-attr 'unsafe-inline' (presentation only). Blob workers
// are the PoW miner. frame-ancestors https: http: deliberately: any web app
// origin must be able to embed the SDK consent modal (bare *
// excludes https ancestors of an http parent in Chrome); origin
// binding and consent copy are the trust boundary there.
const inlineHashes = async (files, tag) => {
  const hashes = new Set();
  const re = new RegExp("<" + tag + "(?:\\s[^>]*)?>([\\s\\S]*?)</" + tag + ">", "g");
  for (const file of files) {
    const html = await readFile(path.join(root, file), "utf8");
    for (const m of html.matchAll(re)) {
      if (!m[1].trim()) continue;
      hashes.add("'sha256-" +
        createHash("sha256").update(m[1]).digest("base64") + "'");
    }
  }
  return [...hashes].join(" ");
};
const htmlFiles = ["confirm-export.html", "index.html", "auth.html", "sdk-demo.html",
  "help.html", "privacy.html", "terms.html"];
const scriptHashes = await inlineHashes(htmlFiles, "script");
const styleHashes = await inlineHashes(htmlFiles, "style");
await writeFile(path.join(publicDir, "_headers"), `/*
  Access-Control-Allow-Origin: *
  Content-Security-Policy: default-src 'self'; script-src 'self' blob: ${scriptHashes}; worker-src blob:; style-src 'self' ${styleHashes}; style-src-attr 'unsafe-inline'; img-src 'self' data: https:; connect-src 'self' https: wss:; frame-ancestors https: http:; object-src 'none'; base-uri 'none'; form-action 'none'
  X-Content-Type-Options: nosniff
  Permissions-Policy: publickey-credentials-get=*, publickey-credentials-create=*, web-share=*
  Referrer-Policy: no-referrer
  Cache-Control: no-cache, no-transform
/*.html
  Cache-Control: no-store
/*.js
  Cache-Control: no-store
/auth
  Cache-Control: no-store
`);
console.log(`copied ${assets.length} public assets`);
