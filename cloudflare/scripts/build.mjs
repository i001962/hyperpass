import { copyFile, cp, mkdir, rm, writeFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, "../..");
const publicDir = path.resolve(here, "../public");
const assets = [
  "index.html", "auth.html", "sdk-demo.html", "help.html",
  "privacy.html", "terms.html", "hyperpass.js",
  "auth-crypto.js", "hypersnap.js", "bip39.js", "qrcode.min.js",
  "site-key.js", "site-mldsa.js", "site-starter.js", "site-delegation.js",
  "site-bound.js", "ml-dsa65.js",
  "player.png", "og.png", "logo.jpg", "logo.svg", "logo-inverse.svg",
  "favicon.svg", "favicon.png", "favicon.ico", "apple-touch-icon.png",
  "icon-192.png", "icon-512.png", "avatar.png",
];

// The Worker imports its own copy of the delegation module; sync it
// from the root canonical file so a deploy can never drift.
await copyFile(path.join(root, "site-delegation.js"),
  path.resolve(here, "../src/site-delegation.js"));
await rm(publicDir, { recursive: true, force: true });
await mkdir(publicDir, { recursive: true });
for (const asset of assets) {
  await copyFile(path.join(root, asset), path.join(publicDir, asset));
}
await cp(path.join(root, "brand"), path.join(publicDir, "brand"),
  { recursive: true });
await cp(path.join(root, "composer"), path.join(publicDir, "composer"),
  { recursive: true });
await cp(path.join(root, "site-starter"), path.join(publicDir, "site-starter"),
  { recursive: true }).catch(() => {}); // binary assets may be absent in git; auth falls back to gateway source
await mkdir(path.join(publicDir, ".well-known"), { recursive: true });
await copyFile(path.join(root, ".well-known/hyperpass-manifest.json"),
  path.join(publicDir, ".well-known/hyperpass-manifest.json"));
await writeFile(path.join(publicDir, "_headers"), `/*
  Access-Control-Allow-Origin: *
  Content-Security-Policy: default-src 'self'; script-src 'self' 'unsafe-inline' blob:; worker-src blob:; style-src 'self' 'unsafe-inline'; img-src 'self' data: https:; connect-src 'self' https:; frame-ancestors *; base-uri 'none'; form-action 'none'
  X-Content-Type-Options: nosniff
  Permissions-Policy: publickey-credentials-get=*, publickey-credentials-create=*
  Referrer-Policy: no-referrer
  Cache-Control: no-cache, no-transform
/*.html
  Cache-Control: no-store
/*.js
  Cache-Control: no-store
/composer/*
  Cache-Control: no-store
/auth
  Cache-Control: no-store
`);
console.log(`copied ${assets.length} public assets`);
