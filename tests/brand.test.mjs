// Brand kit regression: assets in repo, OG exact copy/meta, build ships them.
// Run: node tests/brand.test.mjs
import { readFileSync, existsSync, statSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
let failures = 0;
const check = (name, ok) => {
  console.log((ok ? "PASS " : "FAIL ") + name);
  if (!ok) failures++;
};
const pngSize = (p) => {
  const b = readFileSync(p);
  return [b.readUInt32BE(16), b.readUInt32BE(20)];
};

const assets = [
  "brand/hyperpass-brandkit-v1.1.jpg", "brand/BRAND.md", "brand/generate.py",
  "brand/mark-black.svg", "brand/mark-black.png",
  "brand/mark-white.svg", "brand/mark-white.png",
  "brand/app-icon-dark.svg", "brand/app-icon-dark-512.png",
  "brand/app-icon-light.svg", "brand/app-icon-light-512.png",
  "brand/avatar-dark.svg", "brand/avatar-dark-512.png",
  "brand/avatar-light.svg", "brand/avatar-light-512.png",
  "brand/favicon-16.png", "brand/favicon-32.png", "brand/favicon.ico",
  "brand/lockup-dark.svg", "brand/lockup-dark.png",
  "brand/lockup-light.svg", "brand/lockup-light.png",
  "brand/og.png", "og.png", "favicon.ico", "favicon.svg", "favicon.png",
  "apple-touch-icon.png", "icon-192.png", "icon-512.png", "avatar.png",
  "logo.svg", "logo-inverse.svg",
];
for (const a of assets) {
  const p = path.join(root, a);
  check(`asset ${a}`, existsSync(p) && statSync(p).size > 100);
}
check("og.png 1200x630", pngSize(path.join(root, "og.png")).join("x") === "1200x630");
check("brand og matches root og",
  readFileSync(path.join(root, "og.png")).equals(readFileSync(path.join(root, "brand/og.png"))));
check("lockup-dark 1600x480", pngSize(path.join(root, "brand/lockup-dark.png")).join("x") === "1600x480");
check("lockup-light 1600x480", pngSize(path.join(root, "brand/lockup-light.png")).join("x") === "1600x480");
check("app-icon-light 512", pngSize(path.join(root, "brand/app-icon-light-512.png")).join("x") === "512x512");

const brand = readFileSync(path.join(root, "brand/BRAND.md"), "utf8");
for (const line of ["Hyperpass", "Sign in with your passkey.", "One ID for every Hypersnap app.",
                    "#0E1013", "#181B20", "#8E95A2", "#10B981", "Inter", "JetBrains Mono"])
  check(`BRAND.md has ${line}`, brand.includes(line));

for (const page of ["index.html", "help.html", "privacy.html", "terms.html", "sdk-demo.html"]) {
  const s = readFileSync(path.join(root, page), "utf8");
  check(`${page} og:image absolute og.png`,
    s.includes('property="og:image" content="https://hyperpass.castrater.xyz/og.png"'));
  check(`${page} og copy`, s.includes("Sign in with your passkey. One ID for every Hypersnap app."));
}
for (const page of ["index.html", "auth.html", "sdk-demo.html"]) {
  const s = readFileSync(path.join(root, page), "utf8");
  check(`${page} light mark is black logo`,
    s.includes('class="mark-light" src="/logo.svg"'));
  check(`${page} dark mark is white logo`,
    s.includes('class="mark-dark" src="/logo-inverse.svg"'));
}
const build = readFileSync(path.join(root, "cloudflare/scripts/build.mjs"), "utf8");
check("build ships brand dir", build.includes('"brand"'));
check("build ships favicon.ico", build.includes('"favicon.ico"'));

console.log(failures ? failures + " FAILURES" : "ALL PASS");
process.exit(failures ? 1 : 0);
