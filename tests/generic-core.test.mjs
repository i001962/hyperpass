// Generic invariant: no partner/site-cousin vocabulary anywhere
// in tracked text. IPNS/k51 only in the generic adapter + anchor
// surfaces, their tests, and their docs.
// Run: node tests/generic-core.test.mjs
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const files = execFileSync("git", ["ls-files", "-co", "--exclude-standard"],
  { cwd: ROOT, encoding: "utf8" }).trim().split("\n")
  .filter(f => f && !f.startsWith("cloudflare/public/") &&
    !f.includes("node_modules/") &&
    !/\.(png|jpg|jpeg|gif|webp|woff2?|ico|zip)$/i.test(f));
const SELF = new Set(["tests/generic-core.test.mjs",
  "cloudflare/test/generic-pairing.test.mjs",
  "docs/generic-core-audit.md"]);
const IPNS_OK = new Set(["cloudflare/src/ipns-record.js",
  "cloudflare/src/ipns-host.js", "cloudflare/src/index.js",
  "cloudflare/src/app-key-handoff.js",
  "cloudflare/test/ipns-record.test.mjs",
  "cloudflare/test/ipns-host.test.mjs",
  "docs/ipns-host-adapter.md", "cloudflare/wrangler.jsonc",
  "anchor.js", "consent.js", "app-key.js",
  "docs/anchor-grant.md", "docs/delegate-grant.md",
  "docs/native-headless-api.md", "docs/scoped-consents.md",
  "tests/anchor.test.mjs", "tests/consent.test.mjs",
  "tests/app-key.test.mjs", "tests/run.mjs"]);
const BANNED = [/crop\s?top/i, /planet\.json/i, /site\.publish/i,
  /sitePublish/, /sealedSiteLeaf/, /site-delegation/, /site-record/,
  /site-push/, /site-hello/, /site-starter/, /site-key/, /siteSeed/,
  /siteName/, /your site/i, /site key/i, /bound-site/i,
  /settingsSite/, /siteBox/, /existingVault/, /appKeyVault/,
  /renderSite/, /publishHello/, /composer\//, /X-Site-/,
  /hp-site-/, /LEGACY_SITE/, /deriveSite/, /parseSiteKey/];
let failures = 0;
for (const file of files) {
  if (SELF.has(file)) continue;
  let text;
  try { text = readFileSync(join(ROOT, file), "utf8"); }
  catch { continue; }
  if (text.includes("\0")) continue;
  for (const pattern of BANNED)
    if (pattern.test(text)) {
      failures++;
      console.log("FAIL generic:", file, "matches", pattern);
    }
  if (!IPNS_OK.has(file) && /\bk51[0-9a-z]/i.test(text)) {
    failures++;
    console.log("FAIL generic:", file, "k51 outside adapter");
  }
}
console.log(failures ? failures + " FAILURES"
  : "generic-core.test.mjs PASS (" + files.length + " files)");
process.exit(failures ? 1 : 0);
