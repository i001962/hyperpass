// User-copy terminology: one plain name per secret.
// Run: cd tests && node terminology.test.mjs
import fs from "node:fs";
import path from "node:path";
import assert from "node:assert/strict";
import { chromium } from "playwright-core";

const ROOT = path.resolve(import.meta.dirname, "..");
const read = f => fs.readFileSync(path.join(ROOT, f), "utf8");
const pages = ["auth.html", "help.html", "privacy.html", "terms.html", "index.html"];
const copy = Object.fromEntries(pages.map(f => [f, read(f)]));

// Invented or ambiguous user terms stay out. Internal identifiers, API
// paths, and storage keys may keep their historical names.
for (const [file, src] of Object.entries(copy)) {
  assert(!/\bpasscode\b/i.test(src), `${file}: passcode`);
  assert(!/encrypted bundle|bundle backup|bundle copy|bundle record|bundle imported|bundle found|no bundle|Bundle on this device/i.test(src),
    `${file}: bundle in user copy`);
  assert(!/Passphrase \(|Unlock with passphrase|Set a passphrase|Set passphrase|change passphrase|your passphrase|the passphrase|a passphrase|passphrase set/i.test(src),
    `${file}: passphrase in user copy`);
  assert(!/site key PEM|site-key PEM|Export site key \(PEM\)|PEM are saved|PEM saved/i.test(src),
    `${file}: PEM in user copy`);
}

const help = copy["help.html"];
for (const term of ["Passkey", "Encrypted backup", "Backup password",
  "Recovery code", "Seed phrase", "Private key", "Site key file"])
  assert(help.includes(`<dt>${term}</dt>`), `help glossary: ${term}`);
assert(help.includes("One locked file with account and site recovery"));
assert(help.includes("Normal site recovery is inside encrypted backup"));
assert(copy["auth.html"].includes("Save your backup"));
// Renamed Croptop site: stable app id may stay "your-site", display
// name comes from og:site_name/title (SDK) and planet name (starter).
assert(read("hyperpass.js").includes('og:site_name'));
assert(read("site-starter/index.html").includes('appName:"__HP_NAME__"'));
assert(!copy["auth.html"].includes("gets scoped, expiring permission either way"));
assert(!copy["auth.html"].includes("settingsBackupFileDownload"));
assert(help.includes("Not needed for everyday sign-in"));
assert(help.includes("Moving your passkey to another provider"));
assert(help.includes("preserve sign-in but break"));
assert(help.includes("create a fresh passkey on this device"));
assert(help.includes("save your updated backup"));
assert(!/AAL2|Credential Exchange|CXF|CXP/.test(help), "help: standards claim");
assert(!/userVerification:\s*"(preferred|discouraged)"/.test(copy["auth.html"]),
  "auth: UV downgrade");
assert((copy["auth.html"].match(/userVerification:\s*"required"/g) || []).length >= 4,
  "auth: UV required on get/create");
assert(copy["auth.html"].includes("Continue with backup password"));
assert(copy["auth.html"].includes("Import encrypted backup"));
assert(copy["auth.html"].includes("Export seed phrase for another wallet or client"));
assert(copy["index.html"].includes("encrypted backup"));
// Google-connect framing: caller prominent, account is the user's
// Hypersnap ID in Hyperpass, never an ID for the calling site.
assert(!/separate ID for|creates a separate ID for|wants to use your Hyperpass|your Hyperpass ID|your Hyperpass account/.test(copy["auth.html"]),
  "auth: ID-for-app framing");
assert(copy["auth.html"].includes("Powered by Hyperpass"));
assert(copy["auth.html"].includes("Your passkey unlocks your encrypted backup"));
assert(!copy["auth.html"].includes("Hyperpass wallet"));
assert(copy["auth.html"].includes("Continue to "));

// Signer-storage docs must match v1415 code: app origin holds a
// sealed leaf v3 reference, auth origin holds the non-extractable
// CryptoKey, and neither localStorage copy contains a raw seed.
const readme = read("README.md");
const security = read("SECURITY-BACKLOG.md");
const sdk = read("hyperpass.js");
for (const [file, src] of [["README.md", readme],
  ["SECURITY-BACKLOG.md", security], ["hyperpass.js", sdk]]) {
  assert(!/signer seed is returned to the app/i.test(src),
    `${file}: stale app-origin signer seed claim`);
  assert(!/stored by the SDK in the app origin's\s+localStorage/i.test(src),
    `${file}: stale app-origin localStorage seed claim`);
  assert(!/encrypts the scoped app signer seed/i.test(src),
    `${file}: stale encrypted-seed leaf claim`);
}
assert(readme.includes("sealed leaf v3 in the"));
assert(readme.includes("non-extractable CryptoKey in IndexedDB on the Hyperpass origin"));
assert(security.includes("sealed leaf v3 signer reference, never a raw seed"));
assert(sdk.includes("signer-reference leaf (v3, no raw seed)"));

// Glossary fits one mobile screen without horizontal overflow.
const browser = await chromium.launch();
try {
  const page = await browser.newPage({ viewport: { width: 390, height: 844 } });
  const errors = [];
  page.on("pageerror", e => errors.push(e.message));
  await page.goto("file://" + path.join(ROOT, "help.html"));
  const layout = await page.evaluate(() => ({
    terms: document.querySelectorAll("dt").length,
    overflow: document.documentElement.scrollWidth > innerWidth,
    glossaryBottom: document.querySelector("dl").getBoundingClientRect().bottom,
  }));
  assert.equal(layout.terms, 7);
  assert.equal(layout.overflow, false);
  assert(layout.glossaryBottom <= 844, `glossary bottom ${layout.glossaryBottom}`);
  assert.deepEqual(errors, []);
  const shotDir = path.join(process.env.HOME, "workspace/your_files/croptop-extensions");
  fs.mkdirSync(shotDir, { recursive: true });
  await page.screenshot({ path: path.join(shotDir, "hyperpass-help-glossary-mobile.png") });
} finally {
  await browser.close();
}
console.log("terminology.test.mjs PASS");
