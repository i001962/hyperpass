// Generic-core invariant (Kevin, Dec 26: no backward compat).
// Core identity/consent/app-key surface, SDK, docs, and examples
// carry no partner names, partner endpoints, or legacy bridge
// pairs. Site-cousin modules (site-*.js, composer, worker
// site-push host adapter, site-starter) are the allowlisted
// boundary where site/PEM/IPNS vocabulary lives; see
// docs/generic-core-audit.md.
import { readFileSync, readdirSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const CORE = [
  "app-key.js", "consent.js", "pako.js", "hyperpass.js",
  "byo-wallet.js", "auth-crypto.js", "hypersnap.js",
  "docs/scoped-consents.md", "docs/ftue-pairing-states.md",
  "docs/native-headless-api.md", "docs/pako.md",
  "README.md", "help.html", "index.html",
  ...readdirSync(join(ROOT, "examples")).map(f => "examples/" + f),
];
const BANNED = [/croptop/i, /crop\.top/i, /planet\.json/i,
  /X-Croptop-/i, /croptop:review/i, /croptop:result/i];
let failures = 0;
for (const file of CORE) {
  const text = readFileSync(join(ROOT, file), "utf8");
  for (const pattern of BANNED)
    if (pattern.test(text)) {
      failures++;
      console.log("FAIL generic core:", file, "matches", pattern);
    }
}
// auth.html is the account surface: site-cousin vocabulary is
// allowed there, partner names and legacy bridge pairs are not.
const auth = readFileSync(join(ROOT, "auth.html"), "utf8");
for (const pattern of [/croptop:review/i, /croptop:result/i,
    /X-Croptop-/i, /for Croptop/i, /croptop adopt/i])
  if (pattern.test(auth)) {
    failures++;
    console.log("FAIL generic auth:", pattern);
  }
console.log(failures ? failures + " FAILURES"
  : "generic-core.test.mjs PASS (" + CORE.length + " files)");
process.exit(failures ? 1 : 0);
