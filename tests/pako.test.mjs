// Pako v0.1 vectors: create, unlock password/PRF, add item,
// consent release, unknown extension preserve, revoke, rotate,
// merge, tamper. Run: node tests/pako.test.mjs
import { createRequire } from "node:module";
const Pako = createRequire(import.meta.url)("../pako.js");
let failures = 0;
const check = (name, ok, extra = "") => {
  console.log((ok ? "PASS " : "FAIL ") + name + (extra ? " " + extra : ""));
  if (!ok) failures++;
};
const now = 1798156800;
const prf = new Uint8Array(32).fill(7);
const owner = { type: "hypersnap-fid", fid: 4294967451,
  custody: "0x1111111111111111111111111111111111111111", proof: "custody-sig" };

const env = await Pako.create({
  owner, now,
  unlock: [
    { kind: "password", secret: "correct horse battery staple 42", iterations: 1000 },
    { kind: "passkey-prf", secret: prf, credential_id: "Y3JlZA" },
    { kind: "recovery-code", secret: "AAAA-BBBB-CCCC-DDDD", iterations: 1000 },
  ],
  core: { signers: [{ id: "sgn_phone", label: "Phone", kind: "ed25519",
    public_key: "abc", scope: ["cast"], created: now, expires: now + 86400,
    revoked: false }], consents: [] },
  items: [
    { id: "itm_custody", app: "hyperpass", type: "custody-seed", version: 1,
      label: "Custody", export_policy: "sealed-only",
      payload: { seed: "sealed..." } },
    { app: "stupid-trust", type: "group-secret", version: 1,
      label: "Family", payload: { secret: "s3cret" } },
    { app: "com.example.unknown", type: "mystery", version: 9,
      label: "???", payload: { x: [1, 2, 3] } },
  ],
});
check("envelope shape", env.pako === 1 && env.suite === Pako.SUITE &&
  env.bundle_id.startsWith("bnd_") && env.bundle_id.length === 30);
check("labels not in headers", !JSON.stringify(env.items).includes("Family"));
check("manifest verifies", await Pako.verifyManifest(env));

const byPass = await Pako.unlock(env,
  { kind: "password", secret: "correct horse battery staple 42" });
check("unlock password", byPass.core.signers[0].id === "sgn_phone" &&
  byPass.items.length === 3);
const byPrf = await Pako.unlock(env,
  { kind: "passkey-prf", secret: prf, credential_id: "Y3JlZA" });
check("unlock PRF", byPrf.items.some(i => i.label === "Family"));
const byCode = await Pako.unlock(env,
  { kind: "recovery-code", secret: "AAAA-BBBB-CCCC-DDDD" });
check("unlock recovery code", byCode.core.consents.length === 0);
await Pako.unlock(env, { kind: "password", secret: "wrong" })
  .then(() => check("wrong password rejected", false),
    e => check("wrong password rejected", e.code === "decrypt_failed"));

// Consent-gated release: only own item, only with live consent.
const family = byPass.items.find(i => i.app === "stupid-trust");
try { Pako.releaseItem(byPass, "stupid-trust", family.id, "read", now);
  check("release without consent refused", false);
} catch (e) { check("release without consent refused", e.code === "revoked"); }
const consent = Pako.grantConsent(byPass.core,
  { app: "stupid-trust", item_id: family.id, action: "read",
    until: now + 3600 }, now);
const released = Pako.releaseItem(byPass, "stupid-trust", family.id, "read", now);
check("release with consent", released.payload.secret === "s3cret" &&
  released.consent_id === consent.id);
try { Pako.releaseItem(byPass, "example-app", family.id, "read", now);
  check("release to other app refused", false);
} catch (e) { check("release to other app refused", e.code === "revoked"); }

// Add item + revoke consent/signer, reseal, unknown preserved byte-identical.
const unknownBefore = JSON.stringify(
  env.items.find(i => i.app === "com.example.unknown"));
await Pako.addItem(env, byPass,
  { app: "example-app", type: "thing", version: 1, label: "Example thing",
    payload: { secret: "opaque" } }, now + 10);
Pako.revokeConsent(byPass.core, consent.id, now + 10);
Pako.revokeSigner(byPass.core, "sgn_phone", now + 10);
await Pako.reseal(env, byPass, { now: now + 10 });
check("unknown extension preserved encrypted",
  JSON.stringify(env.items.find(i => i.app === "com.example.unknown")) === unknownBefore);
const reopened = await Pako.unlock(env,
  { kind: "password", secret: "correct horse battery staple 42" });
check("add item roundtrip", reopened.items.some(i => i.label === "Example thing"));
check("revoked consent/signer persist",
  reopened.core.consents[0].revoked && reopened.core.signers[0].revoked);
try { Pako.releaseItem(reopened, "stupid-trust", family.id, "read", now + 20);
  check("revoked consent blocks release", false);
} catch (e) { check("revoked consent blocks release", e.code === "revoked"); }

// Tombstone + merge: newer tombstone beats active.
const fork = JSON.parse(JSON.stringify(env));
await Pako.tombstoneItem(env, reopened, family.id, now + 30);
const merged = Pako.merge(fork, env);
check("merge tombstone wins",
  merged.items.find(i => i.id === family.id).tombstone === true);

// Tamper: flipped ciphertext fails manifest.
const tampered = JSON.parse(JSON.stringify(env));
tampered.items[0].ciphertext =
  (tampered.items[0].ciphertext[0] === "A" ? "B" : "A") +
  tampered.items[0].ciphertext.slice(1);
await Pako.unlock(tampered, { kind: "password", secret: "x" })
  .then(() => check("tamper rejected", false),
    e => check("tamper rejected", e.code === "bad_proof"));

// Recovery rotate: new bundle/admin key, signers revoked, items survive,
// old password dead.
const rotated = await Pako.rotate(env, reopened,
  [{ kind: "password", secret: "new passphrase after recovery 99",
     iterations: 1000 }], now + 40);
check("rotate keeps bundle id + owner",
  rotated.bundle_id === env.bundle_id && rotated.owner.fid === owner.fid);
const afterRotate = await Pako.unlock(rotated,
  { kind: "password", secret: "new passphrase after recovery 99" });
check("rotate items survive, signers revoked",
  afterRotate.items.some(i => i.label === "Example thing") &&
  afterRotate.core.signers.every(s => s.revoked));
await Pako.unlock(rotated,
  { kind: "password", secret: "correct horse battery staple 42" })
  .then(() => check("old unlock dead after rotate", false),
    e => check("old unlock dead after rotate", e.code === "decrypt_failed"));

// JCS: key order + float rejection.
check("jcs canonical", Pako.jcs({ b: 1, a: "x" }) === '{"a":"x","b":1}');
try { Pako.jcs({ a: 1.5 }); check("jcs rejects floats", false); }
catch (e) { check("jcs rejects floats", e.code === "bad_version"); }

console.log(failures ? failures + " FAILURES" : "ALL PASS");
process.exit(failures ? 1 : 0);
