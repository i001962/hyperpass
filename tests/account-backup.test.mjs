import { test } from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { createRequire } from "node:module";
const require = createRequire(import.meta.url);
const A = require("../auth-crypto.js");
const Backup = require("../account-backup.js");
const page = await readFile(new URL("../auth.html", import.meta.url), "utf8");
const extract = (name, next) => page.slice(page.indexOf("async function " + name + "("),
  page.indexOf("async function " + next + "("));
const opens = new Function("A", extract("passphraseKeyFor", "sealPassphraseInto") +
  extract("opensRecoveryCopy", "verifyRecovery") + "\nreturn opensRecoveryCopy;")(A);
const secret = A.recoveryCode();
const priv = A.rand(32), salt = A.rand(16);
const custody = A.custodyAddress(priv);
const account = {
  custody, salt: A.b64(salt), signerPub: A.hex(A.rand(32)), fid: 42,
  recoverySealed: await A.seal(await A.aesKeyFromRecovery(secret, salt),
    A.enc.encode(JSON.stringify({ custodyPriv: A.hex(priv) })), "custody:" + custody)
};
async function wrap(record) {
  const checksum = A.hex(await crypto.subtle.digest("SHA-256", A.enc.encode(JSON.stringify(record))));
  return JSON.stringify({ version: 1, type: "hyperpass-encrypted-backup", record, checksum });
}
test("the same downloaded file opens without writing account state", async () => {
  const before = structuredClone(account);
  const text = await wrap(account);
  assert.ok(await Backup.rehearse(A, text, account, secret, opens));
  assert.deepEqual(account, before);
  await assert.rejects(Backup.rehearse(A, text, account, "mistyped", opens), /did not open/);
});
test("rejects other accounts and superseded recovery settings before using a secret", async () => {
  const never = () => assert.fail("should not touch the secret");
  for (const change of [{ fid: 44 }, { custody: "different" }, { recoveryGen: 2 },
    { passphraseKdf: { iter: 5 } }, { salt: "other" }]) {
    await assert.rejects(Backup.rehearse(A, await wrap({ ...account, ...change }),
      account, secret, never), /different/);
  }
});
test("preserves legacy import, requires an intact export for rehearsal", async () => {
  const raw = JSON.stringify(account);
  assert.deepEqual(await Backup.parse(A, raw), account);
  await assert.rejects(Backup.parse(A, raw, true), /Choose/);
  await assert.rejects(Backup.parse(A, (await wrap(account)).replace('"fid":42','"fid":3')), /checksum/);
  await assert.rejects(Backup.parse(A, '{"pako":1}'), /app-key/);
  await assert.rejects(Backup.parse(A, "x".repeat(Backup.maxBytes + 1)), /too large/);
});
test("recovery form uses masked inputs and labelled file selection", () => {
  for (const name of ["fileCheckSecret", "code", "registerCode", "backupCodeInput",
    "codeCheckInput", "fullRecoveryCode"]) assert.ok(page.includes('id="' + name + '" type="password"'));
  assert.ok(page.includes('for="fileCheckPick"'));
  for (const [, source] of page.matchAll(/<script>([\s\S]*?)<\/script>/g)) new Function(source);
});
