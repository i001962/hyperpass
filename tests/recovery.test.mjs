import { test } from "node:test";
import assert from "node:assert/strict";
import { createRequire } from "node:module";
import { createHash } from "node:crypto";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { execFileSync } from "node:child_process";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { inspectBackup, openBackup, MAX_BYTES } from "../recovery/backup.mjs";
const A = createRequire(import.meta.url)("../auth-crypto.js");
const secret = A.recoveryCode();
const password = "offline rehearsal backup test only";
const priv = A.rand(32);
const custody = A.custodyAddress(priv);
const salt = A.rand(16);
const plain = A.enc.encode(JSON.stringify({ v: 2, custodyPriv: A.hex(priv) }));
const aad = "custody:" + custody;
const codeKey = await A.aesKeyFromRecovery(secret, salt);
const record = {
  custody, salt: A.b64(salt), signerPub: A.hex(A.rand(32)),
  recoverySealed: await A.seal(codeKey, plain, aad),
  passphraseKdf: A.passphraseKdfHeader(salt),
  passphraseSealed: await A.seal(await A.aesKeyFromPassphrase(password, salt,
    A.PASSPHRASE_ITERATIONS, A.PASSPHRASE_DOMAIN), plain, aad)
};
function wrap(rec) {
  return JSON.stringify({ type: "hyperpass-encrypted-backup", version: 1,
    checksum: createHash("sha256").update(JSON.stringify(rec)).digest("hex"), record: rec });
}
const text = wrap(record);
test("code and password open the same identity, with temporary key bytes", async () => {
  for (const [method, value] of [["code", secret.toLowerCase()], ["password", password]]) {
    let ref;
    const rec = await inspectBackup(A, text);
    await openBackup(A, rec, method, value, (address, bytes) => {
      assert.equal(address, custody);
      assert.deepEqual(bytes, priv);
      ref = bytes;
    });
    assert.ok(ref.every(b => b === 0));
  }
});
test("legacy password backup still opens", async () => {
  const legacy = { ...record, passphraseKdf: undefined, recoverySealed: undefined,
    passphraseSealed: await A.seal(await A.aesKeyFromPassphrase(password, salt,
      A.LEGACY_PASSPHRASE_ITERATIONS), plain, aad) };
  assert.equal(await openBackup(A, await inspectBackup(A, wrap(legacy)), "password",
    password, address => address), custody);
});
test("rejects wrong secret, wrong custody and unsupported settings", async () => {
  const never = () => assert.fail("unexpected key access");
  await assert.rejects(openBackup(A, record, "code", "wrong", never), /Could not open/);
  const other = { ...record, recoverySealed: await A.seal(codeKey, A.enc.encode(
    JSON.stringify({ custodyPriv: A.hex(A.rand(32)) })), aad) };
  await assert.rejects(openBackup(A, other, "code", secret, never), /does not match/);
  await assert.rejects(openBackup(A, { ...record, passphraseKdf: { iter: 1 } },
    "password", password, never), /Unsupported/);
});
test("damaged, unrelated, oversized and passkey-only files stop before unlock", async () => {
  for (const data of ["bad", '{"pako":1}', text.replace(custody, "changed"),
    "x".repeat(MAX_BYTES + 1), wrap({ custody, prfSealed: {} }),
    text.replace('"version":1', '"version":2')])
    await assert.rejects(inspectBackup(A, data));
});
test("offline artifact is reproducible with a single CSP-pinned script", async t => {
  const dir = await mkdtemp(join(tmpdir(), "hp-recovery-"));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const build = async name => {
    const file = join(dir, name);
    execFileSync(process.execPath, ["recovery/build.mjs", file], { cwd: new URL("../", import.meta.url) });
    return readFile(file, "utf8");
  };
  const html = await build("one.html");
  assert.equal(html, await build("two.html"));
  const scripts = [...html.matchAll(/<script>([\s\S]*?)<\/script>/g)];
  assert.equal(scripts.length, 1);
  assert.ok(html.includes("sha256-" + createHash("sha256").update(scripts[0][1]).digest("base64")));
  assert.ok(html.includes("default-src 'none'"));
  assert.doesNotMatch(html, /<script src|<iframe|\bfetch\(/i);
});
