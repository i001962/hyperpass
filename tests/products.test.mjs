import test from "node:test";
import assert from "node:assert/strict";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { mkdtemp, readFile, readdir, rm } from "node:fs/promises";
import { createHash } from "node:crypto";
import { execFileSync } from "node:child_process";

test("portable products can be distributed separately without a dependency install", async t => {
  const dir = await mkdtemp(join(tmpdir(), "hyperpass-products-"));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const run = (...args) => execFileSync(process.execPath, ["scripts/package-products.mjs", ...args],
    { cwd: new URL("../", import.meta.url), stdio: "pipe" });
  const all = join(dir, "all");
  run(all);
  assert.throws(() => run(all));
  assert.throws(() => run(join(dir, "bad"), "../"));
  assert.deepEqual((await readdir(all)).sort(), ["connect", "recovery", "vault", "verifier"]);
  for (const product of await readdir(all)) {
    const folder = join(all, product);
    const sums = (await readFile(join(folder, "SHA256SUMS"), "utf8")).trim().split("\n");
    for (const entry of sums) {
      const [expected, file] = entry.split("  ");
      assert.equal(createHash("sha256").update(await readFile(join(folder, file))).digest("hex"), expected);
    }
    assert.ok(sums.some(s => s.endsWith("  LICENSE")));
    assert.ok(sums.every(s => !/node_modules|\.env|auth\.html|wrangler|relay\.py/.test(s)));
  }
  const single = join(dir, "single");
  run(single, "verifier");
  assert.deepEqual(await readdir(single), ["verifier"]);
  const api = await import(pathToFileURL(join(single, "verifier/verifier/index.mjs")));
  assert.equal(typeof api.createVerifier, "function");
  assert.ok((await readFile(join(all, "recovery/hyperpass-recovery.html"), "utf8"))
    .includes("default-src 'none'"));
});
