// Assemble only explicitly listed files. Never copy a checkout, operator
// state, passkey exports, .env or a node_modules tree into a distribution.
import { createHash } from "node:crypto";
import { execFileSync } from "node:child_process";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { check } from "./release.mjs";

const root = fileURLToPath(new URL("../", import.meta.url));
const products = {
  connect: ["hyperpass.js", "INTEGRITY.txt", "sdk/connect.d.ts", "docs/connect.md"],
  verifier: ["consent.js", "anchor.js", "verifier/index.mjs", "verifier/index.d.mts",
    "verifier/README.md", "docs/verifier.md"],
  vault: ["pako.js", "docs/pako.md", "docs/app-keys.md"],
  recovery: ["recovery/README.md"],
};
const [target, ...selected] = process.argv.slice(2);
if (!target || selected.some(name => !Object.hasOwn(products, name)))
  throw Error("Usage: node scripts/package-products.mjs NEW_DIRECTORY [connect verifier vault recovery]");
const names = selected.length ? [...new Set(selected)] : Object.keys(products);
const trusted = process.env.HYPERPASS_RELEASE_PUBLIC_KEY;
const version = await check(trusted && await readFile(trusted));
const out = resolve(target);
await mkdir(out); // never overlay an existing directory
for (const name of names) {
  const base = resolve(out, name);
  const sums = [];
  const add = async (path, bytes) => {
    const to = resolve(base, path);
    await mkdir(dirname(to), { recursive: true });
    await writeFile(to, bytes, { flag: "wx" });
    sums.push(createHash("sha256").update(bytes).digest("hex") + "  " + path);
  };
  for (const path of ["LICENSE", ...products[name]])
    await add(path, await readFile(resolve(root, path)));
  if (name === "recovery") {
    const html = resolve(base, "hyperpass-recovery.html");
    execFileSync(process.execPath, [resolve(root, "recovery/build.mjs"), html]);
    sums.push(createHash("sha256").update(await readFile(html)).digest("hex") +
      "  hyperpass-recovery.html");
  }
  await add("BUILD.txt", name + " / " + version + "\n" +
    "Experimental. Keep funds and production secrets out.\n" +
    "Checksums detect copying errors. Verify the source independently.\n" +
    "Source and build instructions: https://github.com/i001962/hyperpass\n");
  await writeFile(resolve(base, "SHA256SUMS"), sums.sort().join("\n") + "\n", { flag: "wx" });
  console.log(name, base);
}
