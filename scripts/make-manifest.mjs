// Run from a clean checkout. Use --refresh-pins before review, never
// silently change pinned source during the offline signing ceremony.
import { createPrivateKey, sign } from "node:crypto";
import { readFile, writeFile, mkdir } from "node:fs/promises";
import { canonical, check, hashes, manifestPath, pins } from "./release.mjs";
const args = process.argv.slice(2);
const keyPath = process.env.HYPERPASS_RELEASE_KEY;
const production = args.includes("--production");
if (args.includes("--check")) {
  const pub = process.env.HYPERPASS_RELEASE_PUBLIC_KEY;
  if (production && !pub) throw Error("Set HYPERPASS_RELEASE_PUBLIC_KEY to a trusted public PEM path");
  console.log("release consistent", await check(pub && await readFile(pub)));
} else {
  const version = args.find(a => !a.startsWith("--"));
  if (production && (!keyPath || !version || version === "dev"))
    throw Error("Production requires a release version and HYPERPASS_RELEASE_KEY");
  if (keyPath && args.includes("--refresh-pins"))
    throw Error("Review refreshed pins before signing");
  await pins(args.includes("--refresh-pins"));
  const issued = process.env.SOURCE_DATE_EPOCH
    ? new Date(Number(process.env.SOURCE_DATE_EPOCH) * 1000) : new Date();
  const manifest = { format: 2, alg: "Ed25519", version: version || "dev",
    issued: issued.toISOString(), files: await hashes() };
  if (keyPath) {
    const key = createPrivateKey(await readFile(keyPath));
    if (key.asymmetricKeyType !== "ed25519") throw Error("Expected Ed25519 key");
    manifest.sig = sign(null, Buffer.from(canonical(manifest)), key).toString("base64");
  }
  await mkdir(new URL(".", manifestPath), { recursive: true });
  await writeFile(manifestPath, JSON.stringify(manifest, null, 2) + "\n");
  console.log(manifest.sig ? "signed manifest" : "unsigned dev manifest", manifest.version);
}
