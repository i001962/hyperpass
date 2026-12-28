import { readFile } from "node:fs/promises";
import { createHash } from "node:crypto";

export async function buildOfflinePage() {
  const read = path => readFile(new URL(path, import.meta.url), "utf8");
  const source = [
    await read("../auth-crypto.js"),
    (await read("backup.mjs")).replace(/^export /gm, ""),
    await read("offline.js"),
  ].join("\n").replace(/\r\n?/g, "\n");
  if (/<\/script/i.test(source)) throw new Error("Unexpected closing script tag");
  new Function(source); // syntax check only
  const digest = createHash("sha256").update(source).digest("base64");
  const html = (await read("offline.html")).replace("__DIGEST__", digest)
    .replace("__SOURCE__", () => source);
  return html;
}
