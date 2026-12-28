// Build an unhosted, single-file recovery tool with Node built-ins.
import { readFile, writeFile } from "node:fs/promises";
import { createHash } from "node:crypto";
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
await writeFile(process.argv[2] || "hyperpass-recovery.html", html, { flag: "wx" });
console.log("Offline recovery HTML sha256", createHash("sha256").update(html).digest("hex"));
