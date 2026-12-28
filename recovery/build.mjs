import { writeFile } from "node:fs/promises";
import { createHash } from "node:crypto";
import { buildOfflinePage } from "./page.mjs";
const html = await buildOfflinePage();
await writeFile(process.argv[2] || "hyperpass-recovery.html", html, { flag: "wx" });
console.log("Offline recovery HTML sha256", createHash("sha256").update(html).digest("hex"));
