// CSP: build-generated _headers, no script unsafe-inline.
// Run after cloudflare build: cd tests && node csp.test.mjs
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import assert from "node:assert/strict";
import { chromium } from "playwright-core";

const ROOT = path.resolve(import.meta.dirname, "..");
const PUB = path.join(ROOT, "cloudflare/public");
const headers = fs.readFileSync(path.join(PUB, "_headers"), "utf8");
const csp = headers.match(/Content-Security-Policy: (.+)/)[1];
assert(!/script-src[^;]*'unsafe-inline'/.test(csp), "script unsafe-inline");
assert(csp.includes("script-src 'self' blob: 'sha256-"), "script hashes");
assert(csp.includes("frame-ancestors https: http:"), "SDK modal embedding");
assert(csp.includes("object-src 'none'"), "object-src none");

const types = { ".html": "text/html", ".js": "text/javascript",
  ".mjs": "text/javascript", ".css": "text/css", ".png": "image/png",
  ".svg": "image/svg+xml", ".json": "application/json" };
const server = http.createServer((req, res) => {
  let p = decodeURIComponent(new URL(req.url, "http://x").pathname);
  if (p === "/") p = "/index.html";
  if (p === "/auth") p = "/auth.html";
  if (p.endsWith("/")) p += "index.html";
  const file = path.join(PUB, p);
  if (!file.startsWith(PUB) || !fs.existsSync(file) ||
      fs.statSync(file).isDirectory()) {
    res.writeHead(404, { "Content-Security-Policy": csp });
    return res.end("not found");
  }
  res.writeHead(200, { "Content-Security-Policy": csp,
    "content-type": types[path.extname(file)] || "application/octet-stream" });
  res.end(fs.readFileSync(file));
});
await new Promise(r => server.listen(0, "localhost", r));
const base = "http://localhost:" + server.address().port;
const browser = await chromium.launch();
try {
  for (const route of ["/", "/auth", "/composer/", "/sdk-demo.html",
      "/help.html"]) {
    const page = await browser.newPage();
    const errors = [], violations = [];
    page.on("pageerror", e => errors.push(e.message));
    page.on("console", m => {
      if (/Content Security Policy|Refused to (execute|apply|load)/.test(m.text()))
        violations.push(m.text());
    });
    await page.goto(base + route, { waitUntil: "load" });
    await page.waitForTimeout(700);
    assert.deepEqual(errors, [], route + " pageerrors");
    assert.deepEqual(violations, [], route + " CSP violations");
    await page.close();
  }
  // SDK modal embedding: auth in an iframe still loads under CSP.
  const page = await browser.newPage();
  const errors = [];
  page.on("pageerror", e => errors.push(e.message));
  await page.goto(base + "/sdk-demo.html", { waitUntil: "load" });
  const framed = await page.evaluate(async () => {
    const f = document.createElement("iframe");
    f.src = "/auth.html";
    document.body.appendChild(f);
    await new Promise(r => { f.onload = r; setTimeout(r, 3000); });
    return !!(f.contentDocument &&
      f.contentDocument.body.textContent.includes("Hypersnap"));
  });
  assert(framed, "auth iframe embeds");
  assert.deepEqual(errors, []);
  console.log("csp.test.mjs: all pass");
} finally {
  await browser.close();
  server.close();
}
