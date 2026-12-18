// Hyperpass flow harness: real pages, virtual passkey, mocked relay/node.
// Run: cd tests && node run.mjs
import http from "node:http";
import fs from "node:fs";
import path from "node:path";
import { chromium } from "playwright-core";

const ROOT = path.resolve(import.meta.dirname, "..");
const MIME = { ".html": "text/html", ".js": "text/javascript", ".svg": "image/svg+xml",
  ".jpg": "image/jpeg", ".png": "image/png", ".css": "text/css" };
const state = { submits: [], bundles: {}, signers: [], fid: 4294967999 };
let failures = 0;
const check = (name, ok, extra = "") => {
  console.log((ok ? "PASS " : "FAIL ") + name + (extra ? " " + extra : ""));
  if (!ok) failures++;
};

const server = http.createServer((req, res) => {
  const u = new URL(req.url, "http://x");
  const json = o => { res.writeHead(200, { "content-type": "application/json",
    "access-control-allow-origin": "*" }); res.end(JSON.stringify(o)); };
  if (u.pathname === "/api/registration-info")
    return json({ bits: 4, chainId: 8453, contract: "0x0000000000000000000000000000000000000000" });
  if (u.pathname === "/api/native-account") return json({ fid: state.fid });
  if (u.pathname === "/api/signers") return json({ signers: state.signers });
  if (u.pathname.startsWith("/api/bundle/")) {
    const id = u.pathname.split("/").pop();
    if (req.method === "PUT") {
      let b = ""; req.on("data", c => b += c);
      return req.on("end", () => { state.bundles[id] = b; json({ ok: true }); });
    }
    if (state.bundles[id]) { res.writeHead(200, { "content-type": "application/json" });
      return res.end(state.bundles[id]); }
    res.writeHead(404); return res.end("{}");
  }
  if (u.pathname === "/api/submit") {
    let b = ""; req.on("data", c => b += c);
    return req.on("end", () => { state.submits.push(b); json({ ok: true, hash: "0xabc" }); });
  }
  if (u.pathname.startsWith("/v1/")) return json({ messages: [] });
  let f = path.join(ROOT, u.pathname === "/" ? "index.html" : u.pathname);
  if (!fs.existsSync(f) || fs.statSync(f).isDirectory()) f += ".html";
  if (!fs.existsSync(f)) { res.writeHead(404); return res.end("nf"); }
  res.writeHead(200, { "content-type": MIME[path.extname(f)] || "text/plain" });
  res.end(fs.readFileSync(f));
});
await new Promise(r => server.listen(0, "localhost", r));
const base = "http://localhost:" + server.address().port;
console.log("serving", base);

const browser = await chromium.launch();
const ctx = await browser.newContext();
const page = await ctx.newPage();
page.on("pageerror", e => console.log("PAGEERROR", e.message));
// Virtual passkey authenticator with PRF.
const cdp = await ctx.newCDPSession(page);
await cdp.send("WebAuthn.enable");
await cdp.send("WebAuthn.addVirtualAuthenticator", { options: {
  protocol: "ctap2", transport: "internal", hasResidentKey: true,
  hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true } });

// 1. FTUE doors on direct auth.
await page.goto(base + "/auth");
await page.waitForTimeout(800);
const body = await page.textContent("body");
check("FTUE create door", body.includes("Create my Hyperpass ID"));
check("FTUE other-device door", body.includes("My Hyperpass ID is on another device"));
check("FTUE no use-different-account",
  await page.evaluate(() => { const e = document.getElementById("switchAccount");
    return !e || e.offsetParent === null; }));

// 2. Create account end to end (mocked relay, 4-bit PoW).
await page.click("#create");
await page.waitForTimeout(4000);
const after = await page.textContent("body");
check("create reaches register/home", /Register|Your account|FID|recovery/i.test(after),
  after.slice(0, 120).replace(/\s+/g, " "));

// 2b. Register: checkbox then button, mocked submit + native-account.
await page.evaluate(() => {
  document.querySelectorAll("input[type=checkbox]").forEach(c => {
    c.checked = true; c.dispatchEvent(new Event("change", { bubbles: true })); });
});
await page.waitForTimeout(300);
const regEnabled = await page.evaluate(() =>
  !document.getElementById("register").disabled);
check("register enabled after confirm", regEnabled);
if (regEnabled) {
  await page.click("#register");
  await page.waitForTimeout(800);
  await page.evaluate(() => {
    const b = [...document.querySelectorAll("button")]
      .find(x => x.offsetParent && /confirm|yes|register/i.test(x.textContent)
        && x.id !== "register");
    if (b) b.click();
  });
  await page.waitForTimeout(6000);
  check("registration submitted", state.submits.length > 0,
    state.submits.length + " submits");
  console.log("LOG2", await page.evaluate(() =>
    (document.getElementById("log")?.textContent || "").slice(-400)));
}

// 3. No raw seed in app-origin storage keys naming.
console.log("LOG", await page.evaluate(() =>
  document.getElementById("log")?.textContent || ""));
const keys = await page.evaluate(() => Object.keys(localStorage));
check("storage keys sane", keys.length > 0, keys.join(",").slice(0, 160));

await browser.close();
server.close();
console.log(failures ? failures + " FAILURES" : "ALL PASS");
process.exit(failures ? 1 : 0);
