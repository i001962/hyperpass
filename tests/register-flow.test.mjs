// Register (new FID) state-machine harness: virtual passkey, mocked
// node/relay with delays, errors, and KEY_ADD rate limiting.
// Run: cd tests && node register-flow.test.mjs
import http from "node:http";
import fs from "node:fs";
import path from "node:path";
import { chromium } from "playwright-core";

const ROOT = path.resolve(import.meta.dirname, "..");
const MIME = { ".html": "text/html", ".js": "text/javascript",
  ".mjs": "text/javascript", ".svg": "image/svg+xml",
  ".jpg": "image/jpeg", ".png": "image/png", ".css": "text/css" };
const state = {};
function reset() {
  Object.assign(state, { submits: [], bundles: {}, fid: 4294967999,
    onboarded: false, signerPub: null, registrationDelayMs: 0,
    registrationMode: "ok", relayRegistrationMode: "ok",
    submitPlan: [], nativeAccountHits: 0, registrationHits: 0,
    relayRegistrationHits: 0 });
}
reset();
let failures = 0;
const check = (name, ok, extra = "") => {
  console.log((ok ? "PASS " : "FAIL ") + name + (extra ? " " + extra : ""));
  if (!ok) failures++;
};
const sleep = ms => new Promise(r => setTimeout(r, ms));

const server = http.createServer(async (req, res) => {
  const u = new URL(req.url, "http://x");
  const json = (o, status = 200) => { res.writeHead(status,
    { "content-type": "application/json",
      "access-control-allow-origin": "*" }); res.end(JSON.stringify(o)); };
  if (u.pathname === "/v1/nativeRegistration") {
    state.registrationHits++;
    if (state.registrationDelayMs) await sleep(state.registrationDelayMs);
    if (state.registrationMode === "500")
      return json({ error: "node boom" }, 500);
    return json({ active: true, anchorBlockHash: "11".repeat(32),
      anchorBlockHeight: 100, anchorWindow: 1024, minDifficultyBits: 4 });
  }
  if (u.pathname === "/api/registration-info") {
    state.relayRegistrationHits++;
    if (state.relayRegistrationMode === "500")
      return json({ error: "relay boom" }, 500);
    return json({ active: true, anchorBlockHash: "11".repeat(32),
      anchorBlockHeight: 100, anchorWindow: 1024, minDifficultyBits: 4 });
  }
  if (u.pathname === "/v1/nativeAccount") {
    state.nativeAccountHits++;
    if (!state.onboarded)
      return json({ error: "native account not found" }, 400);
    return json({ fid: String(state.fid) });
  }
  if (u.pathname === "/api/native-account") {
    if (!state.onboarded) return json({ fid: "0" });
    return json({ fid: String(state.fid) });
  }
  if (u.pathname === "/v1/signersByFid" || u.pathname === "/api/signers")
    return json({ signers: state.signerPub && state.onboarded
      ? [{ key: "0x" + state.signerPub,
           scopes: ["MESSAGE_TYPE_CAST_ADD"], expiresAt: 9999999999 }]
      : [] });
  if (u.pathname === "/v1/submitMessage") {
    const chunks = []; req.on("data", c => chunks.push(c));
    return req.on("end", () => {
      state.submits.push(Buffer.concat(chunks).toString("hex"));
      const mode = state.submitPlan.length ? state.submitPlan.shift() : "ok";
      if (mode === "rate") {
        res.writeHead(429, { "content-type": "text/plain",
          "access-control-allow-origin": "*", "retry-after": "1",
          "access-control-expose-headers": "retry-after" });
        return res.end("rate limit exceeded");
      }
      // First accepted submit is the native onboard; FID exists after.
      state.onboarded = true;
      json({ submitted: true });
    });
  }
  if (u.pathname.startsWith("/api/bundle/")) {
    const id = u.pathname.split("/").pop();
    if (req.method === "PUT") {
      let b = ""; req.on("data", c => b += c);
      return req.on("end", () => { state.bundles[id] = b; json({ ok: true }); });
    }
    if (state.bundles[id]) { res.writeHead(200,
      { "content-type": "application/json" });
      return res.end(state.bundles[id]); }
    return json({ error: "no bundle" }, 404);
  }
  if (u.pathname.startsWith("/api/site-record/"))
    return json({ published: false, sequence: 0 });
  if (u.pathname.startsWith("/api/host-keys/"))
    return json({ found: false, bound: false, sequence: 0 });
  if (u.pathname === "/v1/userDataByFid") return json({ messages: [] });
  if (u.pathname.startsWith("/v1/") || u.pathname.startsWith("/api/"))
    return json({ ok: true, messages: [] });
  let f = path.join(ROOT, u.pathname === "/" ? "index.html" : u.pathname);
  if (fs.existsSync(f) && fs.statSync(f).isDirectory())
    f = path.join(f, "index.html");
  if (!fs.existsSync(f)) f += ".html";
  if (!fs.existsSync(f)) { res.writeHead(404); return res.end("nf"); }
  res.writeHead(200, { "content-type": MIME[path.extname(f)] || "text/plain" });
  res.end(fs.readFileSync(f));
});
await new Promise(r => server.listen(0, "localhost", r));
const base = "http://localhost:" + server.address().port;
const browser = await chromium.launch();

async function freshCreate() {
  const ctx = await browser.newContext();
  const page = await ctx.newPage();
  page.on("pageerror", e => { console.log("PAGEERROR", e.message); failures++; });
  const cdp = await ctx.newCDPSession(page);
  await cdp.send("WebAuthn.enable");
  await cdp.send("WebAuthn.addVirtualAuthenticator", { options: {
    protocol: "ctap2", transport: "internal", hasResidentKey: true,
    hasUserVerification: true, isUserVerified: true,
    automaticPresenceSimulation: true } });
  await page.goto(base + "/auth");
  await page.click("#create");
  await page.waitForFunction(() =>
    !document.getElementById("register").disabled &&
    document.getElementById("stepRegister").style.display !== "none",
    null, { timeout: 15000 });
  state.signerPub = await page.evaluate(() => {
    for (const k of Object.keys(localStorage))
      if (k.startsWith("hp-device-signer:"))
        return JSON.parse(localStorage.getItem(k)).pub;
    return null;
  });
  return { ctx, page };
}
const regUi = page => page.evaluate(() => ({
  disabled: document.getElementById("register").disabled,
  text: document.getElementById("register").textContent,
  mineVisible: document.getElementById("mineBox").style.display !== "none",
  note: document.getElementById("registerNote")?.textContent || "",
  stats: document.getElementById("mineStats").textContent,
  confirmVisible: document.getElementById("confirmBox").style.display !== "none",
  stepRegister: document.getElementById("stepRegister").style.display !== "none",
  log: document.getElementById("log").textContent.slice(-500),
}));

// A. Slow registration lookup: immediate progress, double-tap safe,
// no hidden second confirmation, exactly onboard + KEY_ADD submits.
{
  reset(); state.registrationDelayMs = 2000;
  const { ctx, page } = await freshCreate();
  await page.evaluate(() => {
    const b = document.getElementById("register");
    b.click(); b.click();
  });
  await page.waitForTimeout(400);
  const during = await regUi(page);
  check("A register disables + shows progress immediately",
    during.disabled && during.mineVisible && /register/i.test(during.text + during.note),
    JSON.stringify(during));
  check("A no hidden second confirmation", !during.confirmVisible);
  const antiBotCount = await page.evaluate(() =>
    (document.getElementById("stepRegister").innerText
      .match(/anti-bot/g) || []).length);
  check("A anti-bot copy appears once, not duplicated",
    antiBotCount <= 1, antiBotCount + " occurrences");
  await page.waitForFunction(() =>
    document.getElementById("stepRegister").style.display === "none",
    null, { timeout: 30000 }).catch(() => {});
  const after = await regUi(page);
  check("A registration completes to next step", !after.stepRegister,
    after.log);
  check("A exactly onboard + KEY_ADD (double-tap safe)",
    state.submits.length === 2, state.submits.length + " submits");
  await ctx.close();
}

// B. Node + relay registration errors: plain visible error, button
// re-enabled as retry, retry resumes and completes (no recreate).
{
  reset(); state.registrationMode = "500";
  state.relayRegistrationMode = "500";
  const { ctx, page } = await freshCreate();
  await page.click("#register");
  await page.waitForFunction(() =>
    !document.getElementById("register").disabled &&
    /try register again|failed|could not/i.test(
      document.getElementById("registerNote")?.textContent || ""),
    null, { timeout: 20000 }).catch(() => {});
  const failed = await regUi(page);
  check("B error is visible and retryable",
    !failed.disabled && /try register again/i.test(failed.text + failed.note),
    JSON.stringify(failed));
  check("B relay fallback was tried (no recursive loop)",
    state.relayRegistrationHits >= 1 && state.registrationHits <= 3,
    `node=${state.registrationHits} relay=${state.relayRegistrationHits}`);
  state.registrationMode = "ok"; state.relayRegistrationMode = "ok";
  await page.click("#register");
  await page.waitForFunction(() =>
    document.getElementById("stepRegister").style.display === "none",
    null, { timeout: 30000 }).catch(() => {});
  check("B retry resumes and completes",
    !(await regUi(page)).stepRegister && state.submits.length === 2,
    state.submits.length + " submits");
  await ctx.close();
}

// C. KEY_ADD rate limit: countdown shown, same signer retried,
// registration still completes instead of stranding on Register.
{
  reset(); state.submitPlan = ["ok", "rate", "ok"];
  const { ctx, page } = await freshCreate();
  await page.click("#register");
  let sawCountdown = false;
  for (let i = 0; i < 40; i++) {
    const ui = await regUi(page);
    if (/wait|rate|seconds/i.test(ui.note + ui.stats)) sawCountdown = true;
    if (!ui.stepRegister) break;
    await page.waitForTimeout(250);
  }
  const after = await regUi(page);
  check("C KEY_ADD rate limit shows countdown", sawCountdown);
  check("C rate-limited KEY_ADD retried and completes",
    !after.stepRegister && state.submits.length === 3,
    state.submits.length + " submits " + after.log);
  await ctx.close();
}

// D. Custody wiped before Register (TTL/pagehide/restore) and the
// bundle has no PRF seal (virtual passkey): Register must not loop
// the passkey prompt. It offers the saved recovery code inline,
// one entry unlocks the pending account and registration advances.
{
  reset();
  const { ctx, page } = await freshCreate();
  const code = await page.evaluate(() =>
    document.getElementById("codeOut").textContent.trim());
  await page.evaluate(() => wipeCustody("test"));
  await page.click("#register");
  await page.waitForFunction(() =>
    document.getElementById("registerUnlock").style.display !== "none",
    null, { timeout: 10000 }).catch(() => {});
  const stuck = await regUi(page);
  check("D passkey loop breaks to recovery fallback",
    await page.evaluate(() =>
      document.getElementById("registerUnlock").style.display !== "none") &&
    /recovery code/i.test(stuck.note) && state.submits.length === 0,
    JSON.stringify(stuck));
  await page.fill("#registerCode", code);
  await page.click("#registerUnlockBtn");
  await page.waitForFunction(() =>
    document.getElementById("stepRegister").style.display === "none",
    null, { timeout: 30000 }).catch(() => {});
  check("D recovery unlock advances registration once",
    !(await regUi(page)).stepRegister && state.submits.length === 2,
    state.submits.length + " submits");
  await ctx.close();
}

await browser.close();
server.close();
console.log(failures ? failures + " FAILURES" : "ALL PASS");
process.exit(failures ? 1 : 0);
