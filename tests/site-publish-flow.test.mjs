// End-to-end site.publish flow: create, consent, oracle publish,
// replay reject, bad intent reject, revoke, revoked publish reject.
// Virtual passkey has no PRF, so issuance/revoke unlock via the
// recovery code in the modal, which must resume without re-consent.
// Run: cd tests && node site-publish-flow.test.mjs
import http from "node:http";
import fs from "node:fs";
import path from "node:path";
import { chromium } from "playwright-core";
import * as D from "../site-delegation.js";
import { verifySiteRecord } from "../cloudflare/src/site-record.js";

const ROOT = path.resolve(import.meta.dirname, "..");
const MIME = { ".html": "text/html", ".js": "text/javascript", ".svg": "image/svg+xml",
  ".jpg": "image/jpeg", ".png": "image/png", ".json": "application/json" };
const state = { bundles: {}, signers: [], fid: 4294967999, delegation: D.emptyDelegationState() };
let failures = 0;
const check = (name, ok, extra = "") => {
  console.log((ok ? "PASS " : "FAIL ") + name + (extra ? " " + extra : ""));
  if (!ok) failures++;
};
const overlayFrame = async (page) => {
  const loc = page.locator("[data-hyperpass-overlay] iframe");
  if (!await loc.count().catch(() => 0)) return null;
  const el = await loc.elementHandle({ timeout: 2000 }).catch(() => null);
  return el ? await el.contentFrame() : null;
};
const server = http.createServer(async (req, res) => {
  const u = new URL(req.url, "http://x");
  const json = (o, status = 200) => { res.writeHead(status, { "content-type": "application/json",
    "access-control-allow-origin": "*" }); res.end(JSON.stringify(o)); };
  const body = () => new Promise(r => { let b = ""; req.on("data", c => b += c);
    req.on("end", () => r(b ? JSON.parse(b) : {})); });
  if (u.pathname === "/api/site-delegation" && req.method === "POST") {
    const { cert, sig } = await body();
    const err = await D.verifyCert(cert, sig);
    if (err) return json({ error: err }, 400);
    const r = D.applyRegister(state.delegation, cert, sig);
    return json(r, r.status);
  }
  if (u.pathname === "/api/site-delegation/revoke" && req.method === "POST") {
    const b = await body();
    const err = await D.verifyRevoke(b, b.revokeSig);
    if (err) return json({ error: err }, 400);
    const r = D.applyRevoke(state.delegation, b.certId);
    return json(r, r.status);
  }
  if (u.pathname === "/api/site-publish-intent" && req.method === "POST") {
    const { cert, sig, intent, intentSig } = await body();
    const err = await D.authorizeIntent({ cert, sig, intent, intentSig });
    if (err) return json({ error: err }, 400);
    const r = D.applyPublishIntent(state.delegation, cert, sig, intent);
    return json(r, r.status);
  }
  if (u.pathname === "/api/registration-info")
    return json({ bits: 4, chainId: 8453, contract: "0x0000000000000000000000000000000000000000" });
  if (u.pathname === "/api/native-account") return json({ fid: state.fid });
  if (u.pathname === "/api/signers") return json({ signers: state.signers });
  if (u.pathname.startsWith("/api/bundle/")) {
    const id = u.pathname.split("/").pop();
    if (req.method === "PUT") { const b = await body(); state.bundles[id] = b; return json({ ok: true }); }
    if (state.bundles[id]) return json(state.bundles[id]);
    return json({ error: "no bundle" }, 404);
  }
  if (u.pathname.startsWith("/api/site-record/")) return json({ published: false, sequence: 0 });
  if (u.pathname.startsWith("/api/host-keys/")) return json({ found: false, bound: false, sequence: 0 });
  if (u.pathname === "/v1/nativeRegistration")
    return json({ active: true, anchorBlockHash: "11".repeat(32), anchorBlockHeight: 100,
      anchorWindow: 1024, minDifficultyBits: 4 });
  if (u.pathname === "/v1/nativeAccount") return json({ fid: String(state.fid) });
  if (u.pathname === "/v1/signersByFid") {
    const recs = Object.values(state.bundles).map(b => {
      try { return JSON.parse(b.recJson || "{}"); } catch { return {}; } });
    const pub = recs.map(r => r.signerPub).find(Boolean);
    return json({ signers: pub ? [{ key: "0x" + pub,
      scopes: ["MESSAGE_TYPE_CAST_ADD", "MESSAGE_TYPE_CAST_REMOVE",
        "MESSAGE_TYPE_REACTION_ADD", "MESSAGE_TYPE_REACTION_REMOVE",
        "MESSAGE_TYPE_LINK_ADD", "MESSAGE_TYPE_LINK_REMOVE",
        "MESSAGE_TYPE_USER_DATA_ADD"] }] : [] });
  }
  if (u.pathname === "/v1/submitMessage" || u.pathname === "/v1/validateMessage") {
    req.resume(); return req.on("end", () => json({ submitted: true, valid: true }));
  }
  if (u.pathname === "/v1/userDataByFid")
    return json({ messages: [{ data: { userDataBody:
      { type: "USER_DATA_TYPE_DISPLAY", value: "Probe" } } }] });
  if (u.pathname.startsWith("/v1/")) return json({ messages: [] });
  let f = path.join(ROOT, u.pathname === "/" ? "index.html" : u.pathname);
  if (!fs.existsSync(f) || fs.statSync(f).isDirectory()) f += ".html";
  if (!fs.existsSync(f)) { res.writeHead(404); return res.end("nf"); }
  res.writeHead(200, { "content-type": MIME[path.extname(f)] || "text/plain" });
  res.end(fs.readFileSync(f));
});
await new Promise(r => server.listen(0, "localhost", r));
const base = "http://localhost:" + server.address().port;
const T0 = Date.now(); const ts = () => ((Date.now()-T0)/1000).toFixed(1)+"s";
console.log("serving", base);

const browser = await chromium.launch();
const ctx = await browser.newContext();
const page = await ctx.newPage();
page.on("pageerror", e => { console.log("PAGEERROR", e.message); failures++; });
const cdp = await ctx.newCDPSession(page);
await cdp.send("WebAuthn.enable");
await cdp.send("WebAuthn.addVirtualAuthenticator", { options: {
  protocol: "ctap2", transport: "internal", hasResidentKey: true,
  hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true } });

await page.goto(base + "/auth");
await page.waitForTimeout(800);
await page.click("#create");
await page.waitForTimeout(4000);
await page.evaluate(() => {
  document.querySelectorAll("input[type=checkbox]").forEach(c => {
    c.checked = true; c.dispatchEvent(new Event("change", { bubbles: true })); });
});
await page.waitForTimeout(300);
await page.click("#register");
await page.waitForTimeout(800);
await page.evaluate(() => {
  const b = [...document.querySelectorAll("button")]
    .find(x => x.offsetParent && /confirm|yes|register|continue/i.test(x.textContent)
      && x.id !== "register");
  if (b) b.click();
});
await page.waitForFunction(() =>
  /^k51[0-9a-z]{50,}$/.test(document.getElementById("siteName")?.value || ""),
  null, { timeout: 15000 });
const siteName = await page.evaluate(() => document.getElementById("siteName").value);
const recoveryCode = await page.evaluate(() =>
  document.getElementById("codeOut").textContent.trim());
await page.waitForTimeout(6000);

// Composer page: same origin for probe simplicity (origin binding
// still exercised: cert origin = this origin).
await page.goto(base + "/sdk-demo.html");
await page.waitForTimeout(500);
await page.evaluate(async (base) => {
  await new Promise((res, rej) => {
    const s = document.createElement("script");
    s.src = "/hyperpass.js"; s.onload = res; s.onerror = rej;
    document.head.appendChild(s);
  });
  Hyperpass.configure({ origin: base, authHash: null, hypersnapNodes: [base], ui: { placement: "modal" } });
  const D = await import("/site-delegation.js");
  window.__D = D;
  window.__inc = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
  window.__incPub = D.b64url(new Uint8Array(
    await crypto.subtle.exportKey("raw", window.__inc.publicKey)));
  window.__connect = Hyperpass.connect({ app: "composer",
    scopes: ["site.publish"], sitePublish: { incrementorPub: window.__incPub } });
  window.__connect.catch(e => { window.__connectError = e.message; });
}, base);

// Consent modal: plain words naming the site, then Allow.
let frame = null, consentText = "";
for (let i = 0; i < 40 && !consentText.includes("Publish your site"); i++) {
  await page.waitForTimeout(500);
  frame = await overlayFrame(page);
  if (frame) consentText = await frame.evaluate(() =>
    document.getElementById("confirmBox").style.display !== "none"
      ? document.getElementById("confirmBox").innerText : "").catch(() => "");
}
console.log(ts(), "consent:", consentText.replace(/\s+/g, " ").slice(0, 300));
if (!consentText.includes("Publish your site") && frame)
  console.log("frame body:", (await frame.evaluate(() =>
    document.body.innerText).catch(() => "")).replace(/\s+/g, " ").slice(0, 400),
    "log:", await frame.evaluate(() =>
      (document.getElementById("log")?.textContent || "").slice(-400)).catch(() => ""));
check("consent names Publish your site + short k51",
  consentText.includes("Publish your site") &&
  consentText.includes(siteName.slice(0, 10)));
await frame.click("#confirmYes");
// Virtual passkey has no PRF, so issuance waits for unlock; use the
// recovery code in the modal, which resumes without re-consent.
await page.waitForTimeout(3000);
frame = await overlayFrame(page);
await frame.evaluate((code) => {
  document.getElementById("otherWays").open = true;
  document.getElementById("code").value = code;
  document.getElementById("recover").click();
}, recoveryCode);
for (let i = 0; i < 6; i++) {
  await page.waitForTimeout(1000);
  const settled = await page.evaluate(() =>
    Boolean(window.__connectError) ||
    !document.querySelector("[data-hyperpass-overlay]"));
  frame = await overlayFrame(page);
  if (settled) break;
}
const identity = await page.evaluate(async () => {
  try {
    return await Promise.race([window.__connect,
      new Promise(r => setTimeout(() => r({ error: "connect timeout",
        connectError: window.__connectError || null,
        session: Hyperpass.session() }), 8000))]);
  } catch (e) { return { error: e.message }; }
});
check("connect returns sitePublish for own site",
  identity.sitePublish && identity.sitePublish.ipns === siteName &&
  Boolean(identity.sitePublish.sealedLeaf));
check("no app signer minted for site-only scope", !identity.appSigner);

// Oracle publish seq 1.
const publish = seq => page.evaluate(async (seq) => {
  const D = window.__D;
  const id = Hyperpass.session();
  const cert = id.sitePublish.delegation.cert;
  const cid = "bafybeidpyzttahiuysz6ne7int4tof3smhugmsqhwirmgjuf2tlguwl2ze";
  const intent = { certId: cert.id, ipns: cert.ipns, cid, sequence: seq,
    time: Math.floor(Date.now() / 1000) };
  const intentSig = await D.signIntent(window.__inc.privateKey, intent);
  try {
    return await Hyperpass.request({ type: "site.publish", app: "composer",
      cid, sequence: seq, intent, intentSig });
  } catch (e) { return { error: e.message }; }
}, seq);
const out1 = await publish(1);
check("oracle publish returns record+push sig",
  Boolean(out1.recordB64 && out1.pushSigB64 && out1.ipns === siteName));
if (out1.recordB64) {
  const env = Uint8Array.from(atob(out1.recordB64), c => c.charCodeAt(0));
  const verified = await verifySiteRecord(siteName, env);
  check("oracle record verifies against k51", !verified.error && verified.sequence === 1,
    JSON.stringify(verified));
}
const replay = await publish(1);
check("sequence replay rejected plainly", /sequence must increase/.test(replay.error || ""),
  replay.error || "");
const badIntent = await page.evaluate(async () => {
  const D = window.__D;
  const cert = Hyperpass.session().sitePublish.delegation.cert;
  const cid = "bafybeidpyzttahiuysz6ne7int4tof3smhugmsqhwirmgjuf2tlguwl2ze";
  const intent = { certId: cert.id, ipns: cert.ipns, cid, sequence: 2,
    time: Math.floor(Date.now() / 1000) };
  const other = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
  const intentSig = await D.signIntent(other.privateKey, intent);
  try {
    return await Hyperpass.request({ type: "site.publish", app: "composer",
      cid, sequence: 2, intent, intentSig });
  } catch (e) { return { error: e.message }; }
});
check("bad intent sig rejected plainly", /intent signature/.test(badIntent.error || ""),
  badIntent.error || "");

// Revoke interactively, then publish must fail revoked.
await page.evaluate(() => {
  window.__revoke = Hyperpass.request({ type: "site.publish.revoke", app: "composer" });
  window.__revoke.catch(e => { window.__revokeError = e.message; });
});
let revokeText = "";
for (let i = 0; i < 40 && !revokeText.includes("Stop composer"); i++) {
  await page.waitForTimeout(500);
  frame = await overlayFrame(page);
  if (frame) revokeText = await frame.evaluate(() =>
    document.getElementById("confirmBox").style.display !== "none"
      ? document.getElementById("confirmBox").innerText : "").catch(() => "");
}
check("revoke confirm names app + site", revokeText.includes("Stop composer"));
await frame.click("#confirmYes");
await page.waitForTimeout(3000);
frame = await overlayFrame(page);
await frame.evaluate((code) => {
  const otherWays = document.getElementById("otherWays");
  if (otherWays) otherWays.open = true;
  const input = document.getElementById("code");
  if (input) { input.value = code; document.getElementById("recover").click(); }
}, recoveryCode).catch(() => {});
const revoked = await page.evaluate(async () => {
  try { return await window.__revoke; } catch (e) { return { error: e.message }; }
});
check("revoke succeeds", revoked.revoked === true);
const afterRevoke = await page.evaluate(async () => {
  return { sessionSitePublish: Boolean(Hyperpass.session()?.sitePublish) };
});
check("SDK session cleared sitePublish after revoke",
  afterRevoke.sessionSitePublish === false);
// Even with the sealed leaf restored into the session, the oracle
// must refuse: revocation lives in the Worker registry.
await page.evaluate((sitePublish) => {
  const stored = JSON.parse(localStorage.getItem("hyperpass-session"));
  stored.identity.sitePublish = sitePublish;
  localStorage.setItem("hyperpass-session", JSON.stringify(stored));
}, identity.sitePublish);
const revokedPublish = await publish(2);
check("publish after revoke rejected by oracle",
  /revoked/.test(revokedPublish.error || ""), revokedPublish.error || "");

await browser.close();
server.close();
console.log(failures ? failures + " FAILURES" : "ALL PASS");
process.exit(failures ? 1 : 0);
