// BYO custody harness: mock node, mock EIP-6963 injected wallet and
// mock WalletConnect provider factory, both signing real EIP-712
// typed data with a throwaway custody key. No network, no real FID.
// Run: cd tests && node byo-wallet.test.mjs
import http from "node:http";
import fs from "node:fs";
import path from "node:path";
import { chromium } from "playwright-core";

const ROOT = path.resolve(import.meta.dirname, "..");
const MIME = { ".html": "text/html", ".js": "text/javascript",
  ".svg": "image/svg+xml", ".jpg": "image/jpeg", ".png": "image/png" };
const FID = "4294967999";
const state = { signers: [], submits: [], currentUserNonce: 0,
  submitMode: "ok", custody: null, lookupMode: "native",
  custodyFids: {} };
let failures = 0;
const check = (name, ok, extra = "") => {
  console.log((ok ? "PASS " : "FAIL ") + name + (extra ? " " + extra : ""));
  if (!ok) failures++;
};
const TYPE_NUM = { cast: 1 };

const server = http.createServer((req, res) => {
  const u = new URL(req.url, "http://x");
  const json = (o, status = 200) => { res.writeHead(status,
    { "content-type": "application/json",
      "access-control-allow-origin": "*" });
    res.end(JSON.stringify(o)); };
  if (u.pathname === "/v1/nativeAccount") {
    if (state.lookupMode === "unavailable")
      return json({ error: "node unavailable" }, 500);
    if (["legacy", "associated", "associated-custody", "unrelated", "miss"].includes(state.lookupMode))
      return json({ error: "Native registration lookup failed",
        error_detail: "native account not found" }, 400);
    const custody = String(u.searchParams.get("custody") || "")
      .toLowerCase();
    if (/^0x0+$/.test(custody))
      return json({ error_detail: "native account not found" }, 400);
    return json({ fid: state.custodyFids[custody] || FID,
      custodyAddress: custody });
  }
  if (u.pathname === "/v2/farcaster/user/custody-address") {
    if (["legacy", "associated-custody"].includes(state.lookupMode))
      return json({ user: { fid: 4163, username: "kmacb.eth",
        display_name: "KMac",
        custody_address:
          "0x85f9886c48b17b534f3a64f2460dd9c04ab9a236",
        verified_addresses: { eth_addresses:
          ["0x8b80755c441d355405ca7571443bb9247b77ec16"] },
        auth_addresses: [] } });
    return json({ message: "No user found for this custody address" },
      404);
  }
  if (u.pathname === "/v2/farcaster/user/bulk-by-address") {
    if (state.lookupMode === "associated")
      return json({ users: [{ fid: 4163, username: "kmacb.eth",
        display_name: "KMac",
        custody_address:
          "0x85f9886c48b17b534f3a64f2460dd9c04ab9a236",
        verifications:
          ["0x8b80755c441d355405ca7571443bb9247b77ec16"],
        verified_addresses: { eth_addresses:
          ["0x8b80755c441d355405ca7571443bb9247b77ec16"] },
        auth_addresses: [] }] });
    if (state.lookupMode === "unrelated")
      return json({ users: [{ fid: 4163, username: "kmacb.eth",
        display_name: "KMac",
        custody_address:
          "0x85f9886c48b17b534f3a64f2460dd9c04ab9a236",
        verified_addresses: { eth_addresses: [] },
        auth_addresses: [] }] });
    return json({ users: [] });
  }
  if (u.pathname === "/v1/userDataByFid")
    return json({ messages: [{ data: { userDataBody:
      { type: "USER_DATA_TYPE_DISPLAY",
        value: u.searchParams.get("fid") === "4163" ? "KMac" : "Wallet User" } } }] });
  if (u.pathname === "/v1/signersByFid")
    return json({ signers: state.signers,
      currentUserNonce: state.currentUserNonce });
  if (u.pathname === "/v1/submitMessage") {
    const chunks = [];
    req.on("data", c => chunks.push(c));
    return req.on("end", () => {
      const body = Buffer.concat(chunks);
      state.submits.push(body);
      // The harness page tells the mock what landed via /test/land;
      // here we only record bytes and answer like a node.
      if (state.submitMode === "rate") {
        state.submitMode = "ok";
        res.writeHead(429, { "content-type": "text/plain",
          "retry-after": "1" });
        return res.end("rate_limit: one KEY_ADD per minute");
      }
      if (state.submitMode === "nonce") {
        state.submitMode = "ok";
        res.writeHead(400, { "content-type": "text/plain" });
        return res.end("nonce too low: replay");
      }
      if (state.submitMode === "reject") {
        state.submitMode = "ok";
        return json({ error: "submit failed",
          error_detail: "SignedKeyRequest metadata malformed: " +
            "signature verify failed" }, 400);
      }
      json({ submitted: true });
    });
  }
  if (u.pathname === "/test/custody-fid") {
    let b = ""; req.on("data", c => b += c);
    return req.on("end", () => {
      const d = JSON.parse(b);
      state.custodyFids[String(d.custody).toLowerCase()] = d.fid;
      json({ ok: true });
    });
  }
  if (u.pathname === "/test/land") {
    let b = ""; req.on("data", c => b += c);
    return req.on("end", () => {
      const d = JSON.parse(b);
      state.signers = state.signers.filter(x => x.key !== d.key);
      if (!d.remove) state.signers.push({ key: d.key,
        scopes: d.scopes, expiresAt: Math.floor(Date.now() / 1000) +
          d.ttl, fid: FID });
      state.currentUserNonce = d.nonce || state.currentUserNonce;
      json({ ok: true });
    });
  }
  if (u.pathname === "/api/pairing-signer/request")
    return json({ id: "mock-pair", receipt: "mock-receipt",
      approveUrl: "http://localhost/auth#pair=mock-pair" });
  if (u.pathname === "/api/pairing-signer/mock-pair/status")
    return json({ status: "pending" });
  if (u.pathname.startsWith("/api/") || u.pathname.startsWith("/v1/"))
    return json({ messages: [] });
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

// Mock wallet installed before page scripts: EIP-6963 announce +
// WalletConnect factory. Signs typed data with HSAuth once loaded.
const MOCK = `
window.__walletCalls = [];
window.__mockCustodyPriv = "11".repeat(32);
window.__rejectNextSign = false;
function mockProvider(kind) {
  const listeners = {};
  return {
    kind,
    on(ev, fn) { (listeners[ev] = listeners[ev] || []).push(fn); },
    emit(ev, arg) { (listeners[ev] || []).forEach(f => f(arg)); },
    async enable() { return this.request({ method: "eth_requestAccounts" }); },
    async request({ method, params }) {
      window.__walletCalls.push({ kind, method,
        params: method === "eth_signTypedData_v4"
          ? [params[0], JSON.parse(params[1])] : params });
      const custody = HSAuth.custodyAddress(HSAuth.unhex(window.__mockCustodyPriv));
      if (method === "eth_requestAccounts" || method === "eth_accounts")
        return window.__mockAccounts || [custody];
      if (method === "eth_chainId") return "0x1";
      if (method === "wallet_switchEthereumChain") return null;
      if (method === "eth_signTypedData_v4") {
        if (window.__rejectNextSign) { window.__rejectNextSign = false;
          const e = new Error("User rejected the request."); e.code = 4001;
          throw e; }
        const td = JSON.parse(params[1]);
        const sig = HSAuth.custodySign(
          HSAuth.unhex(window.__mockCustodyPriv),
          HSHypersnap.typedDataDigest(td));
        // Tell the mock node what this signature authorizes, so
        // signersByFid can show it landed after submit.
        if (td.primaryType === "KeyAdd")
          window.__lastKeyAdd = { key: td.message.key.replace(/^0x/, ""),
            scopes: td.message.scopes, ttl: td.message.ttl,
            nonce: td.message.nonce };
        if (td.primaryType === "KeyRemove")
          window.__lastKeyRemove = { key: td.message.key.replace(/^0x/, ""),
            nonce: td.message.nonce };
        return "0x" + HSAuth.hex(sig);
      }
      throw new Error("mock wallet: unexpected method " + method);
    },
  };
}
window.__injected = mockProvider("injected");
window.addEventListener("eip6963:requestProvider", () => {
  window.dispatchEvent(new CustomEvent("eip6963:announceProvider", {
    detail: { info: { uuid: "mock-1", name: "Mock Wallet",
      rdns: "xyz.mock.wallet", icon: "" }, provider: window.__injected } }));
});
window.__wcFactory = async (cfg) => {
  window.__wcCfg = { projectId: cfg.projectId, methods: cfg.methods,
    optionalChains: cfg.optionalChains, metadata: cfg.metadata };
  const p = mockProvider("walletconnect");
  p.enable = async () => {
    p.emit("display_uri", "wc:mockpairing@2?relay-protocol=irn&symKey=abc");
    await new Promise(r => setTimeout(r, 50));
    return p.request({ method: "eth_requestAccounts" });
  };
  window.__wcProvider = p;
  return p;
};
`;

async function newPage(viewport) {
  const ctx = await browser.newContext({ viewport });
  const page = await ctx.newPage();
  page.on("pageerror", e => {
    console.log("PAGEERROR", e.message); failures++;
  });
  await page.addInitScript(MOCK);
  // Land signers on the mock node when the page submits: intercept
  // submitMessage and apply the last signed KeyAdd/KeyRemove.
  await page.route("**/v1/submitMessage", async route => {
    const landed = await page.evaluate(() => ({
      add: window.__lastKeyAdd || null,
      remove: window.__lastKeyRemove || null }));
    const r = await route.fetch();
    if (r.ok() && landed.add) {
      await fetch(base + "/test/land", { method: "POST",
        body: JSON.stringify(landed.add) });
      await page.evaluate(() => { window.__lastKeyAdd = null; });
    }
    if (r.ok() && landed.remove) {
      await fetch(base + "/test/land", { method: "POST",
        body: JSON.stringify({ key: landed.remove.key, remove: true,
          nonce: landed.remove.nonce }) });
      await page.evaluate(() => { window.__lastKeyRemove = null; });
    }
    await route.fulfill({ response: r });
  });
  await page.goto(base + "/sdk-demo.html");
  await page.evaluate((origin) => {
    Hyperpass.configure({ origin, hypersnapNodes: [origin],
      authHash: null });
  }, base);
  return { ctx, page };
}

const shotDir = path.join(ROOT, "..", "your_files", "hyperpass-byo-wallet");
fs.mkdirSync(shotDir, { recursive: true });

// ---- injected EIP-6963 happy path (desktop) ----
{
  state.signers = []; state.submits = []; state.currentUserNonce = 0;
  const { ctx, page } = await newPage({ width: 1100, height: 850 });
  const p = page.evaluate(() => Hyperpass.connectWallet({
    app: "byo-test", appName: "BYO Test",
    scopes: ["cast.publish", "reaction.like"], durationDays: 30 })
    .then(s => ({ ok: true, s }), e => ({ ok: false, err: e.message })));
  await page.waitForSelector("#hp-byo-w0", { timeout: 10000 });
  await page.screenshot({ path: path.join(shotDir, "byo-pick-wallet-desktop.png") });
  await page.click("#hp-byo-w0");
  await page.waitForSelector("#hp-byo-allow", { timeout: 10000 });
  const consentText = await page.evaluate(() =>
    document.querySelector("[role=dialog]").textContent);
  check("consent names app, scopes, duration, typed signing",
    /Continue to BYO Test/.test(consentText) &&
    /Post casts for you/.test(consentText) &&
    /guest pass/.test(consentText) &&
    /30 days/.test(consentText) &&
    /two typed messages/.test(consentText) &&
    !/ipns/i.test(consentText));
  await page.screenshot({ path: path.join(shotDir, "byo-consent-desktop.png") });
  await page.click("#hp-byo-days7");
  await page.click("#hp-byo-allow");
  const out = await p;
  check("injected connect succeeds", out.ok, out.err || "");
  check("session fid + scopes + byo flag",
    out.ok && out.s.fid === FID && out.s.byo === true &&
    out.s.scopes.includes("cast.publish"));
  const calls = await page.evaluate(() => window.__walletCalls);
  const methods = calls.map(c => c.method);
  check("wallet only asked accounts + typed data",
    methods.every(m => ["eth_requestAccounts", "eth_accounts",
      "eth_chainId", "wallet_switchEthereumChain",
      "eth_signTypedData_v4"].includes(m)), methods.join(","));
  const typed = calls.filter(c => c.method === "eth_signTypedData_v4")
    .map(c => c.params[1]);
  check("exactly KeyAdd + SignedKeyRequest typed structs",
    typed.length === 2 && typed[0].primaryType === "KeyAdd" &&
    typed[1].primaryType === "SignedKeyRequest" &&
    typed[0].domain.name === "Farcaster KeyAdd" &&
    // MetaMask defaults a missing EIP712Domain to empty fields and
    // signs an empty-domain digest; both structs must spell it out.
    typed.every(t => JSON.stringify(t.types.EIP712Domain) ===
      JSON.stringify([{ name: "name", type: "string" },
        { name: "version", type: "string" },
        { name: "chainId", type: "uint256" }])) &&
    typed[0].message.fid === FID &&
    JSON.stringify(typed[0].message.scopes) === "[1,3]" &&
    typed[0].message.ttl === 7 * 86400);
  check("signer landed on node (verified, not assumed)",
    state.signers.length === 1 &&
    state.signers[0].key === out.s.signerPub);
  const extractable = await page.evaluate(async () => {
    const rec = await HyperpassBYO._internals.loadSigner(
      "byo-test", "4294967999",
      Hyperpass.walletSession("byo-test").signerPub);
    let exportRejected = false;
    try { await crypto.subtle.exportKey("pkcs8", rec.privateKey); }
    catch (e) { exportRejected = true; }
    return { extractable: rec.privateKey.extractable, exportRejected };
  });
  check("app-local signer non-extractable, export rejects",
    extractable.extractable === false && extractable.exportRejected);
  // Silent reuse: no new wallet prompt.
  const before = (await page.evaluate(() => window.__walletCalls)).length;
  const again = await page.evaluate(() => Hyperpass.connectWallet({
    app: "byo-test", scopes: ["cast.publish"] }));
  const after = (await page.evaluate(() => window.__walletCalls)).length;
  check("silent reuse, no wallet prompt", again.fid === FID && after === before);
  // Silent cast with app-local signer.
  const cast = await page.evaluate(() => Hyperpass.walletRequest({
    type: "cast.publish", app: "byo-test", text: "hello byo" }));
  check("walletRequest cast submits", !!cast.hash);
  const unified = await page.evaluate(() => ({
    session: Hyperpass.session(),
    wallet: Hyperpass.walletSession("byo-test") }));
  check("wallet session is unified Hyperpass session",
    unified.session && unified.session.byo === true &&
    unified.session.guestPass === true &&
    unified.session.displayName === "Wallet User" &&
    unified.wallet.fid === FID);
  const unifiedCast = await page.evaluate(() => Hyperpass.request({
    type: "cast.publish", app: "byo-test", text: "unified silent" }));
  check("unified request signs silently with wallet signer",
    !!unifiedCast.hash);
  // Session row lost + stale pending attempt: live signer record
  // recovers silently, no wallet prompt, no consent, no KEY_ADD.
  const submitsBeforeRecover = state.submits.length;
  await page.evaluate(() => {
    localStorage.removeItem("hyperpass-byo-session:byo-test");
    sessionStorage.setItem("hyperpass-byo-pending:byo-test",
      JSON.stringify({ app: "byo-test", scopes: ["link.follow"],
        signerPub: "00".repeat(32), at: Date.now(), step: "sign" }));
  });
  const recovered = await page.evaluate(() => Hyperpass.connectWallet({
    app: "byo-test", scopes: ["cast.publish"] }));
  const afterRecover = (await page.evaluate(() =>
    window.__walletCalls)).length;
  check("wallet session lost: live signer recovers silent, pending cleared",
    recovered.fid === FID && afterRecover === after &&
    state.submits.length === submitsBeforeRecover &&
    await page.evaluate(() =>
      !sessionStorage.getItem("hyperpass-byo-pending:byo-test")));
  // Wider scope: consent marks existing scopes Already allowed.
  const wp = page.evaluate(() => Hyperpass.connectWallet({
    app: "byo-test", appName: "BYO Test",
    scopes: ["cast.publish", "link.follow"], durationDays: 30 })
    .then(s => ({ ok: true, s }), e => ({ ok: false, err: e.message })));
  await page.waitForSelector("#hp-byo-w0", { timeout: 10000 });
  await page.click("#hp-byo-w0");
  await page.waitForSelector("#hp-byo-allow", { timeout: 10000 });
  const widerText = await page.evaluate(() =>
    document.querySelector("[role=dialog]").textContent);
  check("wider consent shows Already allowed + new scope",
    /Already allowed/.test(widerText) &&
    /Follow accounts for you/.test(widerText));
  await page.click("#hp-byo-allow");
  const wider = await wp;
  check("wider scope grant succeeds", wider.ok, wider.err || "");
  // Scope guard.
  const scopeErr = await page.evaluate(() => Hyperpass.walletRequest({
    type: "profile.update", app: "byo-test", field: "display", value: "Nope" })
    .then(() => "", e => e.message));
  check("ungranted scope refused locally", /does not cover/.test(scopeErr));
  // Near expiry is still covered: silent reuse, no pre-emptive
  // renewal consent or KEY_ADD while the signer is live.
  const callsBeforeNear = (await page.evaluate(() =>
    window.__walletCalls)).length;
  const submitsBeforeNear = state.submits.length;
  await page.evaluate(async () => {
    const sess = JSON.parse(localStorage.getItem(
      "hyperpass-byo-session:byo-test"));
    sess.expiresAt = Date.now() + 3600000;
    localStorage.setItem("hyperpass-byo-session:byo-test",
      JSON.stringify(sess));
    const rec = await HyperpassBYO._internals.loadSigner(
      "byo-test", sess.fid, sess.signerPub);
    rec.exp = sess.expiresAt;
    const db = await new Promise((resolve, reject) => {
      const r = indexedDB.open("hyperpass-byo", 1);
      r.onsuccess = () => resolve(r.result);
      r.onerror = () => reject(r.error);
    });
    await new Promise((resolve, reject) => {
      const r = db.transaction("signers", "readwrite")
        .objectStore("signers")
        .put(rec, "byo-test|" + sess.fid + "|" + sess.signerPub);
      r.onsuccess = resolve; r.onerror = () => reject(r.error);
    });
  });
  state.signers = state.signers.map(x => ({ ...x,
    expiresAt: Math.floor(Date.now() / 1000) + 3600 }));
  const near = await page.evaluate(() => Hyperpass.connect({
    app: "byo-test", scopes: ["cast.publish"] }));
  check("wallet near expiry covered: silent, no renewal KEY_ADD",
    near.fid === FID &&
    (await page.evaluate(() => window.__walletCalls)).length ===
      callsBeforeNear &&
    state.submits.length === submitsBeforeNear);
  // Revoke: KeyRemove typed data, node verified gone.
  const rp = page.evaluate(() => Hyperpass.revokeWalletSigner({
    app: "byo-test" }).then(s => ({ ok: true, s }),
    e => ({ ok: false, err: e.message })));
  await page.waitForSelector("#hp-byo-revoke", { timeout: 10000 });
  await page.click("#hp-byo-revoke");
  await page.waitForSelector("#hp-byo-w0", { timeout: 10000 });
  await page.click("#hp-byo-w0");
  const rout = await rp;
  check("revoke succeeds", rout.ok, rout.err || "");
  check("current signer gone from node after revoke",
    !state.signers.some(x => x.key === wider.s.signerPub));
  const typed2 = (await page.evaluate(() => window.__walletCalls))
    .filter(c => c.method === "eth_signTypedData_v4")
    .map(c => c.params[1].primaryType);
  check("revoke signed KeyRemove only",
    typed2[typed2.length - 1] === "KeyRemove");
  await ctx.close();
}

// ---- WalletConnect factory + mobile sheet + rejection + renew ----
{
  state.signers = []; state.submits = []; state.currentUserNonce = 0;
  const { ctx, page } = await newPage({ width: 390, height: 844 });
  // Rejection first: plain error, pending intent kept for retry.
  await page.evaluate(() => { window.__rejectNextSign = true; });
  const p1 = page.evaluate(() => Hyperpass.connectWallet({
    app: "byo-mobile", appName: "BYO Mobile",
    scopes: ["cast.publish"], durationDays: 7,
    walletConnect: { projectId: "test-project",
      createProvider: window.__wcFactory } })
    .then(s => ({ ok: true, s }), e => ({ ok: false, err: e.message })));
  await page.waitForSelector("#hp-byo-wc", { timeout: 10000 });
  await page.screenshot({ path: path.join(shotDir, "byo-pick-wallet-mobile.png") });
  await page.click("#hp-byo-wc");
  await page.waitForSelector("#hp-byo-allow", { timeout: 10000 });
  await page.click("#hp-byo-allow");
  const out1 = await p1;
  check("wallet rejection is plain, nothing approved",
    !out1.ok && /declined in your wallet/.test(out1.err), out1.err || "");
  check("no signer landed after rejection", state.signers.length === 0);
  // Retry resumes same pending signer (mobile return shape).
  const pendingPub = await page.evaluate(() =>
    HyperpassBYO._internals.readPending("byo-mobile").signerPub);
  const p2 = page.evaluate(() => Hyperpass.connectWallet({
    app: "byo-mobile", appName: "BYO Mobile",
    scopes: ["cast.publish"], durationDays: 7,
    walletConnect: { projectId: "test-project",
      createProvider: window.__wcFactory } })
    .then(s => ({ ok: true, s }), e => ({ ok: false, err: e.message })));
  await page.waitForSelector("#hp-byo-wc", { timeout: 10000 });
  await page.click("#hp-byo-wc");
  await page.waitForSelector("#hp-byo-allow", { timeout: 10000 });
  await page.screenshot({ path: path.join(shotDir, "byo-consent-mobile.png") });
  await page.click("#hp-byo-allow");
  const out2 = await p2;
  check("WalletConnect connect succeeds", out2.ok, out2.err || "");
  check("retry reused pending signer, no second mint",
    out2.ok && out2.s.signerPub === pendingPub);
  const wcCfg = await page.evaluate(() => window.__wcCfg);
  check("WC v2 config: projectId, typed-data method only, chain 1",
    wcCfg.projectId === "test-project" &&
    JSON.stringify(wcCfg.methods) === '["eth_signTypedData_v4"]' &&
    JSON.stringify(wcCfg.optionalChains) === "[1]");
  // Renew: fresh signer lands, old revoked.
  const oldPub = out2.s.signerPub;
  const rp = page.evaluate(() => Hyperpass.renewWalletSigner({
    app: "byo-mobile", appName: "BYO Mobile",
    scopes: ["cast.publish"], durationDays: 7,
    walletConnect: { projectId: "test-project",
      createProvider: window.__wcFactory } })
    .then(s => ({ ok: true, s }), e => ({ ok: false, err: e.message })));
  // Grant sheet, then revoke-old sheet: pick WC + allow each time.
  for (let i = 0; i < 2; i++) {
    await page.waitForSelector("#hp-byo-wc", { timeout: 10000 });
    await page.click("#hp-byo-wc");
    const allow = await page.waitForSelector("#hp-byo-allow",
      { timeout: 3000 }).catch(() => null);
    if (allow) await page.click("#hp-byo-allow");
    const revoke = await page.waitForSelector("#hp-byo-revoke",
      { timeout: 3000 }).catch(() => null);
    if (revoke) await page.click("#hp-byo-revoke");
  }
  const rout = await rp;
  check("renew succeeds with fresh signer",
    rout.ok && rout.s.signerPub !== oldPub, rout.err || "");
  check("renew revoked old signer on node",
    rout.ok && rout.s.oldRevoked === true &&
    state.signers.length === 1 &&
    state.signers[0].key === rout.s.signerPub,
    JSON.stringify(state.signers.map(x => x.key.slice(0, 8))));
  await ctx.close();
}

// ---- nonce replay: node rejects, re-sign once with fresh nonce ----
{
  state.signers = []; state.submits = []; state.currentUserNonce = 0;
  state.submitMode = "nonce";
  const { ctx, page } = await newPage({ width: 390, height: 844 });
  const p = page.evaluate(() => Hyperpass.connectWallet({
    app: "byo-replay", appName: "BYO Replay",
    scopes: ["cast.publish"], durationDays: 7 })
    .then(s => ({ ok: true, s }), e => ({ ok: false, err: e.message })));
  await page.waitForSelector("#hp-byo-w0", { timeout: 10000 });
  await page.click("#hp-byo-w0");
  await page.waitForSelector("#hp-byo-allow", { timeout: 10000 });
  await page.click("#hp-byo-allow");
  // No second consent: same scopes already approved, re-sign only.
  const out = await p;
  check("nonce replay recovered by one re-sign", out.ok, out.err || "");
  const nonces = (await page.evaluate(() => window.__walletCalls))
    .filter(c => c.method === "eth_signTypedData_v4" &&
      c.params[1].primaryType === "KeyAdd")
    .map(c => c.params[1].message.nonce);
  check("re-sign used a fresh nonce",
    nonces.length === 2 && nonces[1] > nonces[0], nonces.join(","));
  await ctx.close();
}

// ---- node rejection: exact error surfaced, retry re-signs ----
{
  state.signers = []; state.submits = []; state.currentUserNonce = 0;
  state.submitMode = "reject";
  const { ctx, page } = await newPage({ width: 390, height: 844 });
  const p = page.evaluate(() => Hyperpass.connectWallet({
    app: "byo-reject", appName: "BYO Reject",
    scopes: ["cast.publish"], durationDays: 7 })
    .then(s => ({ ok: true, s }), e => ({ ok: false, err: e.message })));
  await page.waitForSelector("#hp-byo-w0", { timeout: 10000 });
  await page.click("#hp-byo-w0");
  await page.waitForSelector("#hp-byo-allow", { timeout: 10000 });
  await page.click("#hp-byo-allow");
  const out = await p;
  check("node rejection surfaces exact status + body",
    !out.ok && /HTTP 400/.test(out.err) &&
    /SignedKeyRequest metadata malformed: signature verify failed/
      .test(out.err), out.err || "");
  const pending = await page.evaluate(() =>
    HyperpassBYO._internals.readPending("byo-reject"));
  check("rejected bytes cleared, retry will re-sign same signer",
    pending && !pending.message && !pending.kaSig && !!pending.signerPub);
  await ctx.close();
}

// ---- custody lookup: native, legacy, associated, miss, outage ----
{
  const { ctx, page } = await newPage({ width: 390, height: 844 });
  await page.evaluate(async origin => {
    for (const f of ["auth-crypto.js", "hypersnap.js", "byo-wallet.js"])
      await new Promise((resolve, reject) => {
        const s = document.createElement("script");
        s.src = origin + "/" + f; s.onload = resolve; s.onerror = reject;
        document.head.appendChild(s);
      });
  }, base);
  const lookup = (mode, address, nodes = [base]) => {
    state.lookupMode = mode;
    return page.evaluate(({ address, nodes }) =>
      HyperpassBYO._internals.makeNode({ nodes })
        .fidForCustody(address)
        .then(x => ({ ok: true, x }), e => ({ ok: false, err: e.message })),
      { address, nodes });
  };
  const legacy = await lookup("legacy",
    "0x85F9886C48B17B534F3A64F2460DD9C04AB9A236");
  check("legacy custody lookup is case-insensitive",
    legacy.ok && legacy.x.fid === "4163" && legacy.x.legacy === true,
    JSON.stringify(legacy));
  const associated = await lookup("associated",
    "0x8b80755c441d355405ca7571443bb9247b77ec16");
  check("verified address is associated, not custody",
    associated.ok && associated.x.fid === null &&
    associated.x.associatedFid === "4163" &&
    associated.x.relation === "verified" &&
    associated.x.associatedCustody ===
      "0x85f9886c48b17b534f3a64f2460dd9c04ab9a236",
    JSON.stringify(associated));
  const associatedCustody = await lookup("associated-custody",
    "0x8b80755c441d355405ca7571443bb9247b77ec16");
  check("custody-address association is not a false miss",
    associatedCustody.ok && associatedCustody.x.fid === null &&
    associatedCustody.x.associatedFid === "4163" &&
    associatedCustody.x.relation === "verified",
    JSON.stringify(associatedCustody));
  const unrelated = await lookup("unrelated",
    "0x3ad443f134efb23276c4dcde5fdfa1887504ba79");
  check("unrelated bulk user is unavailable, never associated/no-ID",
    !unrelated.ok && /Could not check Hypersnap/.test(unrelated.err),
    JSON.stringify(unrelated));
  const miss = await lookup("miss",
    "0x0000000000000000000000000000000000000000");
  check("definitive miss returns no FID",
    miss.ok && miss.x.fid === null && !miss.x.associatedFid,
    JSON.stringify(miss));
  const outage = await lookup("unavailable",
    "0x0000000000000000000000000000000000000000");
  check("node error is unavailable, never not-found",
    !outage.ok && /Could not check Hypersnap/.test(outage.err) &&
    /may still own an ID/.test(outage.err), JSON.stringify(outage));
  const fallback = await lookup("legacy",
    "0x85f9886c48b17b534f3a64f2460dd9c04ab9a236",
    ["http://127.0.0.1:1", base]);
  check("second node fallback finds legacy custody",
    fallback.ok && fallback.x.fid === "4163", JSON.stringify(fallback));
  state.lookupMode = "native";
  await ctx.close();
}

// ---- unified chooser wallet door + account select ----
{
  state.signers = []; state.submits = []; state.currentUserNonce = 0;
  state.lookupMode = "native";
  const { ctx, page } = await newPage({ width: 390, height: 844 });
  await page.evaluate(async origin => {
    await new Promise((resolve, reject) => {
      const el = document.createElement("script");
      el.src = origin + "/auth-crypto.js";
      el.onload = resolve; el.onerror = reject;
      document.head.appendChild(el);
    });
    const custody = HSAuth.custodyAddress(
      HSAuth.unhex(window.__mockCustodyPriv));
    window.__mockAccounts = [
      "0x0000000000000000000000000000000000000000", custody];
  }, base);
  const p = page.evaluate(() => Hyperpass.connect({
    app: "byo-chooser", appName: "BYO Chooser",
    scopes: ["cast.publish"], prompt: "select_account",
    placement: "modal" })
    .then(s => ({ ok: true, s }), e => ({ ok: false, err: e.message })));
  await page.waitForFunction(() =>
    document.querySelectorAll("iframe").length >= 2, null,
    { timeout: 10000 });
  const frames = page.frames().filter(f => f !== page.mainFrame());
  const frame = frames[frames.length - 1];
  await frame.waitForSelector("#walletDoor", { timeout: 10000 });
  const doors = await frame.evaluate(() =>
    [...document.querySelectorAll("#stepStart button")]
      .filter(b => b.offsetParent !== null)
      .map(b => b.textContent.trim()));
  check("unified chooser has passkey/guest/seed/wallet doors",
    doors.includes("Use my passkey") &&
    doors.includes("Use a guest pass instead") &&
    doors.includes("Use a seed phrase") &&
    doors.includes("Use my wallet"), doors.join(" | "));
  await page.waitForTimeout(400);
  await page.screenshot({ path: path.join(shotDir,
    "byo-unified-chooser-mobile.png") });
  await frame.click("#walletDoor");
  await page.waitForSelector("#hp-byo-w0", { timeout: 10000 });
  await page.click("#hp-byo-w0");
  await page.waitForSelector("#hp-byo-acct1", { timeout: 10000 });
  const acctText = await page.evaluate(() =>
    document.querySelector("[role=dialog]").textContent);
  check("account select before signing, ineligible explained",
    /Choose an account/.test(acctText) &&
    /not listed as a custody wallet/.test(acctText) &&
    /FID 4294967999/.test(acctText), acctText);
  await page.screenshot({ path: path.join(shotDir,
    "byo-account-select-mobile.png") });
  await page.click("#hp-byo-acct1");
  await page.waitForSelector("#hp-byo-allow", { timeout: 10000 });
  await page.click("#hp-byo-allow");
  const out = await p;
  check("chooser wallet door connects unified session",
    out.ok && out.s.byo === true && out.s.fid === FID, out.err || "");
  const sess = await page.evaluate(() => Hyperpass.session());
  check("chooser wallet session visible to app",
    sess && sess.byo === true && sess.app === "byo-chooser");
  // Wallet/account switch: second custody/FID active; first guest
  // pass stays remembered inactive for silent switch-back.
  const oldPub = out.s.signerPub;
  const second = await page.evaluate(async origin => {
    const custody = HSAuth.custodyAddress(
      HSAuth.unhex("22".repeat(32)));
    await fetch(origin + "/test/custody-fid", { method: "POST",
      body: JSON.stringify({ custody, fid: "4294968000" }) });
    window.__mockCustodyPriv = "22".repeat(32);
    window.__mockAccounts = [custody];
    return custody;
  }, base);
  const sp = page.evaluate(() => Hyperpass.connectWallet({
    app: "byo-chooser", appName: "BYO Chooser",
    scopes: ["cast.publish"], forceSwitch: true })
    .then(s => ({ ok: true, s }), e => ({ ok: false, err: e.message })));
  await page.waitForSelector("#hp-byo-w0", { timeout: 10000 });
  await page.click("#hp-byo-w0");
  await page.waitForSelector("#hp-byo-allow", { timeout: 10000 });
  await page.click("#hp-byo-allow");
  const switched = await sp;
  check("wallet switch connects second FID",
    switched.ok && switched.s.fid === "4294968000" &&
    switched.s.custody === second, switched.err || "");
  const stale = await page.evaluate(async oldPub => ({
    session: Hyperpass.session(),
    wallet: Hyperpass.walletSession("byo-chooser"),
    oldSigner: await HyperpassBYO._internals.loadSigner(
      "byo-chooser", "4294967999", oldPub),
  }), oldPub);
  check("switch active identity only, previous remembered inactive",
    stale.session.fid === "4294968000" &&
    stale.wallet.fid === "4294968000" && !!stale.oldSigner);
  const cast2 = await page.evaluate(() => Hyperpass.request({
    type: "cast.publish", app: "byo-chooser", text: "switched" }));
  check("switched signer signs silently", !!cast2.hash &&
    cast2.fid === "4294968000");
  // Kevin Dec 23: generic/different-wallet door + account picker
  // choosing an account that already has a covering guest pass
  // must not re-ask consent or mint a duplicate KEY_ADD.
  // forceSwitch means account choice, never a fresh signer.
  const submitsBeforeSwitchBack = state.submits.length;
  await page.evaluate(async origin => {
    const first = HSAuth.custodyAddress(
      HSAuth.unhex(window.__mockCustodyPriv === "22".repeat(32)
        ? "11".repeat(32) : window.__mockCustodyPriv));
    const secondCustody = HSAuth.custodyAddress(
      HSAuth.unhex("22".repeat(32)));
    window.__mockAccounts = [
      "0x0000000000000000000000000000000000000000",
      first, secondCustody];
    window.__firstCustody = first;
  }, base);
  const bp = page.evaluate(() => Hyperpass.connectWallet({
    app: "byo-chooser", appName: "BYO Chooser",
    scopes: ["cast.publish"], forceSwitch: true })
    .then(s => ({ ok: true, s }), e => ({ ok: false, err: e.message })));
  await page.waitForSelector("#hp-byo-w0", { timeout: 10000 });
  await page.click("#hp-byo-w0");
  await page.waitForSelector("#hp-byo-acct1", { timeout: 10000 });
  const pickerText = await page.evaluate(() =>
    document.querySelector("[role=dialog]").textContent);
  check("picker labels already-allowed guest passes",
    /already allowed here, no approval needed/.test(pickerText),
    pickerText);
  await page.screenshot({ path: path.join(shotDir,
    "byo-picker-already-allowed.png") });
  await page.click("#hp-byo-acct1");
  const back = await bp;
  check("switch-back to covering signer: no consent, no KEY_ADD",
    back.ok && back.s.fid === FID &&
    state.submits.length === submitsBeforeSwitchBack,
    back.err || JSON.stringify(back.s));
  // Renamed app id, same origin: same site, covering guest pass
  // reuses silently. Re-asking here was Kevin's Dec 23 switch
  // re-ask across many accounts after a site republish renamed
  // the app id. (A truly different origin/browser still consents
  // with the per-app/browser explanation.)
  const dp = page.evaluate(() => Hyperpass.connectWallet({
    app: "byo-renamed-app", appName: "Renamed App",
    scopes: ["cast.publish"], forceSwitch: true })
    .then(s => ({ ok: true, s }), e => ({ ok: false, err: e.message })));
  await page.waitForSelector("#hp-byo-w0", { timeout: 10000 });
  await page.click("#hp-byo-w0");
  await page.waitForSelector("#hp-byo-acct1", { timeout: 10000 });
  const renamedPicker = await page.evaluate(() =>
    document.querySelector("[role=dialog]").textContent);
  await page.click("#hp-byo-acct1");
  const renamed = await dp;
  check("renamed app same origin: covering signer silent, no KEY_ADD",
    renamed.ok && renamed.s.fid === FID &&
    /already allowed here, no approval needed/.test(renamedPicker) &&
    state.submits.length === submitsBeforeSwitchBack,
    renamed.err || renamedPicker);
  await ctx.close();
}


// ---- Bring my ID: wallet as second approver of the guest pass ----
{
  state.signers = []; state.submits = []; state.currentUserNonce = 0;
  state.lookupMode = "native";
  const { ctx, page } = await newPage({ width: 390, height: 844 });
  const p = page.evaluate(() => Hyperpass.connect({
    app: "byo-bring", appName: "BYO Bring",
    scopes: ["cast.publish"], prompt: "select_account",
    placement: "modal" })
    .then(s => ({ ok: true, s }), e => ({ ok: false, err: e.message })));
  await page.waitForFunction(() =>
    document.querySelectorAll("iframe").length >= 2, null,
    { timeout: 10000 });
  const frames = page.frames().filter(f => f !== page.mainFrame());
  const frame = frames[frames.length - 1];
  await frame.waitForSelector("#walletDoor", { timeout: 10000 });
  await frame.click("#otherWays summary");
  const bring = await frame.evaluate(() => ({
    devicePrimary: document.getElementById("justUseHere")
      .offsetParent !== null,
    wallet: document.getElementById("haveWallet").offsetParent !== null,
    walletSecondary: document.getElementById("haveWallet")
      .classList.contains("secondary"),
    walletText: document.getElementById("haveWallet").textContent.trim(),
    note: document.getElementById("haveWalletNote").textContent,
    recoverClosed: !document.getElementById("recoverAccount").open,
  }));
  check("can't-use-passkey: device primary, wallet second approver",
    bring.devicePrimary && bring.wallet && bring.walletSecondary &&
    bring.walletText === "Approve with my wallet instead" &&
    /temporary permission/.test(bring.note) &&
    /No passkey needed/.test(bring.note) &&
    bring.recoverClosed, JSON.stringify(bring));
  await page.waitForTimeout(300);
  await page.screenshot({ path: path.join(shotDir,
    "byo-bring-wallet-mobile.png") });
  await frame.click("#haveWallet");
  await page.waitForSelector("#hp-byo-w0", { timeout: 10000 });
  await page.click("#hp-byo-w0");
  await page.waitForSelector("#hp-byo-allow", { timeout: 10000 });
  const consent = await page.evaluate(() =>
    document.querySelector("[role=dialog]").textContent);
  check("bring wallet consent: scopes duration no seed/custody/backup",
    /guest pass/.test(consent) && /Post casts for you/.test(consent) &&
    /Allow for/.test(consent) && /No seed phrase/.test(consent) &&
    /no encrypted backup, no custody key/.test(consent), consent);
  await page.click("#hp-byo-allow");
  const out = await p;
  check("bring wallet connects guest pass session",
    out.ok && out.s.byo === true && out.s.guestPass === true &&
    out.s.fid === FID, out.err || "");
  const silent = await page.evaluate(() => Hyperpass.request({
    type: "cast.publish", app: "byo-bring", text: "bring silent" }));
  check("bring wallet signer signs silently after grant",
    !!silent.hash && silent.fid === FID);
  // Silent reuse: plain connect, no modal, no second KEY_ADD.
  const submitsBefore = state.submits.length;
  const again = await page.evaluate(() => Hyperpass.connect({
    app: "byo-bring", appName: "BYO Bring",
    scopes: ["cast.publish"], placement: "modal" }));
  check("bring wallet silent reuse, no re-ask",
    again.byo === true && state.submits.length === submitsBefore);
  await ctx.close();
}
{
  // Waiting receiver panel: switch approvers mid-device-pass.
  state.signers = []; state.submits = []; state.currentUserNonce = 0;
  state.lookupMode = "native";
  const { ctx, page } = await newPage({ width: 1100, height: 850 });
  const p = page.evaluate(() => Hyperpass.connect({
    app: "byo-bring-wait", appName: "BYO Bring Wait",
    scopes: ["cast.publish"], prompt: "select_account",
    placement: "modal" })
    .then(s => ({ ok: true, s }), e => ({ ok: false, err: e.message })));
  await page.waitForFunction(() =>
    document.querySelectorAll("iframe").length >= 2, null,
    { timeout: 10000 });
  const frames = page.frames().filter(f => f !== page.mainFrame());
  const frame = frames[frames.length - 1];
  await frame.waitForSelector("#justUseHere", { timeout: 10000 });
  await frame.click("#justUseHere");
  await frame.waitForFunction(() =>
    document.getElementById("stepDevicePass").style.display === "block" &&
    document.getElementById("copyPairLink").style.display === "block",
    null, { timeout: 10000 });
  const waiting = await frame.evaluate(async () => ({
    headline: document.getElementById("authHeadline").textContent,
    intro: document.getElementById("authIntro").textContent,
    wallet: document.getElementById("devicePassWallet")
      .offsetParent !== null,
    walletSecondary: document.getElementById("devicePassWallet")
      .classList.contains("secondary"),
    primaries: [...document.querySelectorAll("#stepDevicePass button")]
      .filter(b => b.offsetParent !== null && !b.className)
      .map(b => b.textContent.trim()),
    pendingSigners: (await listSignerRecords())
      .filter(r => r.kind === "device-pass").length,
  }));
  check("bring waiting panel: share primary, wallet secondary",
    waiting.headline === "Bring my ID here" &&
    /or with your wallet/.test(waiting.intro) && waiting.wallet &&
    waiting.walletSecondary && waiting.primaries.length === 1 &&
    /approval link/.test(waiting.primaries[0]) &&
    waiting.pendingSigners === 1, JSON.stringify(waiting));
  await page.waitForTimeout(300);
  await page.screenshot({ path: path.join(shotDir,
    "byo-bring-waiting-wallet-desktop.png") });
  await frame.click("#devicePassWallet");
  await page.waitForSelector("#hp-byo-w0", { timeout: 10000 });
  const pendingAfter = await page.evaluate(async () => {
    const db = await new Promise((resolve, reject) => {
      const r = indexedDB.open("hyperpass-vault", 1);
      r.onsuccess = () => resolve(r.result);
      r.onerror = () => reject(r.error);
    });
    const keys = await new Promise((resolve, reject) => {
      const r = db.transaction("keys").objectStore("keys").getAllKeys();
      r.onsuccess = () => resolve(r.result || []);
      r.onerror = () => reject(r.error);
    });
    return keys.filter(k => String(k).startsWith("signer:device-pass:"))
      .length;
  }).catch(() => -1);
  check("switching to wallet deletes pending device-pass signer",
    pendingAfter === 0, String(pendingAfter));
  await page.click("#hp-byo-w0");
  await page.waitForSelector("#hp-byo-allow", { timeout: 10000 });
  await page.click("#hp-byo-allow");
  const out = await p;
  check("waiting-panel wallet connects guest pass",
    out.ok && out.s.byo === true && out.s.fid === FID, out.err || "");
  await ctx.close();
}

// ---- one active identity: wallet supersedes stale passkey session ----
{
  state.signers = []; state.submits = []; state.currentUserNonce = 0;
  state.lookupMode = "native";
  const { ctx, page } = await newPage({ width: 390, height: 844 });
  await page.evaluate(async origin => {
    await new Promise((resolve, reject) => {
      const el = document.createElement("script");
      el.src = origin + "/auth-crypto.js";
      el.onload = resolve; el.onerror = reject;
      document.head.appendChild(el);
    });
    const custody = HSAuth.custodyAddress(
      HSAuth.unhex(window.__mockCustodyPriv));
    await fetch(origin + "/test/custody-fid", { method: "POST",
      body: JSON.stringify({ custody, fid: "4163" }) });
    localStorage.setItem("hyperpass-session", JSON.stringify({
      origin, at: Date.now() - 60000,
      identity: { app: "byo-identity", fid: "4294967461",
        displayName: "Publisher Demo-1", scopes: ["cast.publish"] } }));
    window.__changes = [];
    Hyperpass.onChange(s => window.__changes.push(s && String(s.fid)));
    const mount = document.createElement("div"); mount.id = "identity-btn";
    const chip = document.createElement("div"); chip.id = "identity-chip";
    const who = document.createElement("div"); who.id = "identity-who";
    document.body.append(mount, chip, who);
    Hyperpass.button({ el: mount, app: "byo-identity",
      appName: "Identity Test", scopes: ["cast.publish"] });
    Hyperpass.identityChip(chip, { prefix: "Commenting as" });
    Hyperpass.onChange(s => { who.textContent = s
      ? "Commenting as " + (s.displayName || s.fid) : ""; });
  }, base);
  const p = page.evaluate(() => Hyperpass.connectWallet({
    app: "byo-identity", appName: "Identity Test",
    scopes: ["cast.publish"], durationDays: 7 })
    .then(s => ({ ok: true, s }), e => ({ ok: false, err: e.message })));
  await page.waitForSelector("#hp-byo-w0", { timeout: 10000 });
  await page.click("#hp-byo-w0");
  await page.waitForSelector("#hp-byo-allow", { timeout: 10000 });
  await page.click("#hp-byo-allow");
  const out = await p;
  check("wallet KMac connects over stale Publisher session",
    out.ok && out.s.fid === "4163" && out.s.displayName === "KMac",
    out.err || JSON.stringify(out.s));
  // Simulate the pre-fix split: app session jar rewritten stale while
  // the wallet guest-pass session remains. Reload clears memory.
  await page.evaluate(origin => {
    localStorage.setItem("hyperpass-session", JSON.stringify({
      origin, at: Date.now() - 60000,
      identity: { app: "byo-identity", fid: "4294967461",
        displayName: "Publisher Demo-1", scopes: ["cast.publish"] } }));
  }, base);
  await page.reload();
  await page.evaluate(origin => {
    Hyperpass.configure({ origin, hypersnapNodes: [origin],
      authHash: null });
    window.__changes = [];
    Hyperpass.onChange(s => window.__changes.push(s && String(s.fid)));
    const mount = document.createElement("div"); mount.id = "identity-btn";
    const chip = document.createElement("div"); chip.id = "identity-chip";
    const who = document.createElement("div"); who.id = "identity-who";
    document.body.append(mount, chip, who);
    Hyperpass.button({ el: mount, app: "byo-identity",
      appName: "Identity Test", scopes: ["cast.publish"] });
    Hyperpass.identityChip(chip, { prefix: "Commenting as" });
    const s = Hyperpass.session();
    who.textContent = s ? "Commenting as " + (s.displayName || s.fid) : "";
    Hyperpass.onChange(s2 => { who.textContent = s2
      ? "Commenting as " + (s2.displayName || s2.fid) : ""; });
  }, base);
  const surfaces = await page.evaluate(() => ({
    session: Hyperpass.session(),
    button: document.querySelector("#identity-btn").textContent,
    chip: document.querySelector("#identity-chip").textContent,
    who: document.querySelector("#identity-who").textContent,
    stored: JSON.parse(localStorage.getItem("hyperpass-session")) }));
  check("session/button/comments all KMac FID 4163 after reload",
    surfaces.session.fid === "4163" &&
    /KMac/.test(surfaces.button) && /KMac/.test(surfaces.chip) &&
    /KMac/.test(surfaces.who) &&
    surfaces.stored.identity.fid === "4163" &&
    !/Publisher Demo-1/.test(surfaces.button + surfaces.chip),
    JSON.stringify(surfaces));
  await page.evaluate(() => Hyperpass.settings({
    app: "byo-identity", appName: "Identity Test" }));
  await page.waitForSelector("#hp-wallet-settings", { timeout: 10000 });
  const settingsText = await page.evaluate(() =>
    document.querySelector("#hp-wallet-settings").textContent);
  check("Settings shows active wallet identity, never stale passkey",
    /KMac/.test(settingsText) && /FID 4163/.test(settingsText) &&
    /Guest pass/.test(settingsText) &&
    !/Publisher Demo-1|4294967461/.test(settingsText), settingsText);
  await page.screenshot({ path: path.join(shotDir,
    "byo-settings-identity-mobile.png") });
  await page.click("#hp-wallet-disconnect");
  await page.waitForFunction(() => !Hyperpass.session());
  const cleared = await page.evaluate(() => ({
    session: Hyperpass.session(),
    wallet: Hyperpass.walletSession("byo-identity"),
    button: document.querySelector("#identity-btn").textContent,
    chip: document.querySelector("#identity-chip").textContent,
    who: document.querySelector("#identity-who").textContent,
    changes: window.__changes,
    settings: !!document.querySelector("#hp-wallet-settings") }));
  check("disconnect clears session/button/comments/settings",
    !cleared.session && !cleared.wallet &&
    /Connect with Hypersnap/.test(cleared.button) &&
    /Not connected/.test(cleared.chip) && cleared.who === "" &&
    cleared.changes[cleared.changes.length - 1] === null &&
    !cleared.settings, JSON.stringify(cleared));
  // Disconnect is not forget: remembered wallet identity + signer
  // stay, chooser lists Continue as KMac via wallet, tap reconnects
  // silently (no wallet prompt, no KEY_ADD, no passkey creation).
  const remembered = await page.evaluate(() =>
    Hyperpass.rememberedWalletAccounts("byo-identity"));
  check("disconnect remembers wallet account for chooser",
    remembered.length === 1 && remembered[0].fid === "4163" &&
    remembered[0].name === "KMac", JSON.stringify(remembered));
  const callsBeforeRow = (await page.evaluate(() =>
    window.__walletCalls)).length;
  const submitsBeforeRow = state.submits.length;
  const rp2 = page.evaluate(() => Hyperpass.connect({
    app: "byo-identity", appName: "Identity Test",
    scopes: ["cast.publish"], prompt: "select_account",
    placement: "modal" })
    .then(s => ({ ok: true, s }), e => ({ ok: false, err: e.message })));
  await page.waitForFunction(() =>
    document.querySelectorAll("iframe").length >= 2, null,
    { timeout: 10000 });
  let frames2 = page.frames().filter(f => f !== page.mainFrame());
  let frame2 = frames2[frames2.length - 1];
  await frame2.waitForSelector("[data-wallet-fid='4163']",
    { timeout: 10000 });
  const rowText = await frame2.evaluate(() =>
    document.querySelector("[data-wallet-fid='4163']").textContent);
  check("chooser Continue row Wallet guest pass, no passkey needed",
    /Continue as KMac via wallet/.test(rowText) &&
    /FID 4163/.test(rowText) &&
    /Wallet guest pass/.test(rowText), rowText);
  await page.waitForTimeout(300);
  await page.screenshot({ path: path.join(shotDir,
    "byo-remembered-chooser-mobile.png") });
  await page.setViewportSize({ width: 1100, height: 850 });
  await page.waitForTimeout(300);
  await page.screenshot({ path: path.join(shotDir,
    "byo-remembered-chooser-desktop.png") });
  await page.setViewportSize({ width: 390, height: 844 });
  await frame2.click("[data-wallet-fid='4163']");
  const rowOut = await rp2;
  check("remembered row reconnects silent, no wallet/KEY_ADD/passkey",
    rowOut.ok && rowOut.s.fid === "4163" && rowOut.s.byo === true &&
    (await page.evaluate(() => window.__walletCalls)).length ===
      callsBeforeRow &&
    state.submits.length === submitsBeforeRow,
    rowOut.err || "");
  // Revoke deletes signer/permission but keeps remembered row;
  // next tap must ask wallet to re-approve.
  const revP = page.evaluate(() => Hyperpass.revokeWalletSigner({
    app: "byo-identity", appName: "Identity Test" })
    .then(s => ({ ok: true, s }), e => ({ ok: false, err: e.message })));
  await page.waitForSelector("#hp-byo-revoke", { timeout: 10000 });
  await page.click("#hp-byo-revoke");
  await page.waitForSelector("#hp-byo-w0", { timeout: 10000 });
  await page.click("#hp-byo-w0");
  const revOut = await revP;
  check("revoke keeps remembered row, signer gone",
    revOut.ok && await page.evaluate(() =>
      Hyperpass.rememberedWalletAccounts("byo-identity").length === 1 &&
      !Hyperpass.session()), revOut.err || "");
  const submitsBeforeReapprove = state.submits.length;
  const rp3 = page.evaluate(() => Hyperpass.connect({
    app: "byo-identity", appName: "Identity Test",
    scopes: ["cast.publish"], prompt: "select_account",
    placement: "modal" })
    .then(s => ({ ok: true, s }), e => ({ ok: false, err: e.message })));
  await page.waitForFunction(() =>
    document.querySelectorAll("iframe").length >= 2, null,
    { timeout: 10000 });
  frames2 = page.frames().filter(f => f !== page.mainFrame());
  frame2 = frames2[frames2.length - 1];
  await frame2.waitForSelector("[data-wallet-fid='4163']",
    { timeout: 10000 });
  const revokedRow = await frame2.evaluate(() =>
    document.querySelector("[data-wallet-fid='4163']").textContent);
  check("revoked row says wallet approval needed",
    /approval needed/.test(revokedRow), revokedRow);
  await frame2.click("[data-wallet-fid='4163']");
  await page.waitForSelector("#hp-byo-w0", { timeout: 10000 });
  await page.click("#hp-byo-w0");
  await page.waitForSelector("#hp-byo-allow", { timeout: 10000 });
  await page.click("#hp-byo-allow");
  const reOut = await rp3;
  check("revoked row re-approves with wallet, new KEY_ADD",
    reOut.ok && reOut.s.fid === "4163" &&
    state.submits.length > submitsBeforeReapprove, reOut.err || "");
  // Forget is explicit delete: row + signer + session gone.
  await page.evaluate(() => Hyperpass.settings({
    app: "byo-identity", appName: "Identity Test" }));
  await page.waitForSelector("#hp-wallet-forget", { timeout: 10000 });
  const forgetText = await page.evaluate(() =>
    document.querySelector("#hp-wallet-settings").textContent);
  check("settings distinguishes disconnect/forget/revoke, no passkey",
    /Disconnect keeps/.test(forgetText) &&
    /Forget removes/.test(forgetText) &&
    /Revoke removes/.test(forgetText) &&
    /No passkey is needed/.test(forgetText), forgetText);
  await page.click("#hp-wallet-forget");
  await page.waitForFunction(() => !Hyperpass.session());
  const forgotten = await page.evaluate(async () => ({
    remembered: Hyperpass.rememberedWalletAccounts("byo-identity"),
    wallet: Hyperpass.walletSession("byo-identity"),
  }));
  check("forget removes remembered row and session",
    forgotten.remembered.length === 0 && !forgotten.wallet,
    JSON.stringify(forgotten));
  await ctx.close();
}


// ---- Kevin Dec 23: pill Disconnect + many-account switch ----
// Three wallet accounts granted the same app/browser. Pill menu
// Disconnect must clear every surface, keep remembered rows, and
// never auto-reconnect. Switching among the three must be silent:
// no consent, no wallet prompt, no duplicate KEY_ADD. A renamed
// app id on the same origin reuses too. Only a genuinely new
// scope consents, covered scopes Already allowed.
{
  state.signers = []; state.submits = []; state.currentUserNonce = 0;
  state.lookupMode = "native"; state.custodyFids = {};
  const { ctx, page } = await newPage({ width: 390, height: 844 });
  const accounts = [
    { priv: "11", fid: "4294967999" },
    { priv: "22", fid: "4294968000" },
    { priv: "33", fid: "4294968001" },
  ];
  await page.evaluate(async origin => {
    for (const src of ["/auth-crypto.js", "/hypersnap.js"]) {
      await new Promise((resolve, reject) => {
        const el = document.createElement("script");
        el.src = origin + src; el.onload = resolve;
        el.onerror = reject; document.head.appendChild(el);
      });
    }
  }, base);
  for (const a of accounts) {
    a.custody = await page.evaluate(async ({ origin, priv, fid }) => {
      const custody = HSAuth.custodyAddress(
        HSAuth.unhex(priv.repeat(32)));
      await fetch(origin + "/test/custody-fid", { method: "POST",
        body: JSON.stringify({ custody, fid }) });
      window.__mockCustodyPriv = priv.repeat(32);
      window.__mockAccounts = [custody];
      return custody;
    }, { origin: base, priv: a.priv, fid: a.fid });
    const gp = page.evaluate(() => Hyperpass.connectWallet({
      app: "byo-many", appName: "Many Accounts",
      scopes: ["cast.publish", "reaction.like"],
      forceSwitch: true, durationDays: 30 })
      .then(s => ({ ok: true, s }),
        e => ({ ok: false, err: e.message })));
    await page.waitForSelector("#hp-byo-w0", { timeout: 10000 });
    await page.click("#hp-byo-w0");
    await page.waitForSelector("#hp-byo-allow", { timeout: 10000 });
    await page.click("#hp-byo-allow");
    const granted = await gp;
    check("many-account grant " + a.fid,
      granted.ok && granted.s.fid === a.fid, granted.err || "");
  }
  await page.evaluate(() => {
    const mount = document.createElement("div");
    mount.id = "many-btn";
    document.body.insertBefore(mount, document.body.firstChild);
    Hyperpass.button({ el: mount, app: "byo-many",
      appName: "Many Accounts",
      scopes: ["cast.publish", "reaction.like"] });
  });
  await page.waitForFunction(() =>
    /Wallet User/.test(document.querySelector("#many-btn").textContent));
  // Open the ID pill menu and click Disconnect, exactly as Kevin did.
  await page.evaluate(() => {
    document.querySelector("#many-btn").scrollIntoView();
    document.querySelector("#many-btn button").click();
  });
  await page.waitForFunction(() =>
    [...document.querySelectorAll("#many-btn button")]
      .some(b => b.textContent.trim() === "Disconnect" &&
        b.offsetParent !== null));
  await page.screenshot({ path: path.join(shotDir,
    "byo-pill-menu-mobile.png") });
  await page.evaluate(() =>
    [...document.querySelectorAll("#many-btn button")]
      .find(b => b.textContent.trim() === "Disconnect").click());
  await page.waitForFunction(() => !Hyperpass.session() &&
    /Connect with Hypersnap/.test(
      document.querySelector("#many-btn").textContent));
  const pillCleared = await page.evaluate(() => ({
    session: Hyperpass.session(),
    wallet: Hyperpass.walletSession("byo-many"),
    button: document.querySelector("#many-btn").textContent,
    remembered: Hyperpass.rememberedWalletAccounts("byo-many")
      .map(x => x.fid).sort(),
  }));
  check("pill Disconnect clears session, remembered rows stay",
    !pillCleared.session && !pillCleared.wallet &&
    /Connect with Hypersnap/.test(pillCleared.button) &&
    JSON.stringify(pillCleared.remembered) ===
      JSON.stringify(accounts.map(a => a.fid).sort()),
    JSON.stringify(pillCleared));
  await page.screenshot({ path: path.join(shotDir,
    "byo-pill-disconnected-mobile.png") });
  // Reload: no auto-reconnect.
  await page.reload();
  await page.evaluate(origin => {
    Hyperpass.configure({ origin, hypersnapNodes: [origin],
      authHash: null });
  }, base);
  const afterReload = await page.evaluate(() => ({
    session: Hyperpass.session(),
    remembered: Hyperpass.rememberedWalletAccounts("byo-many").length,
  }));
  check("disconnect survives reload, no auto-reconnect",
    !afterReload.session && afterReload.remembered === 3,
    JSON.stringify(afterReload));
  // No-prompt connect after disconnect must not silently resurrect;
  // it shows the chooser. Picking a row reconnects silent.
  const callsBefore = (await page.evaluate(() =>
    window.__walletCalls)).length;
  const submitsBefore = state.submits.length;
  const pickRow = async fid => {
    const cp = page.evaluate(() => Hyperpass.connect({
      app: "byo-many", appName: "Many Accounts",
      scopes: ["cast.publish", "reaction.like"],
      prompt: "select_account", placement: "modal" })
      .then(s => ({ ok: true, s }),
        e => ({ ok: false, err: e.message })));
    await page.waitForFunction(() =>
      document.querySelectorAll("iframe").length >= 2, null,
      { timeout: 10000 });
    const frames = page.frames().filter(f => f !== page.mainFrame());
    const frame = frames[frames.length - 1];
    await frame.waitForSelector("[data-wallet-fid='" + fid + "']",
      { timeout: 10000 });
    const rows = await frame.evaluate(() =>
      [...document.querySelectorAll("[data-wallet-fid]")]
        .map(b => b.getAttribute("data-wallet-fid")));
    await frame.click("[data-wallet-fid='" + fid + "']");
    return { out: await cp, rows };
  };
  const first = await pickRow(accounts[0].fid);
  check("chooser lists all many accounts, row reconnect silent",
    first.out.ok && first.out.s.fid === accounts[0].fid &&
    accounts.every(a => first.rows.includes(a.fid)),
    first.out.err || first.rows.join(","));
  for (const a of [accounts[1], accounts[2], accounts[0]]) {
    const switched = await pickRow(a.fid);
    check("switch to " + a.fid + " silent, no consent/KEY_ADD",
      switched.out.ok && switched.out.s.fid === a.fid &&
      state.submits.length === submitsBefore &&
      (await page.evaluate(() => window.__walletCalls)).length ===
        callsBefore,
      switched.out.err || "");
  }
  await page.screenshot({ path: path.join(shotDir,
    "byo-many-switch-mobile.png") });
  // Renamed app id, same origin: silent reuse + rows still listed.
  const renamed = await page.evaluate(({ fid, custody }) =>
    Hyperpass.connectWallet({ app: "byo-many-renamed",
      appName: "Many Renamed",
      scopes: ["cast.publish", "reaction.like"],
      expectedFid: fid, expectedCustody: custody })
      .then(s => ({ ok: true, s }),
        e => ({ ok: false, err: e.message })),
    { fid: accounts[1].fid, custody: accounts[1].custody });
  const renamedRows = await page.evaluate(() =>
    Hyperpass.rememberedWalletAccounts("byo-many-renamed").length);
  check("renamed app id reuses covering signer silent",
    renamed.ok && renamed.s.fid === accounts[1].fid &&
    renamedRows === 3 &&
    state.submits.length === submitsBefore &&
    (await page.evaluate(() => window.__walletCalls)).length ===
      callsBefore,
    renamed.err || "rows=" + renamedRows);
  // Genuinely new scope: covered Already allowed, cancel mints 0.
  await page.evaluate(custody => {
    window.__mockCustodyPriv = "22".repeat(32);
    window.__mockAccounts = [custody];
  }, accounts[1].custody);
  const wp = page.evaluate(({ fid, custody }) =>
    Hyperpass.connectWallet({ app: "byo-many",
      appName: "Many Accounts",
      scopes: ["cast.publish", "reaction.like", "link.follow"],
      expectedFid: fid, expectedCustody: custody,
      forceSwitch: true })
      .then(s => ({ ok: true, s }),
        e => ({ ok: false, err: e.message })),
    { fid: accounts[1].fid, custody: accounts[1].custody });
  await page.waitForSelector("#hp-byo-w0", { timeout: 10000 });
  await page.click("#hp-byo-w0");
  await page.waitForSelector("#hp-byo-allow", { timeout: 10000 });
  const widerText = await page.evaluate(() =>
    document.querySelector("[role=dialog]").textContent);
  check("new scope only: covered scopes Already allowed",
    /Already allowed/.test(widerText) &&
    /Follow accounts for you/.test(widerText), widerText);
  await page.click("#hp-byo-cancel");
  const widerOut = await wp;
  check("new scope cancel mints nothing",
    !widerOut.ok && state.submits.length === submitsBefore,
    widerOut.err || "");
  await ctx.close();
}


await browser.close();
server.close();
console.log(failures ? failures + " FAILURES" : "ALL PASS");
process.exit(failures ? 1 : 0);
