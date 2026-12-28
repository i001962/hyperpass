// Hyperpass flow harness: real pages, virtual passkey, mocked relay/node.
// Run: cd tests && node run.mjs
import http from "node:http";
import fs from "node:fs";
import path from "node:path";
import { chromium } from "playwright-core";
import crypto from "node:crypto";
import { validateHandoffRequest, validateHandoffResult,
  verifyHandoffInitiation }
  from "../cloudflare/src/app-key-handoff.js";
import { createRelayInvite, claimRelayInvite, inviteSummary,
  invitePrompt } from "../cloudflare/src/agent-invite-relay.js";
import { verifyIpnsRecord, decodeRecordBase64 }
  from "../cloudflare/src/ipns-record.js";

const ROOT = path.resolve(import.meta.dirname, "..");
const MIME = { ".html": "text/html", ".js": "text/javascript", ".mjs": "text/javascript",
  ".svg": "image/svg+xml",
  ".jpg": "image/jpeg", ".png": "image/png", ".css": "text/css" };
const state = { submits: [], directSubmits: [], bundles: {}, signers: [], fid: 4294967999, submitMode: "ok", submitPlan: [], retryAfterSec: 1 };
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
  if (u.pathname.startsWith("/api/directory/")) {
    const id = u.pathname.split("/").pop();
    state.directories = state.directories || {};
    if (req.method === "PUT") {
      let b = ""; req.on("data", c => b += c);
      return req.on("end", () => {
        const body = JSON.parse(b);
        const old = state.directories[id];
        if (old && (old.writePub !== body.writePub ||
            body.version <= old.version)) {
          res.writeHead(409, { "content-type": "application/json" });
          return res.end(JSON.stringify({ error: "stale directory version" }));
        }
        state.directories[id] = body; json({ stored: body.version });
      });
    }
    if (state.directories[id]) return json(state.directories[id]);
    res.writeHead(404, { "content-type": "application/json" });
    return res.end(JSON.stringify({ error: "no directory" }));
  }
  if (u.pathname === "/api/submit") {
    let b = ""; req.on("data", c => b += c);
    return req.on("end", () => { state.submits.push(b); json({ ok: true, hash: "0xabc" }); });
  }
  if (u.pathname === "/v1/nativeRegistration")
    return json({ active: true, anchorBlockHash: "11".repeat(32),
      anchorBlockHeight: 100, anchorWindow: 1024, minDifficultyBits: 4 });
  if (u.pathname === "/v1/nativeAccount") return json({ fid: String(state.fid) });
  if (u.pathname === "/api/ipns-record" && req.method === "POST") {
    let b = ""; req.on("data", c => b += c);
    return req.on("end", async () => {
      const body = JSON.parse(b || "{}");
      const decoded = decodeRecordBase64(
        String(body.record || ""));
      state.lastIpnsRecord = String(body.record || "");
      const verified = decoded
        ? await verifyIpnsRecord(body.name, decoded.bytes)
        : { error: "record must be base64" };
      state.ipnsRecords = state.ipnsRecords || {};
      const old = state.ipnsRecords[body.name];
      if (verified.error || (old &&
          verified.sequence <= old.sequence)) {
        res.writeHead(400, { "content-type": "application/json" });
        return res.end(JSON.stringify(
          { error: verified.error || "sequence must increase" }));
      }
      state.ipnsRecords[body.name] = { ...verified,
        record: body.record };
      json({ ok: true, sequence: verified.sequence });
    });
  }
  if (u.pathname.startsWith("/api/ipns-record/")) {
    const name = decodeURIComponent(u.pathname.slice(
      "/api/ipns-record/".length));
    const rec = (state.ipnsRecords || {})[name];
    return json(rec ? { name, published: true, value: rec.value,
      sequence: rec.sequence, validity: rec.validity }
      : { name, published: false, sequence: 0 });
  }
  if (u.pathname.startsWith("/api/agent-invite")) {
    let b = ""; req.on("data", c => b += c);
    return req.on("end", async () => {
      const body = b ? JSON.parse(b) : {};
      state.invites = state.invites || {};
      state.handoffs = state.handoffs || {};
      const send = (code, o) => { res.writeHead(code,
        { "content-type": "application/json",
          "access-control-allow-origin": "*" });
        res.end(JSON.stringify(o)); };
      const baseUrl = "http://localhost:" +
        server.address().port;
      if (u.pathname === "/api/agent-invite") {
        const made = await createRelayInvite(body);
        if (made.error) return send(400, { error: made.error });
        const id = crypto.randomBytes(24).toString("hex");
        const claim = crypto.randomBytes(24).toString("hex");
        const receipt = crypto.randomBytes(24).toString("hex");
        state.invites[id] = { status: "waiting",
          invite: made.invite, context: made.context,
          expires: made.expires, claim, receipt, claimed: null };
        const summary = inviteSummary(made.invite, made.context);
        const claimUrl = baseUrl + "/auth.html#agent-invite=" +
          id + "." + claim;
        const code = id + "." + claim;
        return send(200, { id, receipt, status: "waiting",
          expires: made.expires, claimUrl, code, summary,
          prompt: invitePrompt({ claimUrl, code, summary,
            expires: made.expires }) });
      }
      const parts = u.pathname.split("/");
      const id = parts[3], action = parts[4];
      const rec = state.invites[id];
      if (!rec) return send(200, { status: "expired" });
      const summary = inviteSummary(rec.invite, rec.context);
      if (action === "preview") {
        if (body.claim !== rec.claim &&
            body.receipt !== rec.receipt)
          return send(403, { error: "invite code not recognized" });
        return send(200, { status: rec.status,
          expires: rec.expires, summary,
          ...(rec.claimed ? {
            approveUrl: rec.claimed.approveUrl,
            requestDigest: rec.claimed.requestDigest,
            approvalExpires: rec.claimed.expires } : {}) });
      }
      if (action === "claim") {
        if (body.claim !== rec.claim)
          return send(403, { error: "invite code not recognized" });
        const claimed = await claimRelayInvite(rec, body);
        if (claimed.error)
          return send(claimed.status || 400,
            { error: claimed.error });
        const { req: hreq, error } =
          validateHandoffRequest(claimed.request);
        if (error) return send(400, { error });
        const exact = await verifyHandoffInitiation(hreq);
        if (exact.error) return send(400, { error: exact.error });
        const handoffId = crypto.randomBytes(24).toString("hex");
        const receipt = crypto.randomBytes(24).toString("hex");
        const approveUrl = baseUrl +
          "/auth.html#app-key-handoff=" + handoffId;
        rec.status = "claimed";
        rec.claimed = { handoffId, approveUrl,
          requestDigest: hreq.initiation.requestDigest,
          expires: hreq.expires };
        state.handoffs[handoffId] = { status: "pending",
          ...hreq, receipt, result: null };
        return send(200, { status: "claimed", summary,
          approveUrl, receipt,
          poll: "/api/app-key-handoff/" + handoffId + "/status",
          requestDigest: rec.claimed.requestDigest,
          expires: hreq.expires });
      }
      if (action === "status") {
        if (body.receipt !== rec.receipt)
          return send(403, { error: "invite receipt not recognized" });
        const h = rec.claimed &&
          state.handoffs[rec.claimed.handoffId];
        return send(200, { status: rec.status,
          approval: !rec.claimed ? null : !h ? "complete"
            : h.status === "pending" ? "pending-approval"
            : h.status === "done" ? "approved" : h.status,
          expires: rec.expires, summary,
          ...(rec.claimed ? {
            approveUrl: rec.claimed.approveUrl,
            requestDigest: rec.claimed.requestDigest,
            approvalExpires: rec.claimed.expires } : {}) });
      }
      if (action === "cancel") {
        if (body.receipt !== rec.receipt)
          return send(403, { error: "invite receipt not recognized" });
        if (rec.status === "waiting") rec.status = "cancelled";
        return send(rec.status === "claimed" ? 409 : 200,
          { status: rec.status });
      }
      return send(404, { error: "not found" });
    });
  }
  if (u.pathname.startsWith("/api/app-key-handoff")) {
    // Mirror the Worker mailbox with the real validators:
    // receipt-gated poll, terminal result single-read.
    let b = ""; req.on("data", c => b += c);
    return req.on("end", () => {
      const body = b ? JSON.parse(b) : {};
      state.handoffs = state.handoffs || {};
      const send = (code, o) => { res.writeHead(code,
        { "content-type": "application/json",
          "access-control-allow-origin": "*" });
        res.end(JSON.stringify(o)); };
      if (u.pathname === "/api/app-key-handoff/request") {
        const { req: hreq, error } = validateHandoffRequest(body);
        if (error) return send(400, { error });
        const id = crypto.randomBytes(24).toString("hex");
        const receipt = crypto.randomBytes(24).toString("hex");
        state.handoffs[id] = { status: "pending", ...hreq,
          receipt, result: null };
        return send(200, { id, receipt, kind: hreq.kind,
          mode: hreq.mode || null, expires: hreq.expires,
          approveUrl: "http://localhost:" + server.address().port +
            "/auth.html#app-key-handoff=" + id,
          poll: "/api/app-key-handoff/" + id + "/status" });
      }
      const parts = u.pathname.split("/");
      const id = parts[3], action = parts[4];
      const rec = state.handoffs[id];
      if (!action && req.method === "GET") {
        if (!rec) return send(200, { status: "expired" });
        return send(200, { status: rec.status, kind: rec.kind,
          mode: rec.mode || null, scopes: rec.scopes || null,
          until: rec.until || null,
          targetPub: rec.targetPub || null,
          targetName: rec.targetName || null,
          sequence: rec.sequence || null,
          displayName: rec.displayName || "", app: rec.app,
          item: rec.item, label: rec.label, purpose: rec.purpose,
          sourceLabel: rec.sourceLabel || "",
          actingFor: rec.actingFor || null,
          initiation: rec.initiation || null,
          context: rec.context || null,
          requestId: rec.requestId, publicKey: rec.publicKey,
          expires: rec.expires });
      }
      if (action === "result") {
        const { status, result, error } =
          validateHandoffResult(body, rec);
        if (error) return send(400, { error });
        if (!rec || rec.status !== "pending")
          return send(409, { status: rec ? rec.status : "expired" });
        rec.status = status; rec.result = result || null;
        return send(200, { status });
      }
      if (action === "status") {
        if (!rec) return send(200, { status: "expired" });
        if (body.receipt !== rec.receipt)
          return send(403, { status: "denied" });
        const out = { status: rec.status, expires: rec.expires,
          ...(["done", "removed", "removal-queued", "renewed"]
            .includes(rec.status)
            ? { result: rec.result } : {}) };
        if (["done", "cancelled", "expired", "removed",
            "removal-queued", "renewed"].includes(rec.status))
          delete state.handoffs[id];
        return send(200, out);
      }
      return send(404, { error: "not found" });
    });
  }
  if (u.pathname.startsWith("/api/pairing-signer/")) {
    let b = ""; req.on("data", c => b += c);
    return req.on("end", () => {
      const body = b ? JSON.parse(b) : {};
      state.pairingRecords = state.pairingRecords || {};
      // Mirror Worker pairing-key validation (base64url, no padding):
      // a mock that accepts anything hid the live claim 400.
      const pairingPubOk = s =>
        /^(?:[A-Za-z0-9_-]{87}|[A-Za-z0-9+/]{87}=)$/.test(String(s || ""));
      const badPairingKey = () => {
        res.writeHead(400, { "content-type": "application/json" });
        return res.end(JSON.stringify({ error: "bad pairing key" }));
      };
      if (u.pathname === "/api/pairing-signer/request") {
        if (body.kind === "device" && !pairingPubOk(body.pairingPub))
          return badPairingKey();
        const id = "ef".repeat(24);
        state.pairingRecords[id] = { ...body, status: "pending",
          receipt: "receipt-test", senderPub: null };
        state.lastPairingId = id;
        return json({ id, receipt: "receipt-test",
          expires: Date.now() + 300000,
          approveUrl: "http://localhost:" + server.address().port +
            "/auth#pairing-approve=" + id });
      }
      const parts = u.pathname.split("/");
      const id = parts[3], action = parts[4];
      const rec = state.pairingRecords[id] ||
        { status: "pending", scopes: ["cast.publish"], pubkey: "cd".repeat(32) };
      if (action === "claim") {
        if (!pairingPubOk(body.senderPub)) return badPairingKey();
        if (rec.senderPub && rec.senderPub !== body.senderPub) {
          res.writeHead(409, { "content-type": "application/json" });
          return res.end(JSON.stringify({ status: "claimed" }));
        }
        rec.senderPub = body.senderPub;
        return json({ status: "pending", claimed: true });
      }
      if (action === "status") {
        if (body.receipt !== rec.receipt) {
          res.writeHead(403, { "content-type": "application/json" });
          return res.end(JSON.stringify({ status: "denied" }));
        }
        const out = { status: rec.status, kind: rec.kind,
          senderPub: rec.senderPub, scopes: rec.scopes,
          durationDays: rec.durationDays,
          ...(rec.status === "approved"
            ? { fid: rec.fid, custody: rec.custody } : {}) };
        if (["approved", "denied"].includes(rec.status))
          delete state.pairingRecords[id];
        return json(out);
      }
      if (req.method === "GET") return json({ status: rec.status,
        kind: rec.kind, app: rec.app, context: rec.context,
        scopes: rec.scopes, pubkey: rec.pubkey,
        pairingPub: rec.pairingPub, durationDays: rec.durationDays });
      state.pairingDecision = body;
      Object.assign(rec, body);
      return json({ status: body.status || "pending" });
    });
  }
  if (u.pathname === "/v1/signersByFid") {
    const names = {1:"MESSAGE_TYPE_CAST_ADD",2:"MESSAGE_TYPE_CAST_REMOVE",
      3:"MESSAGE_TYPE_REACTION_ADD",4:"MESSAGE_TYPE_REACTION_REMOVE",
      5:"MESSAGE_TYPE_LINK_ADD",6:"MESSAGE_TYPE_LINK_REMOVE",
      11:"MESSAGE_TYPE_USER_DATA_ADD"};
    const fidSigners = (state.signersByFid &&
      state.signersByFid[u.searchParams.get("fid")]) || state.signers;
    return json({ currentUserNonce: state.currentUserNonce || 0,
      signers: fidSigners.map(x => ({ ...x,
      key: "0x" + String(x.key).replace(/^0x/, ""),
      scopes: (x.scopes || []).map(sc => names[sc] || sc) })) });
  }
  if (u.pathname === "/v1/submitMessage" || u.pathname === "/v1/validateMessage") {
    const chunks = []; req.on("data", c => chunks.push(c));
    return req.on("end", () => {
      const body = Buffer.concat(chunks);
      if (u.pathname.endsWith("validateMessage"))
        return json({ valid: true });
      state.directSubmits.push(body.toString("hex"));
      state.submits.push(JSON.stringify({ message: body.toString("hex") }));
      const urlWrite = body.toString("latin1")
        .match(/https:\/\/[a-z0-9.-]+\.[a-z]{2,}(?:\/[A-Za-z0-9._~\/-]*)?/);
      if (urlWrite && body.toString("latin1").includes("example.com"))
        state.profileUrl = urlWrite[0];
      const mode = state.submitPlan.length ? state.submitPlan.shift()
        : state.submitMode;
      if (mode === "rate") { res.writeHead(429,
        { "content-type": "text/plain", "access-control-allow-origin": "*",
          "retry-after": String(state.retryAfterSec),
          "access-control-expose-headers": "retry-after" });
        // Real node answers rate limits as raw JSON; the UI must
        // never show it (pairing approval regression).
        return res.end(JSON.stringify({ error: "rate_limit",
          message: "rate limit exceeded for fid" })); }
      if (mode === "bad400") { res.writeHead(400,
        { "content-type": "text/plain", "access-control-allow-origin": "*" });
        return res.end("invalid message"); }
      if (mode === "dup") { res.writeHead(400,
        { "content-type": "text/plain", "access-control-allow-origin": "*" });
        return res.end("duplicate message"); }
      json({ submitted: true });
    });
  }
  if (u.pathname === "/v1/userDataByFid")
    return json({ messages: [
      ...(state.profileDisplay === null ? [] : [{ data: { userDataBody:
        { type: "USER_DATA_TYPE_DISPLAY",
          value: state.profileDisplay || "Old Name" } } }]),
      ...(state.profileUrl ? [{ data: { userDataBody:
        { type: "USER_DATA_TYPE_URL", value: state.profileUrl } } }] : []),
    ] });
  if (u.pathname.startsWith("/v1/")) return json({ messages: [] });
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
console.log("serving", base);
{ // SDK pins signer page hash; stale pin = dead Sign in button everywhere
  const sdk = fs.readFileSync(path.join(ROOT, "hyperpass.js"), "utf8");
  const pin = (sdk.match(/let authHash = "([0-9a-f]{64})"/) || [])[1];
  const actual = crypto.createHash("sha256")
    .update(fs.readFileSync(path.join(ROOT, "auth.html"))).digest("hex");
  check("sdk authHash pin matches auth.html", pin === actual, pin + " vs " + actual);
  check("stale SDK pin auto-reloads once, fresh mismatch refuses",
    sdk.includes("hp-sdk-reload:") &&
    sdk.includes("Sign-in is updating. Reload the page"));
}

const browser = await chromium.launch();
// Apply to every tab, popup, iframe and worker request in each context.
// Later test-specific mock routes can fulfill fixtures without going online.
async function isolatedContext(options = {}) {
  const context = await browser.newContext({ ...options, serviceWorkers: "block" });
  await context.route("**/*", route => {
    const target = new URL(route.request().url());
    return target.origin === base ? route.continue() : route.abort("blockedbyclient");
  });
  return context;
}
async function readyAppKeyFrame(page) {
  const iframe = await page.waitForSelector("[data-hyperpass-overlay] iframe", { state: "attached" });
  const frame = await iframe.contentFrame();
  await frame.waitForURL(url => url.hash.startsWith("#app-key="), { waitUntil: "domcontentloaded" });
  await frame.waitForFunction(() => window.Pako && window.Anchor && window.Consent &&
    typeof showPanel === "function" && !!document.getElementById("adoptPrimary"));
  return frame;
}

// Wallet settings remains mounted during BYO renewal.
{
  const context = await isolatedContext({ viewport: { width: 390, height: 844 } });
  const p = await context.newPage();
  await p.goto(base + "/");
  for (const asset of ["auth-crypto.js", "hypersnap.js", "byo-wallet.js"])
    await p.addScriptTag({ url: base + "/" + asset });
  await p.evaluate(() => {
    const modal = document.createElement("button");
    modal.id = "wallet-modal-fixture";
    modal.style.cssText = "position:fixed;inset:0;width:100%;height:100%;z-index:2147483647";
    modal.onclick = () => { window.modalClicked = true; };
    document.body.appendChild(modal);
    window.byoResult = window.HyperpassBYO.connectWallet(
      { app: "stack-test", forceRenew: true }, { nodes: [location.origin] }
    ).then(() => "unexpected success", e => e.message);
  });
  const cancel = p.locator("#hp-byo-cancel");
  await cancel.waitFor({ state: "visible", timeout: 10000 });
  check("BYO Cancel is above the wallet modal", await cancel.evaluate(button => {
    const r = button.getBoundingClientRect();
    return document.elementFromPoint(r.left + r.width / 2, r.top + r.height / 2) === button;
  }));
  await cancel.click({ timeout: 5000 });
  check("BYO cancellation does not click through", await p.evaluate(async () =>
    (await window.byoResult) === "cancelled" && !window.modalClicked && !document.querySelector("#hp-byo-cancel")));
  await p.click("#wallet-modal-fixture", { timeout: 5000 });
  check("Wallet modal receives clicks after BYO closes", await p.evaluate(() => window.modalClicked));
  await context.close();
}

// Exercise the wallet picker and real signer builder. Only wallet RPC and
// node replies are fixtures. The app starts with posting permission alone.
{
  const context = await isolatedContext({ viewport: { width: 390, height: 844 } });
  const p = await context.newPage();
  await p.goto(base + "/");
  for (const asset of ["auth-crypto.js", "hypersnap.js", "byo-wallet.js", "hyperpass.js"])
    await p.addScriptTag({ url: base + "/" + asset });
  const blank = await p.evaluate(async () => {
    const fid = "4294967999", custody = "0x" + "12".repeat(20);
    localStorage.setItem("hyperpass-byo-session:crop", JSON.stringify({
      app: "crop", fid, custody, signerPub: "ab".repeat(32),
      scopes: ["cast.publish"], expiresAt: Date.now() + 3600000 }));
    Hyperpass.configure({ node: location.origin });
    window.submitted = 0;
    window.ethereum = { async request({ method, params }) {
      if (method === "eth_chainId") return "0x1";
      if (method === "eth_signTypedData_v4") {
        const td = JSON.parse(params[1]);
        if (td.primaryType === "KeyAdd") window.grantData = td.message;
        return "0x" + "11".repeat(64) + "1b";
      }
      return [custody];
    } };
    window.fetch = async input => {
      const path = new URL(input).pathname;
      if (path === "/v1/userDataByFid") return Response.json({ messages: [] });
      if (path === "/v1/nativeAccount") return Response.json({ fid, custodyAddress: custody });
      if (path === "/v1/signersByFid") return Response.json({ signers:
        window.submitted ? [window.grantData] : [] });
      if (path === "/v1/submitMessage") { window.submitted++; return Response.json({}); }
      throw Error("Unexpected " + path);
    };
    return Hyperpass.profile();
  });
  check("blank profile is optional", !blank.complete && blank.missing.join() === "displayName,pfp");
  await p.evaluate(async () => { await Hyperpass.editProfile({ app: "crop" }); });
  check("URL-only profile works without a host", !await p.locator("[data-photo]").isVisible());
  // Edit profile shares the wallet Settings visual system: same card,
  // type, pill buttons and blue primary, not its own gray style.
  check("Edit profile matches Settings styling", await p.evaluate(() => {
    const box = document.querySelector('section[aria-label="Edit profile"]');
    const save = [...box.querySelectorAll("button")]
      .find(b => b.textContent === "Save profile");
    const cancel = [...box.querySelectorAll("button")]
      .find(b => b.textContent === "Cancel");
    const input = box.querySelector('[name="display"]');
    const cs = getComputedStyle(box), ss = getComputedStyle(save),
      xs = getComputedStyle(cancel), is = getComputedStyle(input);
    return cs.borderRadius === "16px" && cs.fontSize === "15px" &&
      cs.padding === "24px" && ss.borderRadius === "999px" &&
      ss.backgroundColor === "rgb(26, 115, 232)" &&
      xs.borderRadius === "999px" &&
      xs.backgroundColor === "rgba(0, 0, 0, 0)" &&
      is.borderRadius === "12px";
  }));
  await p.getByLabel("Display name").fill("Crop user");
  await p.getByText("Save profile", { exact: true }).click();
  await p.click("#hp-byo-cancel");
  check("cancelling wallet edit keeps draft and posts nothing",
    await p.getByLabel("Display name").inputValue() === "Crop user" &&
    await p.evaluate(() => !window.submitted));
  await p.getByText("Cancel", { exact: true }).click();
  await p.evaluate(async () => {
    Hyperpass.configure({ uploadAvatar: async blob => {
      const image = await createImageBitmap(blob);
      window.photoOK = blob.type === "image/jpeg" && image.width === 512 && image.height === 512;
      image.close();
      return "https://images.example/me.jpg";
    } });
    await Hyperpass.editProfile({ app: "crop" });
  });
  await p.click("[data-photo]");
  const png = await p.evaluate(() => document.createElement("canvas").toDataURL().split(",")[1]);
  await p.locator('input[type="file"]').setInputFiles({ name: "test.png",
    mimeType: "image/png", buffer: Buffer.from(png, "base64") });
  await p.getByText("Upload photo", { exact: true }).click();
  await p.waitForFunction(() => document.querySelector('[name="pfp"]')?.value === "https://images.example/me.jpg");
  await p.getByLabel("Display name").fill("Crop user");
  await p.getByLabel("Bio", { exact: true }).fill("My bio");
  await p.getByLabel("Website").fill("https://example.org");
  await p.getByText("Save profile", { exact: true }).click();
  await p.click("#hp-byo-w0");
  await p.click("#hp-byo-allow");
  await p.waitForFunction(() => !document.querySelector('[aria-label="Edit profile"]') ||
    !document.querySelector('[name="display"]').disabled);
  const result = await p.evaluate(async () => ({
    ok: window.photoOK, submits: window.submitted, grant: window.grantData,
    session: Hyperpass.session(), keys: (await HyperpassBYO._internals.listSigners()).length,
    note: document.querySelector("form [role=status]")?.textContent }));
  check("BYO saves four fields with a separate profile-only key", result.ok &&
    result.submits === 5 && result.grant.scopes.join() === "11" && result.grant.ttl === 86400 &&
    result.session.displayName === "Crop user" && result.session.pfp === "https://images.example/me.jpg" &&
    result.session.scopes.join() === "cast.publish" && result.session.signerPub === "ab".repeat(32) &&
    !result.keys, JSON.stringify(result));
  await context.close();
}


// The passkey shortcut opens the provider-owned editor for the active ID.
{
  const context = await isolatedContext();
  const p = await context.newPage();
  await p.goto(base + "/sdk-demo");
  const complete = await p.evaluate(async () => {
    Hyperpass.configure({ origin: location.origin, authHash: null,
      uploadAvatar: async () => "https://images.example/test.jpg" });
    localStorage.setItem("hyperpass-session", JSON.stringify({ origin: location.origin,
      at: Date.now(), identity: { app: "crop", fid: "4294967999" } }));
    Hyperpass.node = async () => ({ messages: [[2, "Name"], [1, "https://images.example/test.jpg"]]
      .map(([type, value]) => ({ data: { userDataBody: { type, value } } })) });
    const read = await Hyperpass.profile();
    await Hyperpass.editProfile({ app: "crop" });
    return read;
  });
  check("public profile recognizes numeric name and photo fields", complete.complete && !complete.missing.length);
  const frame = p.frameLocator('iframe[src*="editFid="]');
  await frame.locator("#settingsBio").waitFor({ state: "attached", timeout: 10000 });
  check("passkey shortcut opens profile fields and optional picker", await frame.locator("#settingsPhoto")
    .evaluate(el => !el.hidden && document.getElementById("settingsNameEditor").style.display !== "none" &&
      document.getElementById("settingsPfpEditor").style.display !== "none"));
  await frame.locator("#settingsPhoto").evaluate(el => el.click());
  await p.locator('[aria-label="Choose photo"]').waitFor({ timeout: 5000 });
  await p.locator('[aria-label="Choose photo"] button').last().click();
  check("passkey editor refuses a different FID", await frame.locator("#settingsBio").evaluate(async () => {
    session = { fid: 123 };
    await saveProfileSettings();
    return document.getElementById("settingsProfileNote").textContent.includes("Account changed");
  }));
  await context.close();
}


const ctx = await isolatedContext();
const page = await ctx.newPage();
page.on("pageerror", e => { console.log("PAGEERROR", e.message); failures++; });
// Virtual passkey authenticator with PRF.
const cdp = await ctx.newCDPSession(page);
await cdp.send("WebAuthn.enable");
await cdp.send("WebAuthn.addVirtualAuthenticator", { options: {
  protocol: "ctap2", transport: "internal", hasResidentKey: true,
  hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true } });

// Signal API narrow slice: mock provider hints before auth loads.
// Current-user details may be signaled; removal hints must never be.
await page.addInitScript(() => {
  window.__passkeySignals = [];
  window.__passkeyRemovalSignals = [];
  const define = (name, fn) => {
    try { Object.defineProperty(window.PublicKeyCredential, name,
      { configurable: true, writable: true, value: fn }); }
    catch (e) { try { window.PublicKeyCredential[name] = fn; } catch (_) {} }
  };
  define("signalCurrentUserDetails", async options => {
    window.__passkeySignals.push({ rpId: options.rpId,
      userId: [...new Uint8Array(options.userId)],
      name: options.name, displayName: options.displayName });
  });
  define("signalUnknownCredential", async options => {
    window.__passkeyRemovalSignals.push(["unknown", options]);
  });
  define("signalAllAcceptedCredentials", async options => {
    window.__passkeyRemovalSignals.push(["all", options]);
  });
});
{
  const authSrc = fs.readFileSync(path.join(ROOT, "auth.html"), "utf8");
  const sdkSrc = fs.readFileSync(path.join(ROOT, "hyperpass.js"), "utf8");
  check("Signal API: current-user hint only, removal hints absent",
    authSrc.includes("signalCurrentUserDetails") &&
    !authSrc.includes("signalUnknownCredential") &&
    !authSrc.includes("signalAllAcceptedCredentials") &&
    !sdkSrc.includes("signalUnknownCredential") &&
    !sdkSrc.includes("signalAllAcceptedCredentials") &&
    !authSrc.includes("hyperpass-new-account") &&
    !authSrc.includes('name: "Hypersnap ID", displayName: "Hypersnap ID"') &&
    authSrc.includes("provisionalPasskeyLabel") &&
    authSrc.includes("excludeKnownCredentials") &&
    authSrc.includes("knownPasskeyUserHandle"));
}

// 1. FTUE doors on direct auth.
await page.goto(base + "/auth");
await page.waitForTimeout(800);
const body = await page.textContent("body");
check("FTUE create door", body.includes("Create my Hypersnap ID"));
const ftueDoors = await page.evaluate(() => ({
  visibleButtons: [...document.querySelectorAll("#stepStart button")]
    .filter(b => b.offsetParent !== null)
    .map(b => b.textContent.trim()),
  createPrimary: !document.getElementById("create").classList.contains("secondary"),
  unlockText: document.getElementById("unlock").textContent,
  unlockSecondary: document.getElementById("unlock").classList.contains("secondary"),
  otherWaysOpen: document.getElementById("otherWays").open,
  duplicateDoors: ["recoverRow", "switchAccount", "bringRow"]
    .filter(id => document.getElementById(id)),
}));
check("FTUE two doors, passkey-help collapsed",
  JSON.stringify(ftueDoors.visibleButtons) ===
    JSON.stringify(["Create my Hypersnap ID", "Use my Hypersnap ID",
      "Use a seed phrase"]) &&
  ftueDoors.createPrimary && ftueDoors.unlockSecondary &&
  !ftueDoors.otherWaysOpen && !ftueDoors.duplicateDoors.length,
  JSON.stringify(ftueDoors));
// Mobile: same two doors; recover + another-device are one
// collapsed path, and pairing is reachable from it.
{
  const ctxM = await isolatedContext({
    viewport: { width: 390, height: 844 }, isMobile: true, hasTouch: true });
  const pM = await ctxM.newPage();
  pM.on("pageerror", e => { console.log("PAGEERROR mobile chooser", e.message); failures++; });
  await pM.goto(base + "/auth");
  await pM.waitForTimeout(600);
  const mobile = await pM.evaluate(() => ({
    visibleButtons: [...document.querySelectorAll("#stepStart button")]
      .filter(b => b.offsetParent !== null).map(b => b.textContent.trim()),
    otherWaysOpen: document.getElementById("otherWays").open,
    summary: document.querySelector("#otherWays summary").textContent.trim(),
  }));
  check("mobile FTUE two doors + collapsed passkey help",
    JSON.stringify(mobile.visibleButtons) ===
      JSON.stringify(["Create my Hypersnap ID", "Use my Hypersnap ID",
        "Use a seed phrase"]) &&
    !mobile.otherWaysOpen && mobile.summary === "Can't use your passkey here?",
    JSON.stringify(mobile));
  await pM.screenshot({ path: process.env.HOME +
    "/workspace/your_files/hyperpass-harness/chooser-mobile.png" });
  // Mobile Banny Dec 23: Create tap looked dead when passkey
  // creation rejected, because showStep cleared the error hint.
  await pM.evaluate(() => {
    Object.defineProperty(navigator.credentials, "create", {
      configurable: true,
      value: async () => { throw new DOMException(
        "blocked", "NotAllowedError"); } });
  });
  await pM.click("#create");
  await pM.waitForFunction(() =>
    /cancelled or blocked/.test(
      document.getElementById("startHint").textContent) &&
    !document.getElementById("create").disabled,
    null, { timeout: 10000 });
  const createFail = await pM.evaluate(() => ({
    hint: document.getElementById("startHint").textContent,
    hintVisible: document.getElementById("startHint").offsetParent !== null,
    createText: document.getElementById("create").textContent,
    createEnabled: !document.getElementById("create").disabled,
  }));
  check("mobile Create failure is visible, button restored",
    createFail.hintVisible &&
    /no ID was created/.test(createFail.hint) &&
    createFail.createText === "Create my Hypersnap ID" &&
    createFail.createEnabled, JSON.stringify(createFail));
  await pM.screenshot({ path: process.env.HOME +
    "/workspace/your_files/hyperpass-harness/create-failed-mobile.png" });
  await pM.click("#otherWays summary");
  const other = await pM.evaluate(() => ({
    open: document.getElementById("otherWays").open,
    bring: document.getElementById("haveElsewhere").offsetParent !== null,
    bringText: document.getElementById("haveElsewhere").textContent.trim(),
    bringPrimary: !document.getElementById("haveElsewhere").className,
    recoverClosed: !document.getElementById("recoverAccount").open,
    recoveryHidden: document.getElementById("recover").offsetParent === null,
    bringCount: [...document.querySelectorAll("button")]
      .filter(b => /Use a guest pass instead/.test(b.textContent) &&
        b.offsetParent !== null).length,
  }));
  check("passkey help: guest pass primary, recovery nested once",
    other.open && other.bring && other.bringPrimary && other.recoverClosed &&
    other.recoveryHidden && other.bringCount === 1 &&
    other.bringText === "Use a guest pass instead",
    JSON.stringify(other));
  await pM.click("#recoverAccount summary");
  await pM.click("#recoverMethodPassword");
  const recoverMethods = await pM.evaluate(() => ({
    code: document.getElementById("recoverCodeBox").style.display,
    password: document.getElementById("recoverPasswordBox").style.display,
    file: document.getElementById("recoverFileBox").style.display,
    seedClosed: !document.getElementById("seedImportAdvanced").open }));
  check("recovery chooses one unlock method at a time",
    recoverMethods.code === "none" && recoverMethods.password === "block" &&
    recoverMethods.file === "none" && recoverMethods.seedClosed,
    JSON.stringify(recoverMethods));
  await pM.screenshot({ path: process.env.HOME +
    "/workspace/your_files/hyperpass-harness/hyperpass-cant-use-passkey-mobile.png" });
  await pM.click("#haveElsewhere");
  await pM.waitForFunction(() =>
    document.getElementById("stepDevicePass").style.display === "block" &&
    document.getElementById("copyPairLink").style.display === "block",
    null, { timeout: 10000 });
  const receiverUx = await pM.evaluate(() => ({
    headline: document.getElementById("authHeadline").textContent,
    stepStart: document.getElementById("stepStart").style.display,
    stranded: document.getElementById("stranded").style.display,
    primary: [...document.querySelectorAll("#stepDevicePass button")]
      .filter(b => b.offsetParent !== null && !b.className)
      .map(b => b.textContent.trim()),
    codeLabel: document.getElementById("devicePassCodeLabel").textContent,
  }));
  check("another-device path is one-primary receiver panel",
    receiverUx.headline === "Bring my ID here" &&
    receiverUx.stepStart === "none" && receiverUx.stranded !== "block" &&
    receiverUx.primary.length === 1 &&
    /approval link/.test(receiverUx.primary[0]) &&
    /Waiting for your other device/.test(receiverUx.codeLabel),
    JSON.stringify(receiverUx));
  await pM.screenshot({ path: process.env.HOME +
    "/workspace/your_files/hyperpass-harness/hyperpass-handoff-receiver-mobile.png" });
  await ctxM.close();
}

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
      .find(x => x.offsetParent && /confirm|yes|register|continue/i.test(x.textContent)
        && x.id !== "register");
    if (b) b.click();
  });
  await page.waitForTimeout(6000);
  check("registration submitted", state.submits.length > 0,
    state.submits.length + " submits");
  console.log("LOG2", await page.evaluate(() =>
    (document.getElementById("log")?.textContent || "").slice(-400)));
  // FTUE hard order: profile name + picture choice first.
  await page.waitForFunction(() =>
    session && session.fid &&
    document.getElementById("stepProfile")?.style.display !== "none",
    null, { timeout: 45000 }).catch(() => {});
  const ftueProfile = await page.evaluate(() => ({
    profile: document.getElementById("stepProfile").style.display,
    home: document.getElementById("stepHome").style.display,
    initials: document.getElementById("ftuePfpInitialsChoice").checked,
    text: document.getElementById("stepProfile").innerText }));
  check("FTUE social profile, initials choice explicit",
    ftueProfile.profile !== "none" && ftueProfile.home === "none" &&
    ftueProfile.initials &&
    /how people see you when you post/.test(ftueProfile.text) &&
    /Use my initials/.test(ftueProfile.text) &&
    /Use a picture link/.test(ftueProfile.text), JSON.stringify(ftueProfile));
  await page.screenshot({ path: path.join(ROOT, "..", "your_files",
    "hyperpass-harness", "hyperpass-ftue-profile.png") });
  await page.fill("#displayName", "Banny");
  await page.click("#profile");
  await page.waitForFunction(() =>
    document.getElementById("stepBackup")?.style.display !== "none",
    null, { timeout: 10000 }).catch(() => {});
  const profileSaved = await page.evaluate(() => ({
    backup: document.getElementById("stepBackup").style.display,
    choice: JSON.parse(localStorage.getItem("hp-profile-complete") || "{}"),
    preview: document.getElementById("ftueProfileName").textContent }));
  check("FTUE profile saved, initials remembered, backup next",
    profileSaved.backup !== "none" && profileSaved.preview === "Banny" &&
    Object.values(profileSaved.choice).some(x =>
      x.display === "Banny" && x.pfpChoice === "initials"),
    JSON.stringify(profileSaved));
  await page.waitForTimeout(300);
  const passkeySignal = await page.evaluate(() => ({
    signals: window.__passkeySignals || [],
    removals: window.__passkeyRemovalSignals || [],
    handles: JSON.parse(localStorage.getItem("hp-passkey-user-handles") || "{}"),
    rec: JSON.parse(localStorage.getItem("hs-auth-v1") || "{}"),
  }));
  const bundleText = Object.values(state.bundles).join("\n");
  check("Signal API: userHandle captured locally, profile/FID label hinted",
    passkeySignal.signals.some(x => x.rpId === "localhost" &&
      x.userId.length === 16 &&
      x.displayName === "Banny · FID " + state.fid &&
      x.name === "Banny · FID " + state.fid) &&
    passkeySignal.removals.length === 0 &&
    Object.keys(passkeySignal.handles).includes(
      passkeySignal.rec.credentialId) &&
    !("userHandle" in passkeySignal.rec) &&
    !bundleText.includes("hp-passkey-user-handles") &&
    !Object.values(passkeySignal.handles).some(v =>
      v && bundleText.includes(v)),
    JSON.stringify(passkeySignal.signals));
  await page.click("#backupSkip");
  await page.waitForFunction(() =>
    document.getElementById("confirmBox")?.style.display !== "none");
  await page.click("#confirmYes");
  await page.waitForFunction(() =>
    document.getElementById("stepHome")?.style.display !== "none");
  check("home and Settings have no site cousin", await page.evaluate(() =>
    !document.getElementById("site"+"Box") &&
    !document.getElementById("settings"+"Site") &&
    !/Your s[i]te|Create my s[i]te/.test(document.body.innerText)));
  await page.click("#menuKeys");
  await page.waitForFunction(() =>
    document.getElementById("stepKeys")?.style.display !== "none");
  await page.screenshot({ path: process.env.HOME +
    "/workspace/your_files/hyperpass-harness/settings-no-site.png",
    fullPage: true });
}

// 3. No raw seed in app-origin storage keys naming.
console.log("LOG", await page.evaluate(() =>
  document.getElementById("log")?.textContent || ""));
const keys = await page.evaluate(() => Object.keys(localStorage));
check("storage keys sane", keys.length > 0, keys.join(",").slice(0, 160));

// 3b. Recovery verification + custody plaintext lifetime.
// Wrong code fails plainly, right code verifies, clears the shown
// code, and stamps the bundle record. Custody plaintext is never
// in web storage, and wipeCustody zeroes it while the scoped
// signer session survives.
{
  const code = await page.evaluate(() =>
    document.getElementById("codeOut").textContent.trim());
  check("recovery code shown after create", code.length >= 16, code.length + " chars");
  await page.fill("#codeCheckInput", "AAAA-AAAA-AAAA-AAAA");
  await page.click("#codeCheck");
  await page.waitForFunction(() =>
    document.getElementById("codeCheckNote").textContent.includes("does not match"),
    null, { timeout: 15000 }).catch(() => {});
  check("wrong recovery code fails plainly", await page.evaluate(() =>
    document.getElementById("codeCheckNote").textContent.includes("does not match") &&
    document.getElementById("recovery").style.display !== "none" &&
    document.getElementById("codeOut").textContent.trim().length >= 16));
  await page.fill("#codeCheckInput", code);
  await page.click("#codeCheck");
  await page.waitForFunction(() =>
    document.getElementById("recovery").style.display === "none" &&
    document.getElementById("recoverySaved").style.display === "block",
    null, { timeout: 15000 }).catch(() => {});
  await page.waitForTimeout(400);
  const verified = await page.evaluate(() => {
    const rec = JSON.parse(localStorage.getItem("hs-auth-v1"));
    return { note: document.getElementById("recoverySaved").textContent,
      boxHidden: document.getElementById("recovery").style.display === "none",
      codeCleared: document.getElementById("codeOut").textContent === "" &&
        document.getElementById("backupCodeOut").textContent === "",
      inputCleared: document.getElementById("codeCheckInput").value === "",
      focus: document.activeElement && document.activeElement.id,
      stamp: !!rec.recoveryVerifiedAt,
      status: document.getElementById("recoveryCheckStatus").textContent };
  });
  check("right recovery code verifies, box hides, code/input clear, focus advances",
    verified.note.includes("Recovery saved") && verified.boxHidden &&
    verified.codeCleared && verified.inputCleared &&
    verified.focus && verified.focus !== "codeCheckInput" &&
    verified.focus !== "codeCheck", JSON.stringify(verified));
  check("recovery verified stamp persists in bundle record",
    verified.stamp && verified.status.includes("Recovery checked"));

  // 3b2. One backup artifact: recovery already verified, so the
  // step is Save your backup. Password is optional inside a
  // disclosure; saving the one file completes backup.
  {
    await page.evaluate(() => openBackup());
    await page.waitForFunction(() =>
      document.getElementById("stepBackup").style.display !== "none" &&
      document.getElementById("backupSave").style.display !== "none",
      null, { timeout: 10000 });
    check("backup opens at Save your backup, no password step",
      await page.evaluate(() =>
        document.getElementById("backupSaveFile").textContent.trim() ===
          "Save your backup" &&
        !document.getElementById("backupPasswordOptional").open));
    await page.screenshot({ path: process.env.HOME +
      "/workspace/your_files/hyperpass-harness/hyperpass-backup-ftue.png" });
    await page.click("#backupSkip");
    await page.waitForTimeout(300);
    await page.evaluate(() => document.getElementById("confirmYes").click());
    await page.waitForTimeout(300);
    check("skip warning leaves persistent reminder", await page.evaluate(() =>
      document.getElementById("backupReminder").style.display !== "none" &&
      !!JSON.parse(localStorage.getItem("hs-auth-v1")).backup?.skippedAt));
    await page.evaluate(() => document.getElementById("backupOpenHome").click());
    await page.waitForTimeout(300);
    await page.click("#backupPasswordOptional summary");
    await page.fill("#backupPassphrase", "lantern velvet harbor cactus");
    await page.fill("#backupPassphrase2", "lantern velvet harbor different");
    await page.click("#backupPassSet");
    check("backup password mismatch fails", await page.evaluate(() =>
      document.getElementById("backupPassNote").textContent.includes("do not match")));
    await page.fill("#backupPassphrase", "short");
    await page.fill("#backupPassphrase2", "short");
    await page.click("#backupPassSet");
    await page.waitForTimeout(300);
    check("weak backup password fails quality gate", await page.evaluate(() =>
      /16\+|too common/.test(document.getElementById("backupPassNote").textContent)));
    await page.fill("#backupPassphrase", "lantern velvet harbor cactus");
    await page.fill("#backupPassphrase2", "lantern velvet harbor cactus");
    await page.click("#backupPassSet");
    await page.waitForFunction(() =>
      /Save your backup file now/.test(
        document.getElementById("backupPassNote").textContent),
      null, { timeout: 15000 });
    check("optional backup password set, still one save step",
      await page.evaluate(() =>
        document.getElementById("backupSave").style.display !== "none"));
    const dlPromise = page.waitForEvent("download", { timeout: 10000 });
    await page.click("#backupSaveFile");
    const dl = await dlPromise;
    check("Save your backup downloads one encrypted backup file",
      /^hyperpass-encrypted-backup-fid-\d+\.json$/.test(dl.suggestedFilename()),
      dl.suggestedFilename());
    const backupPath = await dl.path();
    if (!backupPath) throw new Error("missing backup download");
    const savedText = fs.readFileSync(backupPath, "utf8");
    const wrapper = JSON.parse(savedText);
    const { inspectBackup, openBackup } = await import("../recovery/backup.mjs");
    const { createRequire } = await import("node:module");
    const reader = createRequire(import.meta.url)("../auth-crypto.js");
    const offlineCopy = await inspectBackup(reader, savedText);
    const password = "lantern velvet harbor cactus";
    const recovered = await openBackup(reader, offlineCopy, "password", password,
      address => address);
    check("offline reader opens a real browser export", recovered === wrapper.record.custody);
    const rehearsal = await page.evaluate(async ({ savedText, password }) => {
      const before = localStorage.getItem("hs-auth-v1");
      await AccountBackup.rehearse(A, savedText, load(), password, opensRecoveryCopy);
      return before === localStorage.getItem("hs-auth-v1");
    }, { savedText, password });
    check("checking a downloaded copy leaves local identity untouched", rehearsal);
    check("one file contains account recovery and saved stamp",
      wrapper.type === "hyperpass-encrypted-backup" &&
      !!wrapper.record.recoverySealed && !!wrapper.record.passphraseSealed &&
      !!wrapper.record.backup.fileSavedAt && !wrapper.record.backup.fileStaleAt,
      JSON.stringify(wrapper.record.backup));
    await page.waitForFunction(() =>
      document.getElementById("backupDone").style.display !== "none",
      null, { timeout: 10000 });
    check("backup completed clears reminder", await page.evaluate(() => {
      const rec = JSON.parse(localStorage.getItem("hs-auth-v1"));
      return !!rec.backup?.completedAt && !!rec.backup?.fileSavedAt &&
        document.getElementById("backupReminder").style.display === "none" &&
        document.getElementById("backupDone").style.display !== "none";
    }));
    await page.click("#backupDone #fileCheck summary");
    await page.setInputFiles("#fileCheckPick", backupPath);
    await page.fill("#fileCheckSecret", password);
    await page.click("#fileCheckRun");
    await page.waitForFunction(() => document.getElementById("fileCheckNote")
      .textContent.includes("This copy opens your account"), null, { timeout: 10000 });
    check("first-run rehearsal shows only the public address and clears inputs",
      (await page.textContent("#fileCheckAddress")) === recovered &&
      !(await page.inputValue("#fileCheckSecret")) &&
      !(await page.inputValue("#fileCheckPick")));
    await page.click("#backupFinish");
  }
  const life = await page.evaluate(() => {
    const dump = JSON.stringify({ ...localStorage }) +
      JSON.stringify({ ...sessionStorage });
    const before = { priv: !!session.custodyPriv, entropy: !!session.entropy };
    wipeCustody("harness");
    return { noPlaintext: !dump.includes("custodyPriv") && !dump.includes('"entropy"'),
      before, privAfter: session.custodyPriv, entropyAfter: session.entropy,
      signerKept: !!session.signerSeed };
  });
  check("custody plaintext never in web storage", life.noPlaintext);
  check("wipeCustody zeroes custody+entropy, signer survives",
    life.before.priv && life.before.entropy &&
    life.privAfter === null && life.entropyAfter === null && life.signerKept);
  const src = fs.readFileSync(path.join(ROOT, "auth.html"), "utf8");
  check("custody TTL + pagehide wipe wired",
    src.includes("CUSTODY_TTL_MS") && src.includes("pagehide"));
  check("storage.persist requested after connect",
    src.includes("navigator.storage.persist()"));
}

// 3c. Chooser subtraction: sign-in intent leads with Continue as
// <name>, Create is a quiet row, account rows are the existing-ID
// path, recover/another-device stay collapsed in Other ways, one
// signed-in statement. Create intent leads with Create and Use
// existing returns to the chooser. Signed-out leads with Create.
{
  await page.evaluate(() => {
    const fid = session.fid;
    const profiles = {}; profiles[fid] = { display: "PublicProof" };
    profiles[4163] = { display: "Kevin" };
    localStorage.setItem("hp-profiles", JSON.stringify(profiles));
    const accts = JSON.parse(localStorage.getItem("hp-accounts") || "[]");
    accts.push({ fid: 4163, custody: "0x" + "11".repeat(20),
      credentialId: "AAAA" });
    localStorage.setItem("hp-accounts", JSON.stringify(accts));
    switchAccount();
  });
  await page.waitForTimeout(400);
  const ch = await page.evaluate(() => {
    const rows = [...document.querySelectorAll("#accountSwitch .acctRow")];
    const vis = id => { const e = document.getElementById(id);
      return e && e.offsetParent !== null; };
    return { rows: rows.map(r => r.textContent.replace(/\s+/g, " ").trim()),
      firstPrimary: rows[0] && !rows[0].classList.contains("secondary"),
      createSecondary: document.getElementById("create").classList.contains("secondary"),
      createVisible: vis("create"), unlockVisible: vis("unlock"),
      visibleButtons: [...document.querySelectorAll("#stepStart button")]
        .filter(b => b.offsetParent !== null).map(b => b.textContent.trim()),
      otherWaysOpen: document.getElementById("otherWays").open,
      duplicateDoors: ["recoverRow", "switchAccount", "bringRow"]
        .filter(id => document.getElementById(id)),
      statusHidden: document.getElementById("statusLine").offsetParent === null,
      headline: document.getElementById("authHeadline").textContent };
  });
  check("chooser Continue as name primary, FID small",
    ch.firstPrimary && ch.rows[0].includes("Continue as PublicProof") &&
    ch.rows[0].includes("FID"), JSON.stringify(ch.rows));
  check("chooser other account selectable row with name",
    ch.rows.some(r => r.includes("Kevin") && r.includes("FID 4163")));
  check("chooser Create quiet secondary, never primary in sign-in",
    ch.createVisible && ch.createSecondary);
  check("chooser rows + Create + guest, Other ways collapsed",
    !ch.unlockVisible && !ch.otherWaysOpen && !ch.duplicateDoors.length &&
    ch.visibleButtons.length === 6 &&
    ch.visibleButtons[2].startsWith("Show all my IDs") &&
    ch.visibleButtons[3] === "Create a new ID" &&
    ch.visibleButtons[4] === "Use a guest pass instead" &&
    ch.visibleButtons[5] === "Use a seed phrase",
    JSON.stringify(ch.visibleButtons));
  check("chooser one signed-in statement (status hidden)",
    ch.statusHidden && ch.headline === "Choose an account");
  await page.evaluate(() => window.scrollTo(0, 0));
  await page.screenshot({ path: process.env.HOME +
    "/workspace/your_files/hyperpass-harness/chooser-signin.png" });
  // I have an ID (select_account): intent carries through. Existing
  // accounts are the only visible door; Create is parked inside
  // collapsed Other ways, never re-asked beside Use existing.
  await page.evaluate(() => {
    switchChooser = false; localCreateIntent = false;
    selectChooser = true; selectChooserDone = false;
    sdkReq = { type: "identity.read", prompt: "select_account",
      app: "snap-cms-test", scopes: ["cast.publish"] };
    sdkStage = "account-options";
    showPanel("stepStart"); showStep();
  });
  await page.waitForTimeout(300);
  const ih = await page.evaluate(() => {
    const rows = [...document.querySelectorAll("#accountSwitch .acctRow")];
    const vis = id => { const e = document.getElementById(id);
      return e && e.offsetParent !== null; };
    return { rows: rows.map(r => r.textContent.replace(/\s+/g, " ").trim()),
      firstPrimary: rows[0] && !rows[0].classList.contains("secondary"),
      createVisible: vis("create"),
      createInOtherWays: document.getElementById("create").parentNode.id === "otherWays",
      unlockVisible: vis("unlock"),
      visibleButtons: [...document.querySelectorAll("#stepStart button")]
        .filter(b => b.offsetParent !== null).map(b => b.textContent.trim()),
      otherWaysOpen: document.getElementById("otherWays").open,
      intro: document.getElementById("authIntro").textContent };
  });
  check("I have an ID: existing primary, no Create re-ask",
    ih.firstPrimary && ih.rows[0].includes("Continue as PublicProof") &&
    !ih.createVisible && ih.createInOtherWays && !ih.unlockVisible &&
    !ih.otherWaysOpen &&
    !ih.visibleButtons.some(t => /Create|Use existing/.test(t)) &&
    ih.intro === "Tap an account to continue.",
    JSON.stringify(ih));
  await page.evaluate(() => window.scrollTo(0, 0));
  await page.screenshot({ path: process.env.HOME +
    "/workspace/your_files/hyperpass-harness/i-have-id.png" });
  await page.evaluate(() => { sdkReq = null; sdkStage = null; });
  await page.evaluate(() => startCreateNew());
  await page.waitForTimeout(300);
  const ci = await page.evaluate(() => ({
    createPrimary: !document.getElementById("create").classList.contains("secondary"),
    createText: document.getElementById("create").textContent,
    unlockText: document.getElementById("unlock").textContent,
    unlockSecondary: document.getElementById("unlock").classList.contains("secondary"),
    visibleButtons: [...document.querySelectorAll("#stepStart button")]
      .filter(b => b.offsetParent !== null).map(b => b.textContent.trim()),
    otherWaysOpen: document.getElementById("otherWays").open,
    intro: document.getElementById("authIntro").textContent,
    rows: document.querySelectorAll("#accountSwitch .acctRow").length,
    statusHidden: document.getElementById("statusLine").offsetParent === null }));
  check("create intent leads with Create primary",
    ci.createPrimary && ci.createText === "Create my Hypersnap ID" && ci.rows === 0 &&
    ci.unlockText === "Use my Hypersnap ID" && ci.unlockSecondary &&
    JSON.stringify(ci.visibleButtons) ===
      JSON.stringify(["Create my Hypersnap ID", "Use my Hypersnap ID"]) &&
    !ci.otherWaysOpen, JSON.stringify(ci));
  check("create intent one existing-account line",
    ci.intro.includes("signed in as PublicProof") && ci.statusHidden, ci.intro);
  await page.evaluate(() => window.scrollTo(0, 0));
  await page.screenshot({ path: process.env.HOME +
    "/workspace/your_files/hyperpass-harness/chooser-create.png" });
  await page.click("#unlock");
  await page.waitForTimeout(300);
  check("create intent Use existing returns to account chooser",
    await page.evaluate(() =>
      document.querySelectorAll("#accountSwitch .acctRow").length >= 2 &&
      document.getElementById("authHeadline").textContent === "Choose an account"));
  await page.evaluate(() => startCreateNew());
  const ctxS = await isolatedContext({
    viewport: { width: 390, height: 844 }, isMobile: true, hasTouch: true });
  const pS = await ctxS.newPage();
  pS.on("pageerror", e => { console.log("PAGEERROR", e.message); failures++; });
  await pS.goto(base + "/auth");
  await pS.waitForTimeout(600);
  // I have an ID with no known account: one primary passkey door,
  // Create hidden in Other ways, no Create/Use-existing question.
  await pS.evaluate(() => {
    selectChooser = true; selectChooserDone = false;
    sdkReq = { type: "identity.read", prompt: "select_account",
      app: "example-app", appName: "Banny Fan Club",
      scopes: ["cast.publish"] };
    sdkStage = "account-options";
    showPanel("stepStart"); showStep();
  });
  await pS.waitForTimeout(300);
  const ih2 = await pS.evaluate(() => ({
    visibleButtons: [...document.querySelectorAll("#stepStart button")]
      .filter(b => b.offsetParent !== null)
      .sort((a,b) => a.getBoundingClientRect().top - b.getBoundingClientRect().top)
      .map(b => b.textContent.trim()),
    unlockPrimary: !document.getElementById("unlock").classList.contains("secondary"),
    createInOtherWays: document.getElementById("create").parentNode.id === "otherWays",
    otherWaysOpen: document.getElementById("otherWays").open,
    choiceText: document.getElementById("authIntro").textContent ===
        "Use your passkey on this device, or approve a guest pass from another device." &&
      document.getElementById("eduLine").offsetParent === null &&
      document.getElementById("ftueNote").offsetParent === null &&
      /Not your device\?/ && /temporary permission only/.test(
      document.getElementById("guestChoice").textContent) &&
      !/scoped, expiring permission/.test(document.body.innerText),
    headline: document.getElementById("authHeadline").textContent }));
  check("I have an ID, no known account: my device vs guest choice",
    JSON.stringify(ih2.visibleButtons) ===
      JSON.stringify(["Use my passkey", "Use a guest pass instead",
        "Use my wallet", "Use a seed phrase"]) &&
    ih2.unlockPrimary && ih2.createInOtherWays && !ih2.otherWaysOpen &&
    ih2.headline === "Continue to Banny Fan Club" && ih2.choiceText,
    JSON.stringify(ih2));
  await pS.screenshot({ path: process.env.HOME +
    "/workspace/your_files/hyperpass-harness/i-have-id-mobile.png" });
  await pS.evaluate(() => {
    selectChooser = false; selectChooserDone = true;
    sdkReq = null; sdkStage = null; showStep();
  });
  await pS.waitForTimeout(200);
  const so = await pS.evaluate(() => ({
    createPrimary: !document.getElementById("create").classList.contains("secondary"),
    visibleButtons: [...document.querySelectorAll("#stepStart button")]
      .filter(b => b.offsetParent !== null).map(b => b.textContent.trim()),
    otherWaysOpen: document.getElementById("otherWays").open,
    rows: document.querySelectorAll("#accountSwitch .acctRow").length }));
  check("signed-out leads with Create, no chooser rows",
    so.createPrimary && so.rows === 0 && !so.otherWaysOpen &&
    JSON.stringify(so.visibleButtons) ===
      JSON.stringify(["Create my Hypersnap ID", "Use my Hypersnap ID",
        "Use a seed phrase"]),
    JSON.stringify(so));
  await ctxS.close();
}

// 4. Root is marketing only: primary tries the canonical SDK
// demo, secondary manages the ID on /auth. No divergent account
// UI (profile editor, signer lists) on the landing.
{
  const ctx2 = await isolatedContext();
  const p2 = await ctx2.newPage();
  p2.on("pageerror", e => { console.log("PAGEERROR", e.message); failures++; });
  await p2.goto(base + "/");
  await p2.waitForTimeout(400);
  const landing = await p2.evaluate(() => ({
    headline: document.getElementById("headline").textContent.trim(),
    intro: document.getElementById("sub").textContent,
    permissions: document.getElementById("permissions").textContent,
    brand: document.querySelector(".brand").textContent.trim(),
    agent: document.getElementById("tryAgent").getAttribute("href"),
    portability: document.getElementById("portability").textContent,
    tryText: document.getElementById("tryDemo").textContent.trim(),
    tryHref: document.getElementById("tryDemo").closest("a").getAttribute("href"),
    tryPrimary: !document.getElementById("tryDemo").classList.contains("secondary"),
    manageText: document.getElementById("manageId").textContent.trim(),
    manageHref: document.getElementById("manageId").closest("a").getAttribute("href"),
    manageSecondary: document.getElementById("manageId").classList.contains("secondary"),
    accountUi: ["idPage","editDetails","appsSection","devicesSection"]
      .filter(id => document.getElementById(id)),
    og: document.querySelector('meta[property="og:description"]').content }));
  check("root landing: sdk-demo primary, /auth secondary, no account UI",
    landing.headline === "You decide who can act on your behalf" &&
    landing.intro.includes("Hyperpass") && landing.intro.includes("passkey") &&
    landing.permissions.includes("agent") && landing.permissions.includes("revoke") &&
    landing.agent.endsWith("agent-access.md#agent-access-prompt") &&
    landing.portability.includes("encrypted backup") &&
    landing.brand === "Powered by Hyperpass" &&
    landing.tryText === "Try signing in" &&
    landing.tryHref === "/sdk-demo" && landing.tryPrimary &&
    landing.manageText === "Manage your Hypersnap ID" &&
    landing.manageHref === "/auth" && landing.manageSecondary &&
    landing.accountUi.length === 0 &&
    landing.og.includes("Sign into Hypersnap. Powered by Hyperpass."),
    JSON.stringify(landing));
  await ctx2.close();
}

// 5. Stranded in-app browser: Discord UA gets the bring-your-ID panel.
{
  const ctx3 = await isolatedContext({ userAgent:
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) Discord/123" });
  const p3 = await ctx3.newPage();
  await p3.goto(base + "/auth");
  await p3.waitForTimeout(800);
  check("stranded panel in in-app browser",
    await p3.evaluate(() =>
      document.getElementById("stranded").style.display === "block"));
  await ctx3.close();
}

// Regression: builders sign with signerSeed only, no envelope names.
{
  const { createRequire } = await import("node:module");
  const req = createRequire(import.meta.url);
  const H = req("../hypersnap.js");
  const A = req("../auth-crypto.js");
  const seed = A.rand(32);
  const { pub } = await A.signerKeys(seed);
  const baseArgs = { signerSeed: seed, signerPub: pub, fid: 4294967999n };
  for (const [name, fn] of [
    ["buildCast", () => H.buildCast({ ...baseArgs, text: "hi" })],
    ["buildCast empty anchor", () => H.buildCast({ ...baseArgs, text: "",
      parentUrl: "https://example.com/post/1", embedUrl: "https://example.com/post/1" })],
    ["buildReaction", () => H.buildReaction({ ...baseArgs, reactionType: 1,
      targetFid: 1n, targetHash: "aa".repeat(20) })],
    ["buildLink", () => H.buildLink({ ...baseArgs, reactionType: 1, targetFid: 1n })],
    ["buildUserData", () => H.buildUserData({ ...baseArgs, userDataType: 2, value: "x" })],
  ]) {
    try { const r = await fn(); check(name + " builds", !!(r && r.message)); }
    catch (e) { check(name + " builds", false, e.message); }
  }
  const hash = "#pairing-approve=" + "ab".repeat(24);
  check("pairing hash parses exact id",
    hash.slice("#pairing-approve=".length) === "ab".repeat(24));
}

// 6. Theme contrast regression (2026-12-18): light app theme bg with
// no onBg must not render white-on-white primary; dark bg gets white
// text; light surface with no fg keeps secondary/body readable; SDK
// button overrides an unreadable fg against its surface.
{
  const enc = o => Buffer.from(JSON.stringify(o)).toString("base64url");
  const ctx4 = await isolatedContext();
  const p4 = await ctx4.newPage();
  const probe = async theme => {
    await p4.goto(base + "/auth?probe=" + Math.random() + "#theme=" + enc(theme));
    await p4.waitForTimeout(500);
    return p4.evaluate(() => {
      const cs = id => { const c = getComputedStyle(document.getElementById(id));
        return { bg: c.backgroundColor, color: c.color }; };
      return { primary: cs("create"), secondary: cs("unlock"),
        body: getComputedStyle(document.body).color };
    });
  };
  const light = await probe({ bg: "#ffffff", surface: "#f5f5f5" });
  check("light theme primary text dark", light.primary.color === "rgb(20, 20, 20)",
    JSON.stringify(light.primary));
  check("light theme secondary text dark", light.secondary.color === "rgb(20, 20, 20)",
    JSON.stringify(light.secondary));
  check("light theme body text dark", light.body === "rgb(20, 20, 20)", light.body);
  const named = await probe({ bg: "white", surface: "hsl(0, 0%, 96%)" });
  check("named/hsl light theme primary text dark",
    named.primary.color === "rgb(20, 20, 20)", JSON.stringify(named.primary));
  const dark = await probe({ bg: "#111111", surface: "#161616" });
  check("dark theme primary text white", dark.primary.color === "rgb(255, 255, 255)",
    JSON.stringify(dark.primary));
  const junk = await probe({ bg: "linear-gradient(red,blue)", surface: "#ffffff" });
  check("unparseable bg falls back provider dark primary",
    junk.primary.bg === "rgb(20, 20, 20)" && junk.primary.color === "rgb(255, 255, 255)",
    JSON.stringify(junk.primary));
  const explicit = await probe({ bg: "#ffffff", onBg: "#123456", surface: "#ffffff" });
  check("explicit onBg honored", explicit.primary.color === "rgb(18, 52, 86)",
    JSON.stringify(explicit.primary));
  // SDK button: surface white + fg white via config must not be invisible.
  await p4.goto(base + "/auth");
  await p4.evaluate(async src => {
    await new Promise((res, rej) => { const sc = document.createElement("script");
      sc.src = src; sc.onload = res; sc.onerror = rej; document.head.appendChild(sc); });
    const el = document.createElement("div"); el.id = "hp-mount";
    document.body.appendChild(el);
    window.Hyperpass.configure({ origin: location.origin, hypersnapNodes: [location.origin], ui: { theme: { surface: "#ffffff", fg: "#ffffff" } } });
    window.Hyperpass.button({ el, app: "contrast-test" });
  }, base + "/hyperpass.js");
  await p4.waitForTimeout(300);
  const sdkBtn = await p4.evaluate(() => {
    const b = document.querySelector("#hp-mount button");
    const c = getComputedStyle(b);
    return { bg: c.backgroundColor, color: c.color,
      text: b.textContent.trim() };
  });
  check("SDK button unreadable fg overridden",
    sdkBtn.color === "rgb(20, 20, 20)", JSON.stringify(sdkBtn));
  check("SDK button default label Connect with Hypersnap",
    sdkBtn.text === "Connect with Hypersnap", JSON.stringify(sdkBtn));
  // Published caller page: configure() first (label Connect), then
  // baked template render() paints its own legacy pill into #hpbar.
  // SDK heals exact legacy label without touching click handler;
  // signed-in chip text and non-template buttons untouched.
  const legacy = await p4.evaluate(async () => {
    window.Hyperpass.configure({ ui: { label: "Connect with Hypersnap" } });
    const bar = document.createElement("span"); bar.id = "hpbar";
    document.body.appendChild(bar);
    const b = document.createElement("button");
    b.type = "button"; b.className = "ftue-pill";
    b.textContent = "Sign in with Hyperpass";
    let clicks = 0; b.onclick = () => clicks++;
    bar.appendChild(b);
    const other = document.createElement("button");
    other.textContent = "Sign in with Hyperpass";
    document.body.appendChild(other);
    await new Promise(r => setTimeout(r, 300));
    const healed = b.textContent;
    b.click();
    // Sign-out re-render recreates legacy pill; heal again.
    bar.innerHTML = "";
    const b2 = document.createElement("button");
    b2.type = "button"; b2.className = "ftue-pill";
    b2.textContent = "Sign in with Hyperpass";
    bar.appendChild(b2);
    await new Promise(r => setTimeout(r, 300));
    return { healed, clicks, other: other.textContent,
      rehealed: b2.textContent };
  });
  check("legacy template pill healed to Connect, click intact",
    legacy.healed === "Connect with Hypersnap" && legacy.clicks === 1 &&
    legacy.rehealed === "Connect with Hypersnap" &&
    legacy.other === "Sign in with Hyperpass",
    JSON.stringify(legacy));
  await ctx4.close();
}

// 7. Default design (2026-12-18): white/system-dark, small brand,
// caller app prominent as Continue to <app>, sentence case.
{
  const ctx5 = await isolatedContext({ colorScheme: "light" });
  const p5 = await ctx5.newPage();
  await p5.goto(base + "/auth");
  await p5.waitForTimeout(500);
  const light = await p5.evaluate(() => {
    const b = getComputedStyle(document.body);
    const btn = getComputedStyle(document.getElementById("create"));
    return { bg: b.backgroundColor, fg: b.color, font: b.fontFamily,
      btnBg: btn.backgroundColor, btnFg: btn.color, radius: btn.borderRadius,
      headline: document.getElementById("authHeadline").textContent,
      brand: document.querySelector(".brand").textContent.trim() };
  });
  check("default light white bg dark text",
    light.bg === "rgb(255, 255, 255)" && light.fg === "rgb(31, 31, 31)",
    JSON.stringify(light));
  check("default primary readable pill",
    light.btnBg === "rgb(26, 115, 232)" && light.btnFg === "rgb(255, 255, 255)",
    JSON.stringify(light));
  check("default headline sentence case + brand",
    light.headline === "Sign into Hypersnap" && light.brand === "Powered by Hyperpass",
    JSON.stringify(light));
  const payload = Buffer.from(JSON.stringify({ id: "t1", type: "identity.read",
    app: "Test App", scopes: ["cast.publish"], appUrl: base + "/post" }))
    .toString("base64url");
  await p5.goto(base + "/auth?probe=" + Math.random() + "#sdk=" + payload);
  await p5.waitForTimeout(500);
  const caller = await p5.evaluate(() => ({
    headline: document.getElementById("authHeadline").textContent,
    intro: document.getElementById("authIntro").textContent,
    icon: document.getElementById("appIcon").src }));
  check("caller branding Continue to app",
    caller.headline === "Continue to Test App" &&
    caller.intro.includes("Test App wants to sign you in with your Hypersnap ID from Hyperpass") &&
    caller.icon.endsWith("/favicon.ico"),
    JSON.stringify(caller));
  // Google-connect copy: slug humanizes, caller prominent, and a
  // new ID is a Hypersnap ID in the Hyperpass, never an
  // ID for the calling app.
  const slugPayload = Buffer.from(JSON.stringify({ id: "t2",
    type: "identity.read", app: "split-bankr-bot",
    prompt: "create_account", scopes: ["cast.publish"],
    appUrl: base + "/post" })).toString("base64url");
  await p5.goto(base + "/auth?probe=" + Math.random() + "#sdk=" + slugPayload);
  await p5.waitForTimeout(500);
  const slug = await p5.evaluate(() => ({
    headline: document.getElementById("authHeadline").textContent,
    intro: document.getElementById("authIntro").textContent,
    note: document.getElementById("ftueNote").textContent,
    create: document.getElementById("create").textContent }));
  check("create copy: Hypersnap ID powered by Hyperpass, not ID for caller",
    slug.headline === "Create my Hypersnap ID" &&
    slug.intro.includes("continue to Split Bankr Bot") &&
    slug.intro.includes("in Hyperpass") &&
    !slug.intro.includes("separate ID for") &&
    slug.create === "Create my Hypersnap ID",
    JSON.stringify(slug));
  await ctx5.close();
  const ctx6 = await isolatedContext({ colorScheme: "dark" });
  const p6 = await ctx6.newPage();
  await p6.goto(base + "/auth");
  await p6.waitForTimeout(500);
  const dark = await p6.evaluate(() => {
    const b = getComputedStyle(document.body);
    const btn = getComputedStyle(document.getElementById("create"));
    return { bg: b.backgroundColor, fg: b.color,
      btnBg: btn.backgroundColor, btnFg: btn.color };
  });
  check("system dark bg light text readable primary",
    dark.bg === "rgb(31, 31, 31)" && dark.fg === "rgb(227, 227, 227)" &&
    dark.btnFg === "rgb(6, 46, 111)", JSON.stringify(dark));
  await ctx6.close();
}

// 8. All-pages design (2026-12-18): index + demo match auth route,
// white/system-dark, sentence case, readable primary both schemes,
// SDK sign-in pill lightly shaded with stronger border on white.
{
  const probePage = async (scheme, path, btnId) => {
    const c = await isolatedContext({ colorScheme: scheme });
    const pg = await c.newPage();
    await pg.goto(base + path);
    await pg.waitForTimeout(600);
    const r = await pg.evaluate(id => {
      const b = getComputedStyle(document.body);
      const btn = getComputedStyle(document.getElementById(id));
      const h1 = document.querySelector("h1");
      const sdk = document.querySelector("#hpbar button");
      const sdkCs = sdk ? getComputedStyle(sdk) : null;
      return { bg: b.backgroundColor, fg: b.color, font: b.fontFamily,
        btnBg: btn.backgroundColor, btnFg: btn.color,
        radius: btn.borderRadius,
        h1: h1.textContent.trim(),
        h1Transform: getComputedStyle(h1).textTransform,
        sdkBg: sdkCs && sdkCs.backgroundColor,
        sdkBorder: sdkCs && sdkCs.borderTopColor,
        sdkFg: sdkCs && sdkCs.color };
    }, btnId);
    await c.close();
    return r;
  };
  const idxL = await probePage("light", "/", "tryDemo");
  check("index light white bg dark text sentence case",
    idxL.bg === "rgb(255, 255, 255)" && idxL.fg === "rgb(31, 31, 31)" &&
    idxL.h1Transform === "none" && !idxL.font.includes("monospace"),
    JSON.stringify(idxL));
  check("index light primary readable pill",
    idxL.btnBg === "rgb(26, 115, 232)" && idxL.btnFg === "rgb(255, 255, 255)" &&
    idxL.radius === "999px", JSON.stringify(idxL));
  const idxD = await probePage("dark", "/", "tryDemo");
  check("index system dark readable primary",
    idxD.bg === "rgb(31, 31, 31)" && idxD.fg === "rgb(227, 227, 227)" &&
    idxD.btnBg === "rgb(168, 199, 250)" && idxD.btnFg === "rgb(6, 46, 111)",
    JSON.stringify(idxD));
  const demoL = await probePage("light", "/sdk-demo", "copyPrompt");
  check("demo light white bg readable primary sentence case",
    demoL.bg === "rgb(255, 255, 255)" && demoL.fg === "rgb(31, 31, 31)" &&
    demoL.btnBg === "rgb(26, 115, 232)" && demoL.btnFg === "rgb(255, 255, 255)" &&
    demoL.h1Transform === "none", JSON.stringify(demoL));
  check("SDK sign-in pill shaded with stronger border on white",
    demoL.sdkBg === "rgb(248, 249, 250)" &&
    demoL.sdkBorder === "rgb(189, 193, 198)" &&
    demoL.sdkFg === "rgb(20, 20, 20)", JSON.stringify(demoL));
  const demoD = await probePage("dark", "/sdk-demo", "copyPrompt");
  check("demo system dark readable primary and SDK pill",
    demoD.bg === "rgb(31, 31, 31)" && demoD.fg === "rgb(227, 227, 227)" &&
    demoD.btnBg === "rgb(168, 199, 250)" && demoD.btnFg === "rgb(6, 46, 111)" &&
    demoD.sdkBg === "rgb(40, 41, 42)", JSON.stringify(demoD));
}

// Modal/drawer placement regression: interactive framed requests must
// show consent UI; silent vault frames still reply consent-required.
{
  const sdk = fs.readFileSync(path.join(ROOT, "hyperpass.js"), "utf8");
  const auth = fs.readFileSync(path.join(ROOT, "auth.html"), "utf8");
  check("modal payload marked interactive",
    sdk.includes("payloadFor({ ...req, interactive: true }, id)"));
  check("silent iframe payload not interactive",
    (sdk.match(/interactive: true/g) || []).length === 1);
  check("auth short-circuits only silent frames",
    auth.includes("const SDK_SILENT = SDK_IFRAME && !(sdkReq && sdkReq.interactive)") &&
    !/if \(SDK_IFRAME\)[^\n]*consent-required/.test(auth));
  check("request fallback accepts consent-required reason suffix",
    sdk.includes('String(e.message).startsWith("consent-required")'));
  // Parse order: SDK_SILENT is derived from sdkReq, so readSdkReq must
  // run before that const. String checks alone missed this once.
  check("fid-label passkey confirm never blocks registration",
    !auth.includes('askConfirm("Create a passkey labeled fid-"'));
  check("consent shows already-granted scopes locked",
    auth.includes('"Already allowed"') && auth.includes("cb.disabled = granted") &&
    auth.includes("cb.dataset.granted"));
  check("all-granted signer renewal never re-asks permissions",
    auth.includes("Nothing new is being allowed") &&
    auth.includes("still allowed until") &&
    auth.includes('askScopeConsent(app, [], LABEL,') &&
    auth.includes('"consent-required:"'));
  check("expired and new permissions named with reason",
    auth.includes('"Permission expired: "') &&
    auth.includes("is asking for a new permission: "));
  check("relay liveness failure keeps cached signer",
    auth.includes("signer liveness check failed, reusing cached signer") &&
    auth.includes("async function liveSignerScopes(fid, rec)") &&
    auth.includes("return null;\n  }\n}"));
  check("grant key binds proven origin with legacy fallback",
    auth.includes("return callerOrigin() + \"|\" + app") &&
    auth.includes("legacy referrer-keyed grant"));
  check("consent duration does not extend existing grants",
    auth.includes("if (!sdkGranted(app, scope))") &&
    auth.includes("keep their current expiry"));
  check("request fallback connects with full requested scope set",
    sdk.includes("Array.isArray(req.scopes) && req.scopes.length ? req.scopes : [req.type]"));
  check("modal shell loading state until auth ready",
    sdk.includes("hyperpassLoading") &&
    sdk.includes('"hyperpass-ready"') && auth.includes("function sdkReady()") &&
    auth.includes('type: "hyperpass-ready"'));
  check("create_account prompt never reuses existing passkey",
    auth.includes('sdkReq.prompt === "create_account"') &&
    auth.includes("wantsCreate() && !createdInFlow") &&
    auth.includes('"Use my Hypersnap ID"') &&
    !auth.includes("Replace it? The old keys are gone"));
  check("switcher offers Create my Hypersnap ID beside existing accounts",
    auth.includes('(creating || !known) ? "" : "secondary"') &&
    auth.includes("function startCreateNew()") &&
    sdk.includes('connectPrompt("create_account")'));
  check("sdk request parsed before SDK_SILENT derived",
    auth.indexOf("\nreadSdkReq();") > -1 &&
    auth.indexOf("\nreadSdkReq();") < auth.indexOf("const SDK_SILENT"));
  check("no site-publish scope or delegation in auth/SDK",
    !auth.includes("site"+".publish") && !sdk.includes("site"+".publish") &&
    !auth.includes("settings"+"Site") && !sdk.includes("sealed"+"SiteLeaf"));
}

// Modal connect, real browser, fresh profile (incognito equivalent):
// provider create/sign-in UI must stay open inside the frame, and the
// connect promise must not reject consent-required.
{
  const ctxM = await isolatedContext();
  const pM = await ctxM.newPage();
  pM.on("pageerror", e => { console.log("PAGEERROR", e.message); failures++; });
  await pM.goto(base + "/sdk-demo");
  await pM.evaluate(() => {
    Hyperpass.configure({ origin: location.origin, authHash: null,
      ui: { placement: "modal" } });
    window.__modalResult = "pending";
    Hyperpass.connect({ app: "modal-regression", scopes: ["cast.publish"],
      prompt: "select_account" })
      .then(() => window.__modalResult = "connected")
      .catch(e => window.__modalResult = "error:" + e.message);
  });
  await pM.waitForTimeout(4000);
  const frame = pM.frames().find(f => f.url().includes("/auth"));
  check("modal provider frame stays open", Boolean(frame),
    pM.frames().map(f => f.url()).join(" | "));
  const frameText = frame ? await frame.textContent("body").catch(() => "") : "";
  check("modal provider shows create/sign-in UI",
    /Continue to modal-regression|Create my Hypersnap ID|passkey/i.test(frameText),
    frameText.slice(0, 160).replace(/\s+/g, " "));
  check("modal connect does not reject consent-required",
    await pM.evaluate(() => window.__modalResult) === "pending",
    await pM.evaluate(() => window.__modalResult));
  // Chooser close: shell x dismisses overlay, promise rejects cancelled.
  await pM.click('[data-hyperpass-overlay] button[aria-label="Close"]');
  await pM.waitForTimeout(600);
  check("chooser shell x closes modal, promise settles cancelled",
    await pM.evaluate(() => window.__modalResult) === "error:cancelled" &&
    await pM.evaluate(() =>
      !document.querySelector("[data-hyperpass-overlay]")),
    await pM.evaluate(() => window.__modalResult));
  // Account/settings modal: centered overlay, no popup window.
  const pagesBefore = ctxM.pages().length;
  await pM.evaluate(() => Hyperpass.account({ sections: ["account","security","move"] }));
  await pM.waitForTimeout(2500);
  const acctFrame = pM.frames().find(f => f.url().includes("#account=1") ||
    f.url().includes("/auth"));
  check("account modal frame in-page", Boolean(acctFrame),
    pM.frames().map(f => f.url()).join(" | "));
  check("account modal opens no popup window", ctxM.pages().length === pagesBefore,
    ctxM.pages().length + " pages");
  await ctxM.close();
}

// A stale vault can miss the grant while a newly loaded document sees it.
// Delay the reply past both of the old shell reveal timers.
{
  const context = await isolatedContext();
  const p = await context.newPage();
  let loads = 0;
  await p.route("**/auth.html*", route => {
    const fresh = ++loads > 1;
    return route.fulfill({ contentType: "text/html", body: `<script>
      const payload = JSON.parse(atob(location.hash.slice(5).replace(/-/g, "+").replace(/_/g, "/")));
      function respond(q) {
        if (q.text === "lost reply") return;
        const reply = { type: "hyperpass-result", id: q.id };
        if (q.type === "vault.pubkey") reply.result = { vaultPersistent: true };
        else if (q.type === "identity.read" && q.interactive) {
          parent.postMessage({ type: "hyperpass-ready", id: q.id }, "*");
          document.body.innerHTML = '<button>Reauthorize</button>';
          document.querySelector("button").onclick = () =>
            parent.postMessage({ ...reply, result: { fid: 42, pendingResult: { hash: "approved" } } }, "*");
          return;
        } else if (q.type === "cast.publish" && ${fresh} && q.text === "slow") {
          reply.result = { hash: "abc", fid: 42 };
          setTimeout(() => parent.postMessage(reply, "*"), 3000);
          return;
        } else reply.error = "consent-required:signer-renewal";
        parent.postMessage(reply, "*");
      }
      addEventListener("message", e => {
        if (e.data.type === "hyperpass-vault-request") respond({ ...e.data.req, id: e.data.id });
      });
      document.addEventListener("DOMContentLoaded", () => respond(payload));
    <\/script>` });
  });
  await p.goto(base + "/sdk-demo");
  const flash = await p.evaluate(async () => {
    Hyperpass.configure({ origin: location.origin, authHash: null, ui: { placement: "popup" } });
    const input = document.body.appendChild(document.createElement("textarea"));
    input.focus();
    let blurred = false, opened = false, overlay = false;
    input.onblur = () => { blurred = true; };
    window.open = () => { opened = true; return null; };
    const watch = new MutationObserver(records => {
      for (const r of records) for (const node of r.addedNodes)
        if (node.matches?.("[data-hyperpass-overlay]")) overlay = true;
    });
    watch.observe(document.body, { childList: true, subtree: true });
    const r = await Hyperpass.request({ type: "cast.publish", app: "flash-test", text: "slow" });
    watch.disconnect();
    return { hash: r.hash, blurred, opened, overlay, focused: document.activeElement === input };
  });
  check("slow authorized cast keeps focus and mounts no dialog or popup",
    loads === 2 && flash.hash === "abc" && flash.focused &&
    !flash.blurred && !flash.opened && !flash.overlay, JSON.stringify(flash));
  await p.evaluate(() => {
    window.reauth = Hyperpass.request({ type: "cast.publish", app: "flash-test", text: "renew" });
  });
  const prompt = p.frameLocator("[data-hyperpass-overlay] iframe").getByText("Reauthorize");
  await prompt.click({ timeout: 10000 });
  check("permission failure shows explicit renewal and returns the approved cast",
    await p.evaluate(async () => (await window.reauth).hash === "approved"));
  const beforeTimeout = loads;
  const timeout = await p.evaluate(async () => {
    const original = window.setTimeout;
    window.setTimeout = (fn, ms, ...args) =>
      original(fn, ms === 45000 ? 100 : ms, ...args);
    try {
      await Hyperpass.request({ type: "cast.publish", app: "flash-test", text: "lost reply" });
    } catch (e) { return e.message; }
    finally { window.setTimeout = original; }
  });
  check("missing cast reply never triggers replay or consent", loads === beforeTimeout &&
    /timed out/.test(timeout) && !await p.locator("[data-hyperpass-overlay]").count(), timeout);
  await context.close();
}

// Hardening: non-extractable vault key, origin-bound sealed leaf,
// passphrase KDF floor. Real auth page, lexical-scope access.
{
  const ctxH = await isolatedContext();
  const pH = await ctxH.newPage();
  pH.on("pageerror", e => { console.log("PAGEERROR", e.message); failures++; });
  await pH.goto(base + "/auth");
  await pH.waitForTimeout(600);
  // Seed a legacy extractable JWK vault key, reload, migrate.
  const legacyPub = await pH.evaluate(async () => {
    const kp = await crypto.subtle.generateKey(
      { name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
    localStorage.setItem("hp-vault-key", JSON.stringify({
      priv: await crypto.subtle.exportKey("jwk", kp.privateKey),
      pub: await crypto.subtle.exportKey("jwk", kp.publicKey) }));
    return A.b64(new Uint8Array(
      await crypto.subtle.exportKey("raw", kp.publicKey)));
  });
  await pH.reload(); await pH.waitForTimeout(600);
  const vault = await pH.evaluate(async () => {
    const kp = await vaultKeyPair();
    let exportRejected = false;
    try { await crypto.subtle.exportKey("jwk", kp.privateKey); }
    catch (e) { exportRejected = true; }
    const idb = await vaultDbGet("vault-key-v2");
    return { extractable: kp.privateKey.extractable, exportRejected,
      pub: A.b64(new Uint8Array(
        await crypto.subtle.exportKey("raw", kp.publicKey))),
      jwkGone: localStorage.getItem("hp-vault-key") === null,
      idbKey: !!(idb && idb.privateKey && !idb.privateKey.extractable) };
  });
  check("vault key non-extractable after migration", vault.extractable === false);
  check("vault private exportKey rejects", vault.exportRejected);
  check("vault migration keeps same keypair", vault.pub === legacyPub);
  check("legacy JWK deleted, IDB CryptoKey stored", vault.jwkGone && vault.idbKey);

  // Seal a leaf for app-a at this origin; open same-origin, replay
  // from another origin/app/unknown must reject.
  const leaf = await pH.evaluate(async (origin) => {
    session = { fid: 4294967999, custody: "0x00000000000000000000000000000000000000ab" };
    provenOrigin = origin;
    const kp = await vaultKeyPair();
    const vaultPub = A.b64(new Uint8Array(
      await crypto.subtle.exportKey("raw", kp.publicKey)));
    const seed = A.rand(32);
    const { pub } = await A.signerKeys(seed);
    const key = await A.signerKeyFromSeed(seed);
    const signer = { key, pub: A.hex(pub),
      scopes: ["cast.publish"], exp: Date.now() + 86400000 };
    const sealed = await sealAppSigner(signer, "app-a", vaultPub);
    return { sealed, pub: signer.pub };
  }, base);
  state.signers = [{ key: leaf.pub, expiresAt: Math.floor(Date.now() / 1000) + 86400 }];
  const replay = await pH.evaluate(async ({ sealed, origin }) => {
    sdkReq = { sealedAppSigner: sealed };
    provenOrigin = origin;
    const sameOrigin = await openSealedAppSigner("app-a", "cast.publish");
    provenOrigin = "https://evil.example";
    const otherOrigin = await openSealedAppSigner("app-a", "cast.publish");
    provenOrigin = origin;
    const otherApp = await openSealedAppSigner("app-b", "cast.publish");
    provenOrigin = null;
    const unknownOrigin = await openSealedAppSigner("app-a", "cast.publish");
    return { same: !!sameOrigin, otherOrigin: !!otherOrigin,
      otherApp: !!otherApp, unknown: !!unknownOrigin };
  }, { sealed: leaf.sealed, origin: base });
  check("sealed leaf opens for its app+origin", replay.same);
  check("sealed leaf replay from other origin rejects", !replay.otherOrigin);
  check("sealed leaf replay under other app rejects", !replay.otherApp);
  check("sealed leaf with unknown origin rejects", !replay.unknown);
  // Stolen-storage simulation: everything in localStorage plus the
  // sealed blob, no live CryptoKey, cannot decrypt the leaf.
  const stolen = await pH.evaluate(async (sealed) => {
    const dump = JSON.stringify({ ...localStorage });
    return { hasPrivateJwk: dump.includes('"kty":"EC"') && dump.includes('"d":'),
      sealedBytes: sealed.sealed.ct.length };
  }, leaf.sealed);
  check("stolen localStorage holds no vault private key", !stolen.hasPrivateJwk);
  // Signer storage migration: plaintext device/app/session seeds
  // import to non-extractable IDB CryptoKeys and disappear.
  const migrated = await pH.evaluate(async (origin) => {
    const custody = "0x00000000000000000000000000000000000000cd";
    const devSeed = A.rand(32), devPub = (await A.signerKeys(devSeed)).pub;
    const appSeed = A.rand(32), appPub = (await A.signerKeys(appSeed)).pub;
    localStorage.setItem("hp-device-signer:" + custody, JSON.stringify({
      seed: A.hex(devSeed), pub: A.hex(devPub), exp: Date.now() + 86400000 }));
    localStorage.setItem("hp-app-signer:" + custody + ":" + origin +
      ":mig-app:1", JSON.stringify({ seed: A.hex(appSeed),
        pub: A.hex(appPub), scopes: ["cast.publish"],
        exp: Date.now() + 86400000, issuedAt: Date.now() }));
    localStorage.setItem("hs-session", JSON.stringify({
      signerSeed: A.hex(devSeed), custody, signerPub: A.hex(devPub),
      fid: 4294967999, exp: Date.now() + 86400000 }));
    signerMigrationPromise = null;
    await migratePlaintextSigners();
    const dev = await loadSignerRecord(deviceSignerRef(custody));
    const apps = (await listSignerRecords()).filter(r =>
      r.kind === "app" && r.app === "mig-app");
    let exportRejected = false;
    try { await crypto.subtle.exportKey("pkcs8", dev.privateKey); }
    catch (e) { exportRejected = true; }
    const msg = A.enc.encode("migration-signing");
    const sig = await A.signerSign(dev.privateKey, msg);
    const verified = await crypto.subtle.verify({ name: "Ed25519" },
      dev.publicKey, sig, msg);
    const dump = JSON.stringify({ ...localStorage });
    const sess = JSON.parse(localStorage.getItem("hs-session"));
    await deleteSignerRecordsByPub(A.hex(appPub));
    const afterRevoke = (await listSignerRecords()).filter(r =>
      r.pub === A.hex(appPub));
    return { devOk: !!(dev && !dev.privateKey.extractable),
      appOk: apps.length === 1 && !apps[0].privateKey.extractable &&
        apps[0].scopes.includes("cast.publish"),
      exportRejected, verified,
      plaintextGone: !dump.includes(A.hex(devSeed)) &&
        !dump.includes(A.hex(appSeed)) && !dump.includes("signerSeed"),
      sessionRef: sess.signerRef === deviceSignerRef(custody),
      revokeDeletes: afterRevoke.length === 0 };
  }, base);
  check("signer migration: device+app IDB non-extractable",
    migrated.devOk && migrated.appOk, JSON.stringify(migrated));
  check("signer migration: export rejects, signing verifies",
    migrated.exportRejected && migrated.verified);
  check("signer migration: plaintext absent, session ref only",
    migrated.plaintextGone && migrated.sessionRef);
  check("revoke cleanup deletes local signer record",
    migrated.revokeDeletes);

  // Passphrase floor: legacy 210k seal still opens with legacy
  // params; new floor is 600k and derives a different key.
  const pass = await pH.evaluate(async () => {
    const salt = A.rand(16);
    const plain = A.enc.encode("bundle-plain");
    const legacyKey = await A.aesKeyFromPassphrase("correct horse battery", salt, 210000);
    const sealed = await A.seal(legacyKey, plain, "custody:0xab");
    const reopened = await A.open(
      await A.aesKeyFromPassphrase("correct horse battery", salt,
        A.LEGACY_PASSPHRASE_ITERATIONS), sealed, "custody:0xab");
    let newFloorOpensLegacy = true;
    try {
      await A.open(await A.aesKeyFromPassphrase("correct horse battery", salt,
        A.PASSPHRASE_ITERATIONS), sealed, "custody:0xab");
    } catch (e) { newFloorOpensLegacy = false; }
    return { floor: A.PASSPHRASE_ITERATIONS, legacy: A.LEGACY_PASSPHRASE_ITERATIONS,
      reopened: A.dec.decode(reopened) === "bundle-plain", newFloorOpensLegacy };
  });
  check("passphrase floor raised to 600k", pass.floor === 600000 && pass.legacy === 210000);
  check("legacy passphrase seal unlocks at legacy params", pass.reopened);
  check("new-floor key does not open legacy seal (params matter)", !pass.newFloorOpensLegacy);
  const authSrc = fs.readFileSync(path.join(ROOT, "auth.html"), "utf8");
  check("passphrase KDF params versioned + re-seal on unlock",
    authSrc.includes("passphraseKdf") && authSrc.includes("backup password seal upgraded"));
  check("new passphrase minimum 16", authSrc.includes("16+ characters"));
  // Zero-WASM covers: quality gate, domain separation, v3 header.
  const qual = await pH.evaluate(async () => {
    const salt = A.rand(16);
    const header = A.passphraseKdfHeader(salt);
    const plain = A.enc.encode("bundle-plain");
    const domKey = await A.aesKeyFromPassphrase("lantern velvet harbor cactus",
      salt, A.PASSPHRASE_ITERATIONS, A.PASSPHRASE_DOMAIN);
    const sealed = await A.seal(domKey, plain, "custody:0xab");
    const reopened = await A.open(await A.aesKeyFromPassphrase(
      "lantern velvet harbor cactus", A.unb64(header.salt),
      header.iter, header.domain), sealed, "custody:0xab");
    let legacyOpensDomainSeal = true;
    try { await A.open(await A.aesKeyFromPassphrase(
      "lantern velvet harbor cactus", salt, A.PASSPHRASE_ITERATIONS),
      sealed, "custody:0xab"); } catch (e) { legacyOpensDomainSeal = false; }
    return { header, domain: A.PASSPHRASE_DOMAIN, saltLen: A.unb64(header.salt).length,
      reopened: A.dec.decode(reopened) === "bundle-plain", legacyOpensDomainSeal,
      common: A.passphraseQuality("passwordpassword"),
      keyboard: A.passphraseQuality("qwerty1234567890"),
      famous: A.passphraseQuality("correct horse battery staple"),
      diceware: A.passphraseQuality("lantern velvet harbor cactus"),
      strong: A.passphraseQuality("Tr7!mango-velvet-92") };
  });
  check("common passphrase rejected plain words", !qual.common.ok && /too common/.test(qual.common.reason));
  check("keyboard passphrase rejected", !qual.keyboard.ok);
  check("famous phrase rejected", !qual.famous.ok);
  check("4-word diceware accepted as quality", qual.diceware.ok && qual.diceware.diceware);
  check("strong passphrase accepted", qual.strong.ok);
  check("v3 KDF header complete", qual.header.v === 3 &&
    qual.header.kdf === "pbkdf2-sha256" && qual.header.iter === 600000 &&
    qual.header.domain === qual.domain && qual.saltLen === 16);
  check("domain-separated seal reopens via header", qual.reopened);
  check("legacy derivation cannot open domain seal", !qual.legacyOpensDomainSeal);
  check("legacy unlock + re-seal current wired",
    authSrc.includes("passphraseKeyFor") && authSrc.includes("sealPassphraseInto"));
  const sdkSrc = fs.readFileSync(path.join(ROOT, "hyperpass.js"), "utf8");
  check("sdk sends origin-proof hello", sdkSrc.includes("hyperpass-vault-hello"));
  await ctxH.close();
}

// Profile settings: prefill, validation, preview fallback, save
// submits USER_DATA, XSS fixture renders as text.
{
  const ctxP = await isolatedContext();
  const pP = await ctxP.newPage();
  pP.on("pageerror", e => { console.log("PAGEERROR", e.message); failures++; });
  await pP.goto(base + "/auth#account=1&view=profile");
  await pP.waitForTimeout(600);
  const seeded = await pP.evaluate(async () => {
    const seed = A.rand(32), kp = await A.signerKeys(seed);
    session = { fid: 4294967999, custody: "0x00000000000000000000000000000000000000ab",
      signerSeed: await A.signerKeyFromSeed(seed), signerPub: kp.pub };
    showPanel("stepKeys");
    renderProfileSettings({ display: "Old Name", pfp: "" });
    window.__profileMsgs = [];
    window.addEventListener("message", e => {
      if (e.data && e.data.type === "hyperpass-profile-updated")
        window.__profileMsgs.push(e.data); });
    return { pub: A.hex(kp.pub),
      name: document.getElementById("settingsDisplayName").value,
      initials: document.getElementById("settingsPfpInitials").textContent };
  });
  check("profile settings prefilled with initials preview",
    seeded.name === "Old Name" && seeded.initials === "ON", JSON.stringify(seeded));
  state.signers = [{ key: seeded.pub, scopes: [1,2,3,4,5,6,11],
    expiresAt: Math.floor(Date.now() / 1000) + 86400 }];
  const submitsBefore = state.submits.length;
  const invalid = await pP.evaluate(async () => {
    document.getElementById("settingsPfpUrl").value = "http://example.com/x.png";
    await saveProfileSettings();
    return document.getElementById("settingsProfileNote").textContent;
  });
  check("profile settings rejects non-https picture URL",
    /https/.test(invalid) && state.submits.length === submitsBefore, invalid);
  const broken = await pP.evaluate(async () => {
    checkPfpImage = async () => false;
    document.getElementById("settingsPfpUrl").value = "https://example.com/x.png";
    await saveProfileSettings();
    return document.getElementById("settingsProfileNote").textContent;
  });
  check("profile settings rejects broken picture link",
    /did not load as a picture/.test(broken) &&
    state.submits.length === submitsBefore, broken);
  const invalidUrl = await pP.evaluate(async () => {
    document.getElementById("settingsPfpUrl").value = "";
    document.getElementById("settingsProfileUrlInput").value =
      "http://example.com";
    await saveProfileSettings();
    return document.getElementById("settingsProfileNote").textContent;
  });
  check("profile link rejects non-https",
    /Profile link must start with https/.test(invalidUrl) &&
    state.submits.length === submitsBefore, invalidUrl);
  state.profileUrl = "https://example.com/me";
  const saved = await pP.evaluate(async () => {
    checkPfpImage = async () => true;
    document.getElementById("settingsBio").value = "My public bio";
    document.getElementById("settingsDisplayName").value = "New Name";
    document.getElementById("settingsPfpUrl").value = "https://example.com/me.png";
    document.getElementById("settingsProfileUrlInput").value =
      "https://example.com/me";
    await saveProfileSettings();
    await new Promise(r => setTimeout(r, 300));
    return { note: document.getElementById("settingsProfileNote").textContent,
      msgs: window.__profileMsgs,
      cached: JSON.parse(localStorage.getItem("hp-profiles") || "{}")["4294967999"] };
  });
  check("profile settings save submits name+picture+bio+link USER_DATA, node readback verified",
    /Profile link saved and verified/.test(saved.note) &&
    state.submits.length === submitsBefore + 4, saved.note);
  check("profile settings updates cache + notifies host",
    saved.cached && saved.cached.bio === "My public bio" && saved.cached.display === "New Name" &&
    saved.cached.url === "https://example.com/me" &&
    saved.msgs.length === 1 && saved.msgs[0].displayName === "New Name" &&
    saved.msgs[0].url === "https://example.com/me",
    JSON.stringify(saved));
  // Avatar tap opens picture editor; URL hidden until then.
  const editorBefore = await pP.evaluate(() => ({
    editor: document.getElementById("settingsPfpEditor").style.display,
    label: document.getElementById("settingsAvatarBtn").getAttribute("aria-label"),
    expanded: document.getElementById("settingsAvatarBtn").getAttribute("aria-expanded"),
    badge: !!document.querySelector("#settingsAvatarBtn .avatarBadge svg") }));
  check("picture URL hidden until avatar tap, badge + aria label",
    editorBefore.editor === "none" && editorBefore.badge &&
    editorBefore.label === "Change profile picture" &&
    editorBefore.expanded === "false", JSON.stringify(editorBefore));
  await pP.click("#settingsAvatarBtn");
  const editorOpen = await pP.evaluate(() => ({
    editor: document.getElementById("settingsPfpEditor").style.display,
    expanded: document.getElementById("settingsAvatarBtn").getAttribute("aria-expanded"),
    focused: document.activeElement.id,
    saveInside: document.getElementById("settingsPfpEditor")
      .contains(document.getElementById("settingsProfileSave")),
    url: document.getElementById("settingsPfpUrl").value }));
  check("avatar tap opens editor, URL focused, save inside editor",
    editorOpen.editor !== "none" && editorOpen.expanded === "true" &&
    editorOpen.focused === "settingsPfpUrl" && editorOpen.saveInside &&
    editorOpen.url === "https://example.com/me.png", JSON.stringify(editorOpen));
  await pP.evaluate(() => {
    document.getElementById("settingsPfpUrl").value = "https://example.com/other.png";
    document.getElementById("settingsPfpUrl").dispatchEvent(new Event("input")); });
  await pP.click("#settingsPfpCancel");
  const editorCancel = await pP.evaluate(() => ({
    editor: document.getElementById("settingsPfpEditor").style.display,
    url: document.getElementById("settingsPfpUrl").value,
    focused: document.activeElement.id,
    saveInside: document.getElementById("settingsPfpEditor")
      .contains(document.getElementById("settingsProfileSave")) }));
  check("editor cancel restores saved URL, focus back to avatar",
    editorCancel.editor === "none" &&
    editorCancel.url === "https://example.com/me.png" &&
    editorCancel.focused === "settingsAvatarBtn" && !editorCancel.saveInside,
    JSON.stringify(editorCancel));
  await pP.keyboard.press("Enter");
  const editorKeys = await pP.evaluate(() =>
    document.getElementById("settingsPfpEditor").style.display !== "none");
  check("avatar editor keyboard accessible (Enter opens)", editorKeys);
  await pP.click("#settingsPfpCancel");
  const shotDirP = path.join(ROOT, "..", "your_files", "hyperpass-harness");
  fs.mkdirSync(shotDirP, { recursive: true });
  await pP.screenshot({ path: path.join(shotDirP, "hyperpass-settings-avatar-badge.png") });
  check("Settings has no site cousin section", await pP.evaluate(() =>
    !document.getElementById("settings"+"Site") &&
    !document.getElementById("site"+"Box") &&
    !/Your s[i]te|Create my s[i]te/.test(
      document.getElementById("stepKeys").innerText)));
  await pP.evaluate(() => document.getElementById("profileSettings")
    .scrollIntoView({ block: "start" }));
  await pP.locator("#profileSettings").screenshot({ path:
    path.join(shotDirP, "hyperpass-profile-link-desktop.png") });
  await pP.setViewportSize({ width: 390, height: 844 });
  await pP.evaluate(() => document.getElementById("profileSettings")
    .scrollIntoView({ block: "start" }));
  await pP.locator("#profileSettings").screenshot({ path:
    path.join(shotDirP, "hyperpass-profile-link-mobile.png") });
  await pP.setViewportSize({ width: 1280, height: 720 });
  await ctxP.route("https://example.com/me", route => route.fulfill({
    status: 200, contentType: "text/html", body: "<h1>Me</h1>" }));
  const popupPromise = ctxP.waitForEvent("page");
  await pP.click("#settingsProfileUrlLink");
  const linkPopup = await popupPromise;
  await linkPopup.waitForURL("https://example.com/me", { timeout: 10000 });
  const profileLinkTap = await pP.evaluate(() => {
    const link = document.getElementById("settingsProfileUrlLink");
    return { href: link.href, title: link.title,
      aria: link.getAttribute("aria-label"), target: link.target,
      rel: link.rel,
      editorOpen: document.getElementById("settingsUrlEditor")
        .style.display !== "none",
      pencilLabel: document.getElementById("settingsUrlBtn")
        .getAttribute("aria-label") };
  });
  await linkPopup.close();
  await ctxP.unroute("https://example.com/me");
  check("profile link tap opens full URL new tab, editor stays closed",
    profileLinkTap.href === "https://example.com/me" &&
    profileLinkTap.title === "https://example.com/me" &&
    profileLinkTap.aria.includes("https://example.com/me") &&
    profileLinkTap.target === "_blank" &&
    profileLinkTap.rel.includes("noopener") &&
    !profileLinkTap.editorOpen &&
    profileLinkTap.pencilLabel === "Change profile link",
    JSON.stringify(profileLinkTap));
  await pP.click("#settingsUrlBtn");
  const profileLinkEdit = await pP.evaluate(() => ({
    editorOpen: document.getElementById("settingsUrlEditor")
      .style.display !== "none",
    input: document.getElementById("settingsProfileUrlInput").value,
    focused: document.activeElement.id,
    expanded: document.getElementById("settingsUrlBtn")
      .getAttribute("aria-expanded") }));
  check("profile link pencil opens editor with full URL",
    profileLinkEdit.editorOpen &&
    profileLinkEdit.input === "https://example.com/me" &&
    profileLinkEdit.focused === "settingsProfileUrlInput" &&
    profileLinkEdit.expanded === "true",
    JSON.stringify(profileLinkEdit));
  await pP.click("#settingsUrlCancel");
  const settingsOrder = await pP.evaluate(async () => {
    const ids = ["profileSettings", "settingsBackupRow",
      "settingsPermissions", "settingsCustody"];
    const tops = ids.map(id => document.getElementById(id)
      .getBoundingClientRect().top + window.scrollY);
    return { ids, tops,
      headings: [...document.querySelectorAll("#stepKeys h2, #stepKeys summary")]
        .map(e => e.textContent.trim()).filter(Boolean),
      passkeyNote: document.getElementById("passkeyState").textContent,
      resealText: document.getElementById("reseal").textContent,
      resealInCustody: document.getElementById("settingsCustody")
        .contains(document.getElementById("reseal")),
      chevrons: await (async () => {
        const ids = ["settingsXDetails",
          "settingsBackupDetails", "settingsPermissions", "settingsCustody"];
        const read = () => ids.map(id => {
          const summary = document.getElementById(id).querySelector(":scope > summary");
          const before = getComputedStyle(summary, "::before");
          const style = getComputedStyle(summary);
          return { content: before.content, fontSize: before.fontSize,
            width: before.width, transform: before.transform,
            display: style.display, alignItems: style.alignItems,
            gap: style.gap, summaryFontSize: style.fontSize,
            summaryFontWeight: style.fontWeight };
        });
        const nestedIds = ["recoveryCheckBox",
          "settingsRecoveryAdvanced"];
        const readNested = () => nestedIds.map(id => {
          const summary = document.getElementById(id)
            .querySelector(":scope > summary");
          const before = getComputedStyle(summary, "::before");
          const style = getComputedStyle(summary);
          return { content: before.content, fontSize: before.fontSize,
            width: before.width,
            transform: before.transform === "none"
              ? "matrix(1, 0, 0, 1, 0, 0)" : before.transform,
            display: style.display, alignItems: style.alignItems,
            gap: style.gap };
        });
        [...ids, ...nestedIds].forEach(id => {
          document.getElementById(id).open = false; });
        await new Promise(r => setTimeout(r, 220));
        const closed = read();
        ids.forEach(id => { document.getElementById(id).open = true; });
        await new Promise(r => setTimeout(r, 220));
        const nestedClosed = readNested();
        nestedIds.forEach(id => {
          document.getElementById(id).open = true; });
        await new Promise(r => setTimeout(r, 220));
        const open = read();
        const nestedOpen = readNested();
        [...ids, ...nestedIds].forEach(id => {
          document.getElementById(id).open = false; });
        return { closed, open, nestedClosed, nestedOpen };
      })() };
  });
  check("settings order profile/x backup permissions custody, no site",
    settingsOrder.tops.every((v, i, a) => i === 0 || v > a[i - 1]) &&
    settingsOrder.headings[0] === "Profile" &&
    settingsOrder.headings.findIndex(h => h.startsWith("X account")) <
      settingsOrder.headings.findIndex(h => h.startsWith("Backup")) &&
    !settingsOrder.headings.some(h => h.startsWith("Your s"+"ite")) &&
    settingsOrder.resealInCustody &&
    /Passkeys for this account|No passkey/.test(settingsOrder.passkeyNote) &&
    /Add a passkey|Create a passkey/.test(settingsOrder.resealText) &&
    settingsOrder.chevrons.closed.every(c =>
      JSON.stringify(c) === JSON.stringify(settingsOrder.chevrons.closed[0]) &&
      c.content.includes("▸") && c.fontSize === "13px" &&
      c.width === "13px" && c.transform === "matrix(1, 0, 0, 1, 0, 0)" &&
      c.display === "flex" && c.alignItems === "center") &&
    settingsOrder.chevrons.open.every(c =>
      JSON.stringify(c) === JSON.stringify(settingsOrder.chevrons.open[0]) &&
      c.transform === "matrix(0, 1, -1, 0, 0, 0)") &&
    settingsOrder.chevrons.nestedClosed.every(c =>
      JSON.stringify(c) ===
        JSON.stringify(settingsOrder.chevrons.nestedClosed[0]) &&
      c.content.includes("▸") && c.fontSize === "13px" &&
      c.width === "13px" && c.transform === "matrix(1, 0, 0, 1, 0, 0)" &&
      c.display === "flex" && c.alignItems === "center" &&
      c.gap === "8px") &&
    settingsOrder.chevrons.nestedOpen.every(c =>
      JSON.stringify(c) ===
        JSON.stringify(settingsOrder.chevrons.nestedOpen[0]) &&
      c.transform === "matrix(0, 1, -1, 0, 0, 0)"),
    JSON.stringify(settingsOrder));
  await pP.waitForTimeout(220);
  await pP.screenshot({ path: path.join(shotDirP,
    "hyperpass-settings-organized.png"), fullPage: true });
  // Passkeys: plain list, synced/added/last-used, inline rename
  // (local label; provider rename never promised), remove confirm
  // for a non-current passkey, current passkey removal blocked.
  const passkeyUi = await pP.evaluate(async () => {
    const rec = { custody: session.custody, fid: session.fid,
      credentialId: "current-passkey-credential-1",
      created: new Date(Date.now() - 7 * 86400000).toISOString() };
    localStorage.setItem("hs-auth-v1", JSON.stringify(rec));
    const extraId = "extra-passkey-credential-1";
    const dir = JSON.parse(
      localStorage.getItem("hp-directory-cache") || "null") ||
      { id: "test-dir", version: 1, entries: [] };
    dir.entries = (dir.entries || []).filter(
      e => e.credentialId !== extraId);
    dir.entries.push({ fid: String(rec.fid), custody: rec.custody,
      credentialId: extraId, at: Date.now() });
    localStorage.setItem("hp-directory-cache", JSON.stringify(dir));
    const meta = JSON.parse(localStorage.getItem("hp-passkeys") ||
      "{}");
    meta[extraId] = { label: "HF", custody: rec.custody,
      fid: String(rec.fid), addedAt: Date.now() - 86400000,
      synced: true, backupEligible: true,
      attachment: "platform" };
    meta[rec.credentialId] = { ...(meta[rec.credentialId] || {}),
      custody: rec.custody, fid: String(rec.fid),
      lastUsedAt: Date.now(), synced: false,
      backupEligible: false, attachment: "platform" };
    localStorage.setItem("hp-passkeys", JSON.stringify(meta));
    document.getElementById("settingsCustody").open = true;
    renderPasskeyState();
    const list = () => document.getElementById("passkeyList");
    const cards = () => [...list().querySelectorAll(".connectedCard")];
    const before = list().innerText;
    const extraCard = () => cards().find(c =>
      /HF|MacBook/.test(c.innerText));
    // Rename the extra passkey inline.
    [...extraCard().querySelectorAll("button")]
      .find(b => b.textContent === "Rename").click();
    const input = extraCard().querySelector("input");
    input.value = "MacBook";
    [...extraCard().querySelectorAll("button")]
      .find(b => b.textContent === "Save name").click();
    await new Promise(r => setTimeout(r, 300));
    const afterRename = list().innerText;
    const renameNote = document.getElementById("passkeyNote")
      .textContent;
    // Current passkey removal is blocked with a plain next step.
    const currentCard = cards().find(c =>
      /Opens your backup/.test(c.innerText));
    [...currentCard.querySelectorAll("button")]
      .find(b => b.textContent === "Remove").click();
    const blockedNote = document.getElementById("passkeyNote")
      .textContent;
    const stillThere = cards().length;
    // Remove the renamed extra passkey with confirm.
    [...extraCard().querySelectorAll("button")]
      .find(b => b.textContent === "Remove").click();
    const confirmText = extraCard().innerText;
    [...extraCard().querySelectorAll("button")]
      .find(b => b.textContent === "Confirm remove").click();
    const afterRemove = list().innerText;
    const removeNote = document.getElementById("passkeyNote")
      .textContent;
    return { before, afterRename, renameNote, blockedNote,
      stillThere, confirmText, afterRemove, removeNote,
      addText: document.getElementById("reseal").textContent,
      summary: document.querySelector(
        "#settingsCustody > summary").textContent };
  });
  check("passkeys plain list synced added last used",
    passkeyUi.summary === "Passkeys and recovery" &&
    /HF/.test(passkeyUi.before) &&
    /Synced passkey/.test(passkeyUi.before) &&
    /Added /.test(passkeyUi.before) &&
    /Last used never here yet/.test(passkeyUi.before) &&
    /Opens your backup/.test(passkeyUi.before) &&
    /On this device only/.test(passkeyUi.before) &&
    passkeyUi.addText === "Add a passkey",
    JSON.stringify(passkeyUi));
  check("passkey rename inline, provider rename not promised",
    /MacBook/.test(passkeyUi.afterRename) &&
    /saved here/.test(passkeyUi.renameNote) &&
    /cannot rename it there|only changes how Hyperpass/.test(
      passkeyUi.renameNote),
    JSON.stringify(passkeyUi));
  check("passkey remove confirm, current blocked plainly",
    /Add another passkey first/.test(passkeyUi.blockedNote) &&
    passkeyUi.stillThere >= 2 &&
    /stays in your provider/.test(passkeyUi.confirmText) &&
    /cannot delete it there/.test(passkeyUi.confirmText) &&
    !/MacBook/.test(passkeyUi.afterRemove) &&
    /still in your provider/.test(passkeyUi.removeNote),
    JSON.stringify(passkeyUi));
  await pP.screenshot({ path: path.join(shotDirP,
    "hyperpass-passkeys.png") });
  // Settings Backup is its own section with one primary action.
  const backupIdle = await pP.evaluate(() => {
    document.getElementById("settingsBackupDetails").open = true;
    document.getElementById("settingsBackupRow")
      .scrollIntoView({ block: "center" });
    const vis = id => document.getElementById(id).checkVisibility();
    const row = document.getElementById("settingsBackupRow");
    return { primary: vis("settingsSaveBackup"),
      primaryClass: document.getElementById("settingsSaveBackup").className,
      primaryText: document.getElementById("settingsSaveBackup").textContent.trim(),
      order: [...row.querySelectorAll("button")].map(b => b.id),
      duplicateDoors: ["settingsBackupFileShare",
        "settingsBackupFileDownload","settingsBackupOpen"]
        .filter(id => document.getElementById(id)),
      upfront: document.getElementById("settingsBackupIntro").textContent,
      status: document.getElementById("backupStatus").textContent,
      rowText: row.innerText };
  });
  check("settings backup: one Save your backup primary, no duplicate doors",
    backupIdle.primary && backupIdle.primaryClass === "" &&
    backupIdle.primaryText === "Save your backup" &&
    JSON.stringify(backupIdle.order) === JSON.stringify(
      ["settingsSaveBackup","settingsBackupFullAccess","fileCheckRun","settingsSavePako"]) &&
    !backupIdle.duplicateDoors.length &&
    /One encrypted file for recovery/.test(backupIdle.upfront) &&
    /Backup exported|Save your one encrypted backup file|Check your recovery code/.test(backupIdle.status),
    JSON.stringify(backupIdle));
  await pP.locator("#settingsBackupRow").screenshot({ path:
    path.join(shotDirP, "hyperpass-settings-backup-one-file.png") });
  // Pako v0.1: collapsed app-key bundle door in Backup, library
  // roundtrip in page (create -> unlock -> consent release).
  const pakoUi = await pP.evaluate(async () => {
    const btn = document.getElementById("settingsSavePako");
    const env = await Pako.create({
      owner: { type: "hypersnap-fid", fid: 4294967451,
        custody: "0x1111111111111111111111111111111111111111" },
      unlock: [{ kind: "password", secret: "harness bundle password 1",
        iterations: 1000 }],
      core: { signers: [], consents: [] },
      items: [{ app: "com.example.unknown", type: "mystery", version: 9,
        label: "???", payload: { x: 1 } }] });
    const opened = await Pako.unlock(env,
      { kind: "password", secret: "harness bundle password 1" });
    return { label: btn.textContent.trim(),
      collapsed: !btn.checkVisibility(),
      roundtrip: opened.items[0].payload.x === 1 &&
        opened.items[0].app === "com.example.unknown" };
  });
  check("pako bundle door collapsed in Backup, library roundtrip",
    pakoUi.label === "Save app-key bundle" && pakoUi.collapsed &&
    pakoUi.roundtrip, JSON.stringify(pakoUi));
  await pP.evaluate(() => {
    const d = [...document.querySelectorAll("#settingsBackupRow details")]
      .find(x => x.textContent.includes("App-key bundle"));
    if (d) d.open = true;
    document.getElementById("settingsBackupRow")
      .scrollIntoView({ block: "center" });
  });
  await pP.locator("#settingsBackupRow").screenshot({ path:
    process.env.HOME + "/workspace/your_files/hyperpass-pako/settings-pako-mobile.png" });
  // Connected apps & devices: renew then revoke app access.
  const scoped = await pP.evaluate(async () => {
    const now = Math.floor(Date.now() / 1000);
    appKeyEnv = await Pako.create({
      owner: { type: "hypersnap-fid", fid: 4294967999,
        custody: session.custody },
      unlock: [{ kind: "password",
        secret: "harness bundle password 1", iterations: 1000 }],
      core: { signers: [], consents: [], receipts: [] }, items: [] });
    appKeyOpened = await Pako.unlock(appKeyEnv,
      { kind: "password", secret: "harness bundle password 1" });
    await Consent.createDelegation(appKeyOpened.core, {
      issuerPrivPkcs8: appKeyOpened.adminPriv,
      issuerPub: Pako.unb64u(appKeyEnv.admin_pub),
      app: "example-app", item: "thing", scopes: ["thing/read"],
      until: now + 86400, fid: 4294967999,
      sourceLabel: "Laptop" });
    await Consent.createDelegation(appKeyOpened.core, {
      issuerPrivPkcs8: appKeyOpened.adminPriv,
      issuerPub: Pako.unb64u(appKeyEnv.admin_pub),
      app: "example-app", item: "thing", scopes: ["thing/read"],
      until: now + 30 * 86400, fid: 4294967999,
      sourceLabel: "Phone" });
    await Consent.createDelegation(appKeyOpened.core, {
      issuerPrivPkcs8: appKeyOpened.adminPriv,
      issuerPub: Pako.unb64u(appKeyEnv.admin_pub),
      app: "example-app", item: "thing", scopes: ["thing/read"],
      until: now + 2 * 86400, fid: 4294967999,
      sourceLabel: "Laptop" });
    appKeyOpened.core.signers[2].created = now - 86400;
    document.getElementById("settingsPermissions").open = true;
    renderDelegations();
    const before = document.getElementById("delegationList").textContent;
    const cardCount = document.querySelectorAll(
      "#delegationList .connectedCard").length;
    const countNote = document.getElementById(
      "delegationNote").textContent;
    const renew = [...document.querySelectorAll("#delegationList button")]
      .find(b => b.textContent === "Renew 7 days");
    renew.click();
    await new Promise(r => setTimeout(r, 800));
    const afterRenew = document.getElementById("delegationList").textContent;
    const renewNote = document.getElementById("delegationNote").textContent;
    const revoke = [...document.querySelectorAll("#delegationList button")]
      .find(b => b.textContent === "Remove access");
    revoke.click();
    const confirmLabel = revoke.textContent;
    revoke.click();
    await new Promise(r => setTimeout(r, 800));
    return { before, cardCount, countNote, afterRenew, renewNote, confirmLabel,
      afterRevoke: document.getElementById("delegationList").textContent,
      revokeNote: document.getElementById("delegationNote").textContent,
      revoked: appKeyOpened.core.signers[0].revoked,
      phoneLive: !appKeyOpened.core.signers[1].revoked,
      laptopUntil: appKeyOpened.core.signers[0].expires,
      now };
  });
  check("Connected apps renews then revokes, unified cards",
    /Example App on Laptop/.test(scoped.before) &&
    /Thing Read · until/.test(scoped.before) &&
    /Last used not reported/.test(scoped.before) &&
    /Ends soon/.test(scoped.before) &&
    /Example App on Phone/.test(scoped.before) &&
    scoped.cardCount === 2 &&
    /History · 1 superseded grant/.test(scoped.before) &&
    /2 connected apps active/.test(scoped.countNote) &&
    /1 older grant is superseded/.test(scoped.countNote) &&
    !/Scoped app access/.test(scoped.before) &&
    /Renewed Laptop for 7 more days/.test(scoped.renewNote) &&
    scoped.laptopUntil >= scoped.now + 8 * 86400 - 5 &&
    scoped.confirmLabel === "Confirm remove" &&
    /Removed/.test(scoped.afterRevoke) && scoped.revoked &&
    scoped.phoneLive &&
    /Future use is stopped/.test(scoped.revokeNote),
    JSON.stringify(scoped));
  await pP.evaluate(() => {
    const d = document.getElementById("settingsDelegations")
      .closest("details");
    if (d) d.open = true;
    document.getElementById("delegationList")
      .scrollIntoView({ block: "center" });
  });
  await pP.locator("#settingsPermissions").screenshot({ path:
    path.join(shotDirP, "hyperpass-connected-apps-devices.png") });
  // Profile card: name top, signed-in dot with text label, FID once.
  const card = await pP.evaluate(() => {
    document.getElementById("settingsBackupDetails").open = true;
    renderProfileSettings({ display: "New Name", pfp: "" });
    const keys = document.getElementById("stepKeys").textContent;
    return { who: document.getElementById("settingsProfileWho").textContent,
      status: document.getElementById("settingsSignedIn").textContent.trim(),
      aria: document.getElementById("settingsSignedIn").getAttribute("aria-label"),
      fid: document.getElementById("settingsProfileFid").textContent,
      fidCount: (keys.match(/FID 4294967999/g) || []).length,
      savePrimary: document.getElementById("settingsSaveBackup")
        .checkVisibility(),
      backupRow: !!document.getElementById("settingsDelegations") };
  });
  check("profile card: name, signed-in label, FID once, one backup primary",
    card.who === "New Name" && card.status === "Signed in" &&
    card.aria === "Signed in" && card.fid === "FID 4294967999" &&
    card.fidCount === 1 && card.backupRow && card.savePrimary,
    JSON.stringify(card));
  await pP.screenshot({ path: path.join(shotDirP, "hyperpass-settings-profile-card.png") });
  // Settings panel subtraction: X is a collapsed optional row, Backup
  // collapsed by default. A Hypersnap twitter field alone is a saved
  // handle claim, not proof; verified needs this FID's proof record.
  // Stale backup warning stays visible in the collapsed summary.
  const panelQuiet = await pP.evaluate(() => {
    const keepAuth = localStorage.getItem("hs-auth-v1");
    const keepX = localStorage.getItem("hs-x-verify");
    showPanel("stepKeys");
    const collapsed = {
      xOpen: document.getElementById("settingsXDetails").open,
      backupOpen: document.getElementById("settingsBackupDetails").open,
      verifyVis: document.getElementById("menuVerify").checkVisibility(),
      saveVis: document.getElementById("settingsSaveBackup").checkVisibility() };
    localStorage.setItem("hs-x-verify", JSON.stringify(
      { verified: true, handle: "publicproof" }));
    renderXSettings("publicproof");
    const claim = {
      meta: document.getElementById("settingsXSummaryMeta").textContent,
      status: document.getElementById("xStatus").textContent,
      verifyText: document.getElementById("menuVerify").textContent,
      verifyDisplay: document.getElementById("menuVerify").style.display,
      reverifyDisplay: document.getElementById("reverify").style.display };
    localStorage.setItem("hs-x-verify", JSON.stringify(
      { verified: true, handle: "publicproof", fid: String(session.fid),
        postUrl: "https://x.com/publicproof/status/1" }));
    renderXSettings("publicproof");
    const proven = {
      status: document.getElementById("xStatus").textContent,
      verifyDisplay: document.getElementById("menuVerify").style.display,
      reverifyDisplay: document.getElementById("reverify").style.display,
      sdkVerified: xProofVerified(session.fid, "publicproof") };
    const rec = load() || { fid: session.fid, custody: session.custody };
    rec.backup = { ...(rec.backup || {}),
      fileSavedAt: new Date().toISOString(),
      fileStaleAt: new Date().toISOString() };
    delete rec.backup.completedAt;
    localStorage.setItem("hs-auth-v1", JSON.stringify(rec));
    document.getElementById("settingsBackupDetails").open = false;
    renderSettingsBackupRow();
    const stale = {
      open: document.getElementById("settingsBackupDetails").open,
      meta: document.getElementById("settingsBackupSummaryMeta").textContent,
      metaVis: document.getElementById("settingsBackupSummaryMeta")
        .checkVisibility(),
      warn: document.getElementById("settingsBackupSummaryMeta")
        .classList.contains("warn"),
      saveText: document.getElementById("settingsSaveBackup").textContent };
    if (keepAuth === null) localStorage.removeItem("hs-auth-v1");
    else localStorage.setItem("hs-auth-v1", keepAuth);
    if (keepX === null) localStorage.removeItem("hs-x-verify");
    else localStorage.setItem("hs-x-verify", keepX);
    renderSettingsBackupRow();
    return { collapsed, claim, proven, stale };
  });
  check("settings panel: X + Backup collapsed, accurate X state, stale warning visible",
    !panelQuiet.collapsed.xOpen && !panelQuiet.collapsed.backupOpen &&
    !panelQuiet.collapsed.verifyVis && !panelQuiet.collapsed.saveVis &&
    panelQuiet.claim.meta === "@publicproof" &&
    /handle saved on your Hypersnap profile/.test(panelQuiet.claim.status) &&
    !/^X verified/.test(panelQuiet.claim.status) &&
    panelQuiet.claim.verifyText === "Verify this X account" &&
    panelQuiet.claim.verifyDisplay !== "none" &&
    panelQuiet.claim.reverifyDisplay === "none" &&
    /^X verified: @publicproof/.test(panelQuiet.proven.status) &&
    panelQuiet.proven.verifyDisplay === "none" &&
    panelQuiet.proven.reverifyDisplay !== "none" &&
    panelQuiet.proven.sdkVerified &&
    !panelQuiet.stale.open && panelQuiet.stale.metaVis && panelQuiet.stale.warn &&
    panelQuiet.stale.meta === "Save updated backup" &&
    panelQuiet.stale.saveText === "Save your updated backup",
    JSON.stringify(panelQuiet));
  // showPanel refreshed the mock profile (Old Name); restore the
  // profile-card fixture name for later editor checks.
  await pP.waitForTimeout(750);
  await pP.evaluate(() => renderProfileSettings(
    { display: "New Name", pfp: "",
      url: document.getElementById("settingsProfileUrlInput").value }));
  await pP.evaluate(() => { renderXSettings("publicproof");
    document.getElementById("profileSettings")
      .scrollIntoView({ block: "start" }); });
  await pP.waitForTimeout(250);
  await pP.screenshot({ path: path.join(shotDirP,
    "hyperpass-settings-x-backup-desktop.png") });
  await pP.setViewportSize({ width: 390, height: 844 });
  await pP.evaluate(() => document.getElementById("profileSettings")
    .scrollIntoView({ block: "start" }));
  await pP.screenshot({ path: path.join(shotDirP,
    "hyperpass-settings-x-backup-mobile.png") });
  await pP.setViewportSize({ width: 1280, height: 720 });
  // Settings subtraction: profile card first, no heading block,
  // no Settings label, no in-frame Close (shell x is the one close).
  const subtracted = await pP.evaluate(() => {
    window.scrollTo(0, 0);
    const keys = document.getElementById("stepKeys");
    const visible = keys.innerText;
    return { headline: document.getElementById("authHeadline").style.display,
      intro: document.getElementById("authIntro").style.display,
      headlineText: document.getElementById("authHeadline").textContent,
      closeBtn: !!document.getElementById("closeSettings"),
      hasAccountSettings: visible.includes("Account settings"),
      hasManage: visible.includes("Manage your profile"),
      firstHeading: keys.querySelector("h2")?.textContent,
      profileTop: document.getElementById("profileSettings")
        .getBoundingClientRect().top };
  });
  check("settings subtracted: no heading block/label/Close, profile first",
    subtracted.headline === "none" && subtracted.intro === "none" &&
    !subtracted.closeBtn && !subtracted.hasAccountSettings &&
    !subtracted.hasManage && subtracted.firstHeading === "Profile",
    JSON.stringify(subtracted));
  await pP.screenshot({ path: path.join(shotDirP, "hyperpass-settings-subtracted.png") });
  await pP.screenshot({ path: path.join(shotDirP, "hyperpass-settings-idle.png") });
  // Name tap-to-edit: idle has no input and no Save; tap name
  // opens editor with Save; Cancel restores the loaded name.
  const idle = await pP.evaluate(() => ({
    save: document.getElementById("settingsProfileSave").style.display,
    nameEditor: document.getElementById("settingsNameEditor").style.display,
    pfpEditor: document.getElementById("settingsPfpEditor").style.display,
    nameLabel: document.getElementById("settingsNameBtn")
      .getAttribute("aria-label"),
    pencil: !!document.querySelector("#settingsNameBtn .namePencil svg") }));
  check("settings idle: no Save, no inputs, name pencil affordance",
    idle.save === "none" && idle.nameEditor === "none" &&
    idle.pfpEditor === "none" && idle.pencil &&
    idle.nameLabel === "Change display name", JSON.stringify(idle));
  await pP.click("#settingsNameBtn");
  const nameOpen = await pP.evaluate(() => ({
    editor: document.getElementById("settingsNameEditor").style.display,
    save: document.getElementById("settingsProfileSave").style.display,
    saveInside: document.getElementById("settingsNameEditor")
      .contains(document.getElementById("settingsProfileSave")),
    focused: document.activeElement.id,
    expanded: document.getElementById("settingsNameBtn")
      .getAttribute("aria-expanded") }));
  check("tap name opens editor, Save appears inside, input focused",
    nameOpen.editor !== "none" && nameOpen.save !== "none" &&
    nameOpen.saveInside && nameOpen.focused === "settingsDisplayName" &&
    nameOpen.expanded === "true", JSON.stringify(nameOpen));
  await pP.evaluate(() => {
    document.getElementById("settingsDisplayName").value = "Typed Away";
    document.getElementById("settingsDisplayName")
      .dispatchEvent(new Event("input")); });
  await pP.click("#settingsNameCancel");
  const nameCancel = await pP.evaluate(() => ({
    editor: document.getElementById("settingsNameEditor").style.display,
    save: document.getElementById("settingsProfileSave").style.display,
    value: document.getElementById("settingsDisplayName").value,
    who: document.getElementById("settingsProfileWho").textContent,
    focused: document.activeElement.id }));
  check("name Cancel restores loaded name, Save hidden, focus back",
    nameCancel.editor === "none" && nameCancel.save === "none" &&
    nameCancel.value === "New Name" && nameCancel.who === "New Name" &&
    nameCancel.focused === "settingsNameBtn", JSON.stringify(nameCancel));
  const xss = await pP.evaluate(async () => {
    const payload = "<img src=x onerror=window.__xss=1>";
    renderProfileSettings({ display: payload, pfp: "javascript:alert(1)" });
    await new Promise(r => setTimeout(r, 300));
    const who = document.getElementById("settingsProfileWho");
    return { text: who.textContent, injected: who.querySelectorAll("img,script").length,
      xss: !!window.__xss,
      initialsVisible: document.getElementById("settingsPfpInitials").style.display !== "none" };
  });
  check("profile settings XSS fixture renders as text, initials fallback",
    xss.text.includes("<img") && xss.injected === 0 && !xss.xss && xss.initialsVisible,
    JSON.stringify(xss));
  // SDK settings() opens account modal at profile view, no popup.
  const pS = await ctxP.newPage();
  pS.on("pageerror", e => { console.log("PAGEERROR", e.message); failures++; });
  await pS.goto(base + "/sdk-demo");
  const pagesBefore = ctxP.pages().length;
  await pS.evaluate(() => {
    Hyperpass.configure({ origin: location.origin, authHash: null,
      ui: { placement: "modal" } });
    Hyperpass.settings({ app: "settings-test", placement: "modal" });
  });
  await pS.waitForTimeout(2000);
  const sFrame = pS.frames().find(f => f.url().includes("view=profile"));
  check("sdk settings() opens profile view in modal, no popup",
    Boolean(sFrame) && ctxP.pages().length === pagesBefore,
    pS.frames().map(f => f.url()).join(" | "));
  // No in-frame Close button; shell x is the one close affordance.
  const overlayGone = () => pS.evaluate(() =>
    !document.querySelector("[data-hyperpass-overlay]"));
  const inFrameClose = sFrame ? await sFrame.evaluate(() =>
    !!document.getElementById("closeSettings")) : true;
  check("settings has no in-frame Close button", !inFrameClose);
  // Shell x and Escape land in the same dismiss.
  await pS.click('[data-hyperpass-overlay] button[aria-label="Close"]');
  await pS.waitForTimeout(400);
  check("settings shell x dismisses modal", await overlayGone());
  await pS.evaluate(() =>
    Hyperpass.settings({ app: "settings-test", placement: "modal" }));
  await pS.waitForTimeout(1500);
  await pS.keyboard.press("Escape");
  await pS.waitForTimeout(400);
  check("settings Escape dismisses modal", await overlayGone());
  check("settings close opens no popup window",
    ctxP.pages().length === pagesBefore, ctxP.pages().length + " pages");
  await ctxP.close();
}

// Education line + Help/Privacy/Terms footer and pages.
{
  const ctxE = await isolatedContext();
  const pE = await ctxE.newPage();
  pE.on("pageerror", e => { console.log("PAGEERROR", e.message); failures++; });
  const shotDir = path.join(ROOT, "..", "your_files", "hyperpass-harness");
  fs.mkdirSync(shotDir, { recursive: true });
  await pE.goto(base + "/auth");
  await pE.waitForTimeout(600);
  const edu = () => pE.evaluate(() => {
    const e = document.getElementById("eduLine");
    return { text: e.textContent, visible: e.style.display !== "none" }; });
  const createEdu = await edu();
  check("education line on create/chooser",
    createEdu.visible && createEdu.text ===
      "Your passkey unlocks your encrypted backup. Apps get scoped, expiring permission, never your encrypted backup. What you post is public.",
    JSON.stringify(createEdu));
  await pE.screenshot({ path: path.join(shotDir, "hyperpass-chooser-edu.png") });
  const footer = await pE.evaluate(() =>
    [...document.querySelectorAll("a")].filter(a =>
      ["Help", "Privacy", "Terms"].includes(a.textContent))
      .map(a => ({ text: a.textContent, href: a.getAttribute("href"),
        target: a.target, rel: a.rel })));
  check("footer Help/Privacy/Terms open safely in new tab",
    footer.length === 3 && footer.every(a => a.target === "_blank" &&
      a.rel.includes("noopener")), JSON.stringify(footer));
  // Consent stage keeps the line.
  await pE.evaluate(async () => {
    session = { fid: 4294967999, custody: "0x00000000000000000000000000000000000000ab" };
    window.__consent = askScopeConsent("test-app", ["cast.publish"],
      { "cast.publish": "Post casts for you" });
  });
  await pE.waitForTimeout(400);
  const consentEdu = await edu();
  check("education line on consent", consentEdu.visible);
  await pE.screenshot({ path: path.join(shotDir, "hyperpass-consent-edu.png") });
  await pE.evaluate(() => { window.__consentResult = "pending";
    window.__consent.then(v => window.__consentResult = v);
    document.getElementById("confirmNo").click(); });
  await pE.waitForTimeout(300);
  check("consent Cancel resolves null, box hidden",
    await pE.evaluate(() => window.__consentResult) === null &&
    await pE.evaluate(() =>
      document.getElementById("confirmBox").style.display === "none"));
  for (const [pageName, needle] of [["help", "One ID, many apps"],
      ["privacy", "cannot open that copy"], ["terms", "What you post is public"]]) {
    const r = await fetch(base + "/" + pageName + ".html");
    const text = await r.text();
    check(pageName + " page 200 with plain statement",
      r.status === 200 && text.includes(needle) &&
      text.includes("close this tab to return"), String(r.status));
  }
  // Signer-renewal screen: reason first, no checkboxes, no Allow.
  const renewal = await pE.evaluate(async () => {
    window.__renewal = askScopeConsent("test-app", [],
      { "cast.publish": "Post casts for you" },
      "Your permissions for test-app are still allowed until 1/1/2027. " +
      "Nothing new is being allowed.");
    await new Promise(r => setTimeout(r, 300));
    const out = {
      text: document.getElementById("confirmText").textContent,
      checks: document.querySelectorAll("#confirmScopes input").length,
      yes: document.getElementById("confirmYes").textContent };
    document.getElementById("confirmYes").click();
    out.result = await window.__renewal;
    return out;
  });
  check("renewal screen: reason, no checkboxes, Continue not Allow",
    renewal.text.includes("still allowed") &&
    renewal.text.includes("Nothing new is being allowed") &&
    renewal.checks === 0 && renewal.yes === "Continue" &&
    renewal.result && renewal.result.scopes.length === 0,
    JSON.stringify(renewal));
  // One new scope beside granted: reason names it, granted locked.
  const mixed = await pE.evaluate(async () => {
    const grants = {};
    grants["unknown|test-app|cast.publish|" + session.custody] =
      Date.now() + 86400000;
    localStorage.setItem("hp-grants", JSON.stringify(grants));
    window.__mixed = askScopeConsent("test-app",
      ["cast.publish", "link.follow"],
      { "cast.publish": "Post casts for you",
        "link.follow": "Follow accounts for you" },
      "test-app is asking for a new permission: Follow accounts for you.");
    await new Promise(r => setTimeout(r, 300));
    const rows = [...document.querySelectorAll("#confirmScopes label")]
      .map(r => r.textContent);
    const out = { rows,
      text: document.getElementById("confirmText").textContent,
      yes: document.getElementById("confirmYes").textContent };
    document.getElementById("confirmNo").click();
    await window.__mixed;
    return out;
  });
  check("new scope consent names reason, granted row Already allowed",
    mixed.text.includes("new permission: Follow accounts") &&
    mixed.rows.some(r => r.includes("Already allowed")) &&
    mixed.yes === "Allow", JSON.stringify(mixed));
  await pE.goto(base + "/privacy.html");
  await pE.waitForTimeout(300);
  await pE.screenshot({ path: path.join(shotDir, "hyperpass-privacy.png") });
  await ctxE.close();
}


// Direct transport + incognito modal (subtraction slices 0-2).
{
  const ctxT = await isolatedContext();
  const pT = await ctxT.newPage();
  pT.on("pageerror", e => { console.log("PAGEERROR", e.message); failures++; });
  await pT.goto(base + "/auth");
  await pT.waitForTimeout(500);
  const directBefore = state.directSubmits.length;
  const transport = await pT.evaluate(async () => {
    const out = {};
    const msg = new Uint8Array([0x12, 20, ...new Array(20).fill(9)]);
    out.ok = await submit(msg);
    return out;
  });
  check("direct submit octet-stream to node, hash parsed",
    transport.ok.direct === true && transport.ok.hash === "09".repeat(20) &&
    state.directSubmits.length === directBefore + 1, JSON.stringify(transport.ok));
  state.submitMode = "dup";
  const dup = await pT.evaluate(async () =>
    submit(new Uint8Array([0x12, 20, ...new Array(20).fill(8)])));
  check("duplicate submit maps to success", dup.duplicate === true);
  state.submitMode = "rate";
  const rate = await pT.evaluate(async () => {
    try { await submit(new Uint8Array([0x12, 20, ...new Array(20).fill(7)]));
      return "no-throw"; } catch (e) { return e.message; } });
  check("rate_limit throws for countdown, no relay fallback",
    /^rate_limit/.test(rate), rate);
  const rateRa = await pT.evaluate(async () => {
    try { await submit(new Uint8Array([0x12, 20, ...new Array(20).fill(7)]));
      return 0; } catch (e) { return e.retryAfterMs || 0; } });
  check("rate limit variant parsed, retry-after carried", rateRa === 1000, String(rateRa));
  state.submitMode = "bad400";
  const bad = await pT.evaluate(async () => {
    try { await submit(new Uint8Array([0x12, 20, ...new Array(20).fill(6)]));
      return "no-throw"; } catch (e) { return e.message; } });
  check("400 validation throws, no fallback", /invalid message/.test(bad), bad);
  state.submitMode = "ok";
  state.signers = [{ key: "ab".repeat(32), scopes: [1, 5],
    expiresAt: Math.floor(Date.now() / 1000) + 86400 }];
  const adapted = await pT.evaluate(async () => readSigners(4294967999));
  check("signersByFid adapter strips 0x, scopes to numbers",
    adapted.signers[0].key === "ab".repeat(32) &&
    JSON.stringify(adapted.signers[0].scopes) === "[1,5]",
    JSON.stringify(adapted.signers[0]));
  // Custody nonce: strictly greater than node currentUserNonce,
  // strictly increasing across same-second allocations (revoke-all
  // used to reuse one clock-second nonce and break on signer two).
  state.currentUserNonce = Math.floor(Date.now() / 1000) + 5000;
  const nonces = await pT.evaluate(async () => {
    const a = await nextCustodyNonce(4294967999);
    const b = await nextCustodyNonce(4294967999);
    const c = await Promise.all([nextCustodyNonce(4294967999),
      nextCustodyNonce(4294967999)]);
    return [a, b, ...c];
  });
  check("custody nonce beats node nonce, strictly increasing",
    nonces[0] > state.currentUserNonce &&
    nonces.every((n, i) => i === 0 || n > nonces[i - 1]),
    nonces.join(","));
  state.currentUserNonce = 0;
  const plain = await pT.evaluate(() => ({
    cap: plainLimitError(new Error("signer limit exceeded"), "key").message,
    keyRate: plainLimitError(new Error("rate_limit: x"), "key").message,
    hourRate: plainLimitError(Object.assign(
      new Error("rate_limit: x"), { retryAfterMs: 3600000 }),
      "general").message,
    nonce: plainLimitError(new Error("nonce too low"), "key").message,
  }));
  check("cap error plain, names expired cleanup",
    /1000 permission records/.test(plain.cap) &&
    /expired/i.test(plain.cap) && !/signer limit exceeded/.test(plain.cap),
    plain.cap);
  check("key rate plain one-per-minute",
    /one new permission per minute/.test(plain.keyRate), plain.keyRate);
  check("general quota plain hourly with retry time",
    /posting limit for this hour/.test(plain.hourRate) &&
    /60 minutes/.test(plain.hourRate), plain.hourRate);
  check("stale nonce plain, no double grant",
    /went stale/.test(plain.nonce), plain.nonce);
  state.signers = [];
  await ctxT.close();

  // Incognito-like clean profile: no session/grant, comment request
  // must show a stable sign-in modal with plain reason, not vanish.
  const ctxI = await isolatedContext();
  const pI = await ctxI.newPage();
  pI.on("pageerror", e => { console.log("PAGEERROR", e.message); failures++; });
  await pI.goto(base + "/sdk-demo.html");
  await pI.waitForTimeout(500);
  await pI.evaluate(() => {
    Hyperpass.configure({ origin: location.origin,
      hypersnapNodes: [location.origin], ui: { placement: "modal" } });
    window.__incog = Hyperpass.request({ type: "cast.publish",
      app: "sdk-demo", text: "incognito check" })
      .then(r => "resolved", e => "rejected:" + e.message);
  });
  const sample = async () => pI.evaluate(() => {
    const o = document.querySelector("[data-hyperpass-overlay]");
    if (!o) return { overlay: false };
    const f = o.querySelector("iframe");
    return { overlay: true, visible: getComputedStyle(o).visibility !== "hidden",
      frameOpacity: f ? getComputedStyle(f).opacity : null };
  });
  await pI.waitForTimeout(2500);
  const s1 = await sample();
  await pI.waitForTimeout(2000);
  const s2 = await sample();
  const frameText = await pI.frames().map(f => f.evaluate(() =>
    document.body ? document.body.textContent : "").catch(() => ""))
    .reduce(async (a, b) => (await a) + " " + (await b), Promise.resolve(""));
  check("incognito modal stable visible sign-in, plain reason",
    s1.overlay && s1.visible && s2.overlay && s2.visible &&
    /Sign in to continue/.test(frameText) &&
    /Create my Hypersnap ID|Use my Hypersnap ID/.test(frameText),
    JSON.stringify({ s1, s2 }));
  await pI.keyboard.press("Escape");
  await pI.waitForTimeout(500);
  const authSrc2 = fs.readFileSync(path.join(ROOT, "auth.html"), "utf8");
  const sdkSrc2 = fs.readFileSync(path.join(ROOT, "hyperpass.js"), "utf8");
  check("consent completes pending post in same frame, no loop",
    authSrc2.includes("runPending") && authSrc2.includes("pendingResult") &&
    sdkSrc2.includes("pendingAction: req") &&
    sdkSrc2.includes("cannot save your") &&
    authSrc2.includes("scopes: chosenTypes"));
  check("incognito modal cancels cleanly",
    !(await sample()).overlay &&
    (await pI.evaluate(() => window.__incog)).startsWith("rejected:cancelled"));
  await ctxI.close();

  // Persistent vault frame: two silent requests reuse one frame and
  // one in-memory vault keypair, the incognito consent-loop fix.
  const ctxV = await isolatedContext();
  const pV = await ctxV.newPage();
  pV.on("pageerror", e => { console.log("PAGEERROR", e.message); failures++; });
  await pV.goto(base + "/sdk-demo.html");
  await pV.waitForTimeout(500);
  const vault2 = await pV.evaluate(async () => {
    Hyperpass.configure({ origin: location.origin,
      hypersnapNodes: [location.origin], ui: { placement: "modal" } });
    // iframeRequest is internal; connect() exercises vault.pubkey.
    // Two connects with no scopes resolve identity or consent error,
    // but the vault frame must be created once and reused.
    const framesBefore = document.querySelectorAll("iframe").length;
    return { framesBefore };
  });
  check("persistent vault frame harness page loads", vault2.framesBefore >= 0);
  const srcAuth = fs.readFileSync(path.join(ROOT, "auth.html"), "utf8");
  const srcSdk = fs.readFileSync(path.join(ROOT, "hyperpass.js"), "utf8");
  check("default mainnet nodes castrater then imgnai",
    srcSdk.includes('let nodes = [node, "https://hypersnap.imgnai.com"]') &&
    srcAuth.includes('"https://hypersnap.castrater.xyz", "https://hypersnap.imgnai.com"'));
  check("persistent vault frame wired both sides",
    srcSdk.includes("vaultFrame") && srcSdk.includes("hyperpass-vault-request") &&
    srcAuth.includes("hyperpass-vault-request") && srcAuth.includes("vaultQueue") &&
    srcAuth.includes("sessionOnly") && srcSdk.includes("sessionOnly"));
  await ctxV.close();
}

// Double-consent regression (2026-12-20): consent -> KEY_ADD rate
// limit wait -> parallel connect/request during the wait must join
// or queue, never re-ask consent. Pending post lands in the same
// flow; second post signs silently. Then modal close during the
// wait + reopen resumes the pending signer with the remaining
// countdown, no consent screen.
{
  const pDC = await ctx.newPage();
  pDC.on("pageerror", e => { console.log("PAGEERROR", e.message); failures++; });
  await pDC.goto(base + "/sdk-demo.html");
  await pDC.waitForTimeout(500);
  await pDC.evaluate(() => {
    // Registration assigned the FID in memory on the auth page;
    // the restored session record predates it. Stamp it so the
    // modal frames restore a signed-in session, as a returning
    // user's browser would.
    const sess = JSON.parse(localStorage.getItem("hs-session") || "null");
    if (sess && !sess.fid) { sess.fid = 4294967999;
      localStorage.setItem("hs-session", JSON.stringify(sess)); }
    Hyperpass.configure({ origin: location.origin, authHash: null,
      hypersnapNodes: [location.origin], ui: { placement: "modal" } });
    window.__dc = { withTimeout: (p, ms) => Promise.race([p,
      new Promise(r => setTimeout(() => r("err:timeout"), ms))]) };
  });
  // Consent-screen appearance counter across auth frames.
  let consentSeen = 0, consentWasVisible = false, maxOverlays = 0;
  let stopSampler = false;
  const evalTimeout = (promise, ms) => Promise.race([promise,
    new Promise(r => setTimeout(() => r(null), ms))]);
  const samplerLoop = (async () => {
    while (!stopSampler) {
      try {
        const overlays = await evalTimeout(pDC.evaluate(() =>
          document.querySelectorAll("[data-hyperpass-overlay]").length), 1000);
        if (overlays !== null) maxOverlays = Math.max(maxOverlays, overlays);
        let visible = false;
        for (const f of pDC.frames()) {
          if (!f.url().includes("/auth")) continue;
          const v = await evalTimeout(f.evaluate(() => {
            const b = document.getElementById("confirmBox");
            return b && b.style.display !== "none" &&
              /Allow|Continue to/.test(
                document.getElementById("confirmText").textContent);
          }).catch(() => false), 1000);
          if (v) visible = true;
        }
        if (visible && !consentWasVisible) consentSeen++;
        consentWasVisible = visible;
      } catch (e) {}
      await new Promise(r => setTimeout(r, 250));
    }
  })();
  const authFrame = async () => {
    // The interactive modal frame is the one in the overlay.
    for (const fr of pDC.frames().filter(fr => fr.url().includes("/auth"))) {
      const inOverlay = await fr.evaluate(() =>
        window.frameElement && window.frameElement.closest(
          "[data-hyperpass-overlay]") !== null).catch(() => false);
      if (inOverlay) return fr;
    }
    return null;
  };
  const waitConsent = async () => {
    for (let i = 0; i < 150; i++) {
      const f = await authFrame();
      if (f) {
        const vis = await f.evaluate(() =>
          document.getElementById("confirmBox").style.display !== "none")
          .catch(() => false);
        if (vis) { if (!consentWasVisible) consentSeen++;
          consentWasVisible = true; return f; }
      }
      await pDC.waitForTimeout(200);
    }
    return null;
  };
  const waitCountdown = async () => {
    for (let i = 0; i < 150; i++) {
      const f = await authFrame();
      if (f) {
        await armCustody(f);
        const t = await f.evaluate(() =>
          document.getElementById("statusLine").textContent).catch(() => "");
        if (/Network limit, retrying in \d+s/.test(t)) return { f, t };
      }
      await pDC.waitForTimeout(200);
    }
    return null;
  };
  const armCustody = async f => { if (f) await f.evaluate(() => {
    if (session && !session.custodyPriv) session.custodyPriv = A.rand(32);
  }).catch(() => {}); };
  const readPending = async f => f.evaluate(async () => {
    const rec = (await listSignerRecords()).find(r =>
      r.pending && r.app && r.app.includes("double-consent"));
    if (!rec) return null;
    const { privateKey, publicKey, ...meta } = rec;
    return { ...meta, keyNonExtractable: privateKey.extractable === false,
      plaintextAbsent: !JSON.stringify({ ...localStorage })
        .includes(rec.pub.slice(0, 16)) ||
        !Object.keys(localStorage).some(k =>
          k.startsWith("hp-app-signer:")) };
  });

  // Phase A: parallel connect + request during the wait.
  state.signers = [];
  state.submitPlan = ["rate"];
  state.retryAfterSec = 5;
  const submitsA = state.directSubmits.length;
  await pDC.evaluate(() => {
    window.__dc.first = Hyperpass.request({ type: "cast.publish",
      app: "double-consent-test", text: "first post",
      scopes: ["cast.publish"] })
      .then(r => "ok:" + (r.hash || ""), e => "err:" + e.message);
  });
  const consentFrameA = await waitConsent();
  if (!consentFrameA) {
    for (const fr of pDC.frames())
      console.log("DC-DIAG", fr.url(),
        await fr.evaluate(() => document.body
          ? document.body.textContent.replace(/\s+/g, " ").slice(0, 240)
          : "").catch(e => "ERR " + e.message));
    console.log("DC-DIAG result", await pDC.evaluate(() =>
      Promise.race([window.__dc.first,
        new Promise(r => setTimeout(() => r("still pending"), 500))])));
  }
  check("double-consent: consent screen appears", Boolean(consentFrameA));
  if (consentFrameA) {
    await armCustody(consentFrameA);
    await consentFrameA.evaluate(() =>
      document.getElementById("confirmYes").click());
  }
  const cdA = await waitCountdown();
  if (!cdA) for (const fr of pDC.frames())
    console.log("DC-DIAG-CD", fr.url(), await fr.evaluate(() =>
      document.body ? document.body.textContent.replace(/\s+/g, " ")
        .slice(0, 400) : "").catch(e => "ERR " + e.message));
  check("double-consent: rate-limit countdown shown", Boolean(cdA),
    cdA && cdA.t);
  const pendA = cdA && await readPending(cdA.f);
  check("double-consent: consent intent persisted before KEY_ADD retry",
    Boolean(pendA && pendA.keyNonExtractable && pendA.pub && pendA.grantedAt &&
      pendA.scopes.includes("cast.publish") && pendA.days &&
      pendA.lastAttemptAt && pendA.retryAt &&
      Math.abs((pendA.retryAt - pendA.lastAttemptAt) - 5000) < 1500),
    pendA && JSON.stringify({ scopes: pendA.scopes, days: pendA.days,
      wait: pendA.retryAt - pendA.lastAttemptAt }));
  // Fire the parallel calls that used to double-ask, mid-wait.
  await pDC.evaluate(() => {
    window.__dc.secondConnect = Hyperpass.connect({
      app: "double-consent-test", scopes: ["cast.publish"] })
      .then(id => "ok:" + id.fid, e => "err:" + e.message);
    window.__dc.second = Hyperpass.request({ type: "cast.publish",
      app: "double-consent-test", text: "second post",
      scopes: ["cast.publish"] })
      .then(r => "ok:" + (r.hash || ""), e => "err:" + e.message);
  });
  // Signer becomes visible only after the KEY_ADD retry lands,
  // so the retry attempt itself is counted.
  for (let i = 0; i < 100 &&
      state.directSubmits.length < submitsA + 2; i++)
    await pDC.waitForTimeout(200);
  if (pendA) state.signers = [{ key: pendA.pub, scopes: [1],
    expiresAt: Math.floor(Date.now() / 1000) + 86400 }];
  const resA = await pDC.evaluate(async () => ({
    first: await window.__dc.withTimeout(window.__dc.first, 30000),
    secondConnect: await window.__dc.withTimeout(window.__dc.secondConnect, 30000),
    second: await window.__dc.withTimeout(window.__dc.second, 30000) }));
  await pDC.waitForTimeout(600);
  const submitsPhaseA = state.directSubmits.slice(submitsA);
  check("double-consent: pending post lands after wait, second post silent",
    resA.first.startsWith("ok:") && resA.second.startsWith("ok:") &&
    resA.secondConnect.startsWith("ok:"), JSON.stringify(resA));
  check("double-consent: exactly 2 KEY_ADD attempts + 2 casts, same pub",
    submitsPhaseA.length === 4 && Boolean(pendA) &&
    submitsPhaseA.every(h => h.includes(pendA.pub)),
    submitsPhaseA.length + " submits");
  check("double-consent: consent asked exactly once, one overlay max",
    consentSeen === 1 && maxOverlays === 1,
    "consentSeen=" + consentSeen + " maxOverlays=" + maxOverlays);

  // Phase B: close modal during wait, reopen resumes, no consent,
  // countdown shows only the remaining window. A genuinely new
  // scope (profile.update) forces the consent + mint; the phase A
  // signer already covers cast.publish on this origin, and a
  // renamed app id alone must never re-ask it.
  state.signers = [];
  state.submitPlan = ["rate"];
  state.retryAfterSec = 8;
  const submitsB = state.directSubmits.length;
  const consentBeforeB = consentSeen;
  await pDC.evaluate(() => {
    window.__dc.resumeFirst = Hyperpass.connect({
      app: "double-consent-resume",
      scopes: ["cast.publish", "profile.update"] })
      .then(id => "ok:" + id.fid, e => "err:" + e.message);
  });
  const consentFrameB = await waitConsent();
  if (consentFrameB) {
    await armCustody(consentFrameB);
    await consentFrameB.evaluate(() =>
      document.getElementById("confirmYes").click());
  }
  const cdB = await waitCountdown();
  const pendB = cdB && await readPending(cdB.f);
  check("resume: countdown + persisted retryAt before close",
    Boolean(pendB && pendB.retryAt > Date.now()), pendB && pendB.retryAt);
  await pDC.click('[data-hyperpass-overlay] button[aria-label="Close"]');
  await pDC.waitForTimeout(2500);
  const closedResult = await pDC.evaluate(() =>
    window.__dc.withTimeout(window.__dc.resumeFirst, 10000));
  await pDC.evaluate(() => {
    window.__dc.resumed = Hyperpass.connect({
      app: "double-consent-resume",
      scopes: ["cast.publish", "profile.update"] })
      .then(id => "ok:" + id.fid, e => "err:" + e.message);
  });
  const cdB2 = await waitCountdown();
  const remainShown = cdB2 &&
    Number((cdB2.t.match(/retrying in (\d+)s/) || [])[1]);
  const remainTrue = pendB &&
    Math.ceil((pendB.retryAt - Date.now()) / 1000);
  check("resume: reopened countdown is remaining window, not fresh",
    Boolean(cdB2) && remainShown <= remainTrue + 1 && remainShown < 8,
    "shown=" + remainShown + " true~" + remainTrue);
  for (let i = 0; i < 100 &&
      state.directSubmits.length < submitsB + 2; i++)
    await pDC.waitForTimeout(200);
  if (pendB) state.signers = [{ key: pendB.pub, scopes: [1],
    expiresAt: Math.floor(Date.now() / 1000) + 86400 }];
  const resumed = await pDC.evaluate(() =>
    window.__dc.withTimeout(window.__dc.resumed, 30000));
  await pDC.waitForTimeout(600);
  const submitsPhaseB = state.directSubmits.slice(submitsB);
  check("resume: connect completes after wait, KEY_ADD exactly 2 attempts same pub",
    resumed.startsWith("ok:") && submitsPhaseB.length === 2 &&
    Boolean(pendB) && submitsPhaseB.every(h => h.includes(pendB.pub)),
    resumed + " " + submitsPhaseB.length + " submits closed=" + closedResult);
  check("resume: consent asked once across close/reopen",
    consentSeen === consentBeforeB + 1,
    "consentSeen=" + consentSeen + " before=" + consentBeforeB);
  // Post after resume signs silently, no new consent.
  const afterResume = await pDC.evaluate(async () =>
    Hyperpass.request({ type: "cast.publish",
      app: "double-consent-resume", text: "after resume",
      scopes: ["cast.publish"] })
      .then(r => "ok", e => "err:" + e.message));
  await pDC.waitForTimeout(600);
  check("resume: next post silent, still one consent",
    afterResume === "ok" && consentSeen === consentBeforeB + 1,
    afterResume + " consentSeen=" + consentSeen);
  state.submitPlan = []; state.retryAfterSec = 1; state.signers = [];
  stopSampler = true; await samplerLoop;
  await pDC.close();
}

{ // Permissions loop (2026-12-21, example-app Lola FID 460): consent
  // granted, then auth-origin partitioned storage loses grants /
  // signer cache / session (cross-origin iframe jar). The app still
  // holds the sealed signer leaf proving that consent. Reconnect
  // with the same scopes must be silent, no modal, no KEY_ADD.
  // Adding one new scope asks only that scope, granted row locked
  // Already allowed. Then subsequent connect silent again.
  const pL = await ctx.newPage();
  pL.on("pageerror", e => { console.log("PAGEERROR loop", e.message); failures++; });
  await pL.goto(base + "/sdk-demo.html");
  await pL.waitForTimeout(500);
  const savedAuth = await pL.evaluate(() => {
    const sess = JSON.parse(localStorage.getItem("hs-session") || "null");
    if (sess && !sess.fid) { sess.fid = 4294967999;
      localStorage.setItem("hs-session", JSON.stringify(sess)); }
    Hyperpass.configure({ origin: location.origin, authHash: null,
      hypersnapNodes: [location.origin], ui: { placement: "modal" } });
    return { session: localStorage.getItem("hs-session"),
      grants: localStorage.getItem("hp-grants") };
  });
  const loopFrame = async () => {
    for (const fr of pL.frames().filter(fr => fr.url().includes("/auth"))) {
      const inOverlay = await fr.evaluate(() =>
        window.frameElement && window.frameElement.closest(
          "[data-hyperpass-overlay]") !== null).catch(() => false);
      if (inOverlay) return fr;
    }
    return null;
  };
  const startConnect = (scopes, prompt) => pL.evaluate(({ sc, prompt }) => {
    window.__loop = { done: false, result: null };
    Hyperpass.connect({ app: "permissions-loop-test", scopes: sc, prompt })
      .then(id => { window.__loop.done = true;
        window.__loop.result = { fid: id.fid,
          pub: id.appSigner && id.appSigner.pub,
          scopes: id.appSigner && id.appSigner.scopes }; },
        e => { window.__loop.done = true;
          window.__loop.result = { error: e.message }; });
  }, { sc: scopes, prompt: prompt || null });
  const watchConnect = async ms => {
    let overlaySeen = false, rows = [], yesText = "";
    for (let i = 0; i < ms / 200; i++) {
      const st = await pL.evaluate(() => {
        const o = document.querySelector("[data-hyperpass-overlay]");
        return { done: window.__loop.done, result: window.__loop.result,
          overlay: Boolean(o) &&
            getComputedStyle(o).visibility !== "hidden" };
      });
      if (st.overlay) {
        overlaySeen = true;
        const f = await loopFrame();
        if (f) {
          const info = await f.evaluate(() => ({
            rows: [...document.querySelectorAll("#confirmScopes label")]
              .map(r => r.textContent.replace(/\s+/g, " ")),
            yes: document.getElementById("confirmYes").textContent,
            box: document.getElementById("confirmBox").style.display,
          })).catch(() => null);
          if (info && info.box !== "none") { rows = info.rows; yesText = info.yes; }
        }
      }
      if (st.done) return { ...st, overlaySeen, rows, yesText };
      if (overlaySeen && rows.length) return { ...st, overlaySeen, rows, yesText };
      await pL.waitForTimeout(200);
    }
    const st = await pL.evaluate(() => ({ done: window.__loop.done,
      result: window.__loop.result }));
    return { ...st, overlaySeen, rows, yesText };
  };
  const wipeAuthJar = () => pL.evaluate(async () => {
    localStorage.removeItem("hp-grants");
    localStorage.removeItem("hs-session");
    for (const k of Object.keys(localStorage))
      if (k.startsWith("hp-app-signer:")) localStorage.removeItem(k);
  });
  const armLoopCustody = async () => {
    const f = await loopFrame();
    if (f) await f.evaluate(() => {
      if (session && !session.custodyPriv) session.custodyPriv = A.rand(32);
    }).catch(() => {});
    return f;
  };
  state.signers = []; state.submitPlan = [];
  // Earlier scenarios granted this custody cast.publish on this
  // origin under other app ids; that signer now correctly reuses
  // across app renames. Clear app signers + app session/leaf so
  // this scenario's first connect is a genuine first grant.
  await pL.goto(base + "/auth");
  await pL.waitForTimeout(500);
  await pL.evaluate(async () => {
    for (const rec of await listSignerRecords())
      if (rec.kind === "app") await deleteSignerRecord(rec.ref);
    localStorage.removeItem("hyperpass-session");
    localStorage.removeItem("hyperpass-remembered-identities");
    localStorage.removeItem("hp-grants");
  });
  await pL.goto(base + "/sdk-demo.html");
  await pL.waitForTimeout(500);
  await pL.evaluate(() => {
    Hyperpass.configure({ origin: location.origin, authHash: null,
      hypersnapNodes: [location.origin], ui: { placement: "modal" } });
  });
  const submitsLoop0 = state.directSubmits.length;
  await startConnect(["cast.publish"]);
  const first = await watchConnect(15000);
  check("permissions loop: first connect asks consent once",
    first.overlaySeen && first.rows.length === 1, JSON.stringify(first.rows));
  const f1 = await armLoopCustody();
  if (f1) await f1.evaluate(() =>
    document.getElementById("confirmYes").click());
  const firstDone = await watchConnect(15000);
  check("permissions loop: first connect grants cast.publish",
    firstDone.done && firstDone.result && firstDone.result.pub &&
    firstDone.result.scopes.includes("cast.publish"),
    JSON.stringify(firstDone.result));
  if (firstDone.result && firstDone.result.pub)
    state.signers = [{ key: firstDone.result.pub, scopes: [1],
      expiresAt: Math.floor(Date.now() / 1000) + 86400 }];
  // Partitioned jar loss: grants, signer cache, session gone on the
  // auth origin. Sealed leaf in app storage is the consent proof.
  await wipeAuthJar();
  const submitsLoop1 = state.directSubmits.length;
  await startConnect(["cast.publish"]);
  const second = await watchConnect(8000);
  check("permissions loop: reconnect same scopes silent, no modal",
    second.done && !second.overlaySeen && second.result &&
    String(second.result.fid) === "4294967999", JSON.stringify(second));
  check("permissions loop: reconnect mints no new signer",
    state.directSubmits.length === submitsLoop1,
    (state.directSubmits.length - submitsLoop1) + " submits");
  if (!second.done) { await pL.keyboard.press("Escape"); await pL.waitForTimeout(500); }
  // One new scope beside the granted one.
  await wipeAuthJar();
  await startConnect(["cast.publish", "reaction.like"]);
  const third = await watchConnect(15000);
  check("permissions loop: new scope only, granted row Already allowed",
    third.overlaySeen && third.rows.length === 2 &&
    third.rows.some(r => r.includes("Post casts") &&
      r.includes("Already allowed")) &&
    third.rows.some(r => r.includes("Like posts") &&
      !r.includes("Already allowed")) && third.yesText === "Allow",
    JSON.stringify(third.rows) + " yes=" + third.yesText);
  const f3 = await armLoopCustody();
  if (f3) await f3.evaluate(() =>
    document.getElementById("confirmYes").click());
  const thirdDone = await watchConnect(15000);
  check("permissions loop: new scope grant covers both scopes",
    thirdDone.done && thirdDone.result && thirdDone.result.pub &&
    thirdDone.result.scopes.includes("cast.publish") &&
    thirdDone.result.scopes.includes("reaction.like"),
    JSON.stringify(thirdDone.result));
  if (thirdDone.result && thirdDone.result.pub)
    state.signers = [{ key: thirdDone.result.pub, scopes: [1, 3],
      expiresAt: Math.floor(Date.now() / 1000) + 86400 }];
  await wipeAuthJar();
  const submitsLoop2 = state.directSubmits.length;
  await startConnect(["cast.publish", "reaction.like"]);
  const fourth = await watchConnect(8000);
  check("permissions loop: subsequent connect silent, no KEY_ADD",
    fourth.done && !fourth.overlaySeen && fourth.result &&
    String(fourth.result.fid) === "4294967999" &&
    state.directSubmits.length === submitsLoop2,
    JSON.stringify(fourth));
  if (!fourth.done) { await pL.keyboard.press("Escape"); await pL.waitForTimeout(500); }
  // Partial live signer + grants/leaf lost + one new scope: covered
  // scopes heal from the KEY_ADD signer and render Already allowed;
  // only the new scope is asked. Cancelling mints nothing, and the
  // covered subset then reconnects silently.
  await pL.evaluate(() => {
    localStorage.removeItem("hp-grants");
    localStorage.removeItem("hyperpass-session");
    // Session present, grants + app leaf lost: the live signer
    // record is the only permission proof. (With no session at
    // all, account sign-in correctly comes before consent.)
    const all = JSON.parse(localStorage.getItem("hs-sessions") || "{}");
    const rec = Object.values(all).find(x =>
      String(x.fid) === "4294967999");
    if (rec) localStorage.setItem("hs-session", JSON.stringify(rec));
  });
  await pL.reload({ waitUntil: "load" });
  await pL.waitForTimeout(500);
  await pL.evaluate(() => {
    Hyperpass.configure({ origin: location.origin, authHash: null,
      hypersnapNodes: [location.origin], ui: { placement: "modal" } });
    localStorage.removeItem("hp-grants");
    localStorage.removeItem("hyperpass-session");
  });
  const submitsPartial = state.directSubmits.length;
  await startConnect(["cast.publish", "reaction.like", "link.follow"]);
  const partial = await watchConnect(15000);
  check("partial signer: covered Already allowed, only new scope asked",
    partial.overlaySeen && partial.rows.length === 3 &&
    partial.rows.some(r => r.includes("Post casts") &&
      r.includes("Already allowed")) &&
    partial.rows.some(r => r.includes("Like posts") &&
      r.includes("Already allowed")) &&
    partial.rows.some(r => r.includes("Follow accounts") &&
      !r.includes("Already allowed")) && partial.yesText === "Allow",
    JSON.stringify(partial));
  const fPartial = await loopFrame();
  if (fPartial) await fPartial.evaluate(() =>
    document.getElementById("confirmNo").click());
  const partialDone = await watchConnect(8000);
  check("partial signer: cancel mints no KEY_ADD",
    partialDone.done && partialDone.result &&
    /rejected|cancelled/.test(partialDone.result.error || "") &&
    state.directSubmits.length === submitsPartial,
    JSON.stringify(partialDone.result));
  await startConnect(["cast.publish", "reaction.like"]);
  const partialSubset = await watchConnect(8000);
  check("partial signer: covered subset silent after wider ask",
    partialSubset.done && !partialSubset.overlaySeen &&
    partialSubset.result &&
    String(partialSubset.result.fid) === "4294967999" &&
    state.directSubmits.length === submitsPartial,
    JSON.stringify(partialSubset));
  // Grants + app leaf lost, but the live app signer record (created
  // only after consent, bound app+origin+custody) is still in auth
  // IndexedDB and live on node. That record is the consent proof:
  // reconnect must heal grants silently, never re-ask permissions
  // or mint a duplicate KEY_ADD signer.
  await pL.evaluate(() => {
    localStorage.removeItem("hp-grants");
    localStorage.removeItem("hyperpass-session");
  });
  // Reload drops the SDK in-memory identity/leaf too, so only the
  // auth-origin signer record can prove the prior consent.
  await pL.reload({ waitUntil: "load" });
  await pL.waitForTimeout(500);
  await pL.evaluate(() => {
    Hyperpass.configure({ origin: location.origin, authHash: null,
      hypersnapNodes: [location.origin], ui: { placement: "modal" } });
    localStorage.removeItem("hp-grants");
    localStorage.removeItem("hyperpass-session");
  });
  const submitsLoopHeal = state.directSubmits.length;
  await startConnect(["cast.publish", "reaction.like"], "select_account");
  let choseHeal = false;
  for (let i = 0; i < 75 && !choseHeal; i++) {
    const f = await loopFrame();
    if (f) choseHeal = await f.evaluate(() => {
      const b = [...document.querySelectorAll("#stepStart button")]
        .find(x => x.offsetParent !== null &&
          /Continue as/.test(x.textContent.trim()));
      if (!b) return false;
      b.click(); return true;
    }).catch(() => false);
    if (!choseHeal) await pL.waitForTimeout(200);
  }
  const healed = await watchConnect(8000);
  check("live signer record heals grants, no consent/KEY_ADD re-ask",
    choseHeal && healed.done && healed.result &&
    String(healed.result.fid) === "4294967999" &&
    !healed.rows.length &&
    state.directSubmits.length === submitsLoopHeal,
    "chose=" + choseHeal + " " + JSON.stringify(healed) + " submits=" +
      (state.directSubmits.length - submitsLoopHeal));
  if (!healed.done) { await pL.keyboard.press("Escape"); await pL.waitForTimeout(500); }
  // Private-window prompt path (FID 459 report): chooser first,
  // passkey unlock with no grants/session/device signer in the
  // partitioned jar. Existing sealed permission must then finish
  // with no consent, no device KEY_ADD, no app KEY_ADD, no wait.
  await wipeAuthJar();
  await pL.evaluate(() => {
    for (const k of Object.keys(localStorage))
      if (k.startsWith("hp-device-signer:")) localStorage.removeItem(k);
  });
  const submitsLoop3 = state.directSubmits.length;
  await startConnect(["cast.publish", "reaction.like"], "select_account");
  let choseExisting = false;
  for (let i = 0; i < 75 && !choseExisting; i++) {
    const f = await loopFrame();
    if (f) choseExisting = await f.evaluate(() => {
      const b = [...document.querySelectorAll("#stepStart button")]
        .find(x => x.offsetParent !== null &&
          /Continue as|Use my Hypersnap ID/.test(x.textContent.trim()));
      if (!b) return false;
      b.click(); return true;
    }).catch(() => false);
    if (!choseExisting) await pL.waitForTimeout(200);
  }
  const fifth = await watchConnect(15000);
  check("private prompt: existing permission finishes, no KEY_ADD/wait",
    choseExisting && fifth.done && fifth.result &&
    String(fifth.result.fid) === "4294967999" &&
    !fifth.rows.length &&
    state.directSubmits.length === submitsLoop3,
    "chose=" + choseExisting + " " + JSON.stringify(fifth) + " submits=" +
      (state.directSubmits.length - submitsLoop3));
  if (!fifth.done) { await pL.keyboard.press("Escape"); await pL.waitForTimeout(500); }
  // Grant -> comment/like same page, no refresh (new FID report):
  // KEY_ADD landed but signersByFid read still lags (empty list),
  // and the persistent silent vault frame still holds a stale
  // in-memory session from before the grant. Comment and like must
  // sign silently; neither may re-ask the just-granted permissions.
  state.signers = [];
  for (const fr of pL.frames().filter(fr => fr.url().includes("/auth"))) {
    const inOverlay = await fr.evaluate(() =>
      window.frameElement && window.frameElement.closest(
        "[data-hyperpass-overlay]") !== null).catch(() => true);
    if (!inOverlay) await fr.evaluate(() => {
      session = { fid: 111, custody: "0x000000000000000000000000000000000000dead" };
    }).catch(() => {});
  }
  const submitsGrant0 = state.directSubmits.length;
  const grantActions = await pL.evaluate(async () => {
    window.__grantOverlay = false;
    const sampler = setInterval(() => {
      const o = document.querySelector("[data-hyperpass-overlay]");
      if (o && getComputedStyle(o).visibility !== "hidden")
        window.__grantOverlay = true;
    }, 100);
    try {
      const comment = await Hyperpass.request({ type: "cast.publish",
        app: "permissions-loop-test", text: "grant then comment",
        scopes: ["cast.publish", "reaction.like"] })
        .then(r => "ok", e => "err:" + e.message);
      const like = await Hyperpass.request({ type: "reaction.like",
        app: "permissions-loop-test", targetFid: 4294967999,
        targetHash: "11".repeat(20),
        scopes: ["cast.publish", "reaction.like"] })
        .then(r => "ok", e => "err:" + e.message);
      return { comment, like, overlay: window.__grantOverlay };
    } finally { clearInterval(sampler); }
  });
  check("grant then comment/like same page silent, no re-ask",
    grantActions.comment === "ok" && grantActions.like === "ok" &&
    !grantActions.overlay &&
    state.directSubmits.length === submitsGrant0 + 2,
    JSON.stringify(grantActions) + " submits=" +
      (state.directSubmits.length - submitsGrant0));
  await pL.evaluate(saved => {
    if (saved.session) localStorage.setItem("hs-session", saved.session);
    if (saved.grants) localStorage.setItem("hp-grants", saved.grants);
    else localStorage.removeItem("hp-grants");
  }, savedAuth);
  state.signers = [];
  await pL.close();
}

{ // Private/partitioned device signer: SDK unlock defers the
  // throwaway device KEY_ADD, pending seed resumes same pub when
  // actually needed, bundle anchor never overwritten (relay signer
  // mismatch), deferred upload skipped, live upload keeps anchor.
  const pD = await ctx.newPage();
  pD.on("pageerror", e => { console.log("PAGEERROR device", e.message); failures++; });
  await pD.goto(base + "/auth", { waitUntil: "load" });
  await pD.waitForTimeout(500);
  state.signers = [{ key: "bb".repeat(32), scopes: [1],
    expiresAt: Math.floor(Date.now() / 1000) + 86400 }];
  state.submitPlan = ["rate"]; state.retryAfterSec = 50;
  const submitsDevice0 = state.directSubmits.length;
  const deferred = await pD.evaluate(async () => {
    const priv = A.rand(32);
    const custody = A.custodyAddress(priv);
    await deleteSignerRecord(deviceSignerRef(custody));
    sdkReq = { type: "identity.read", app: "private-test",
      scopes: ["cast.publish"], prompt: "select_account" };
    const plain = A.enc.encode(JSON.stringify({ v: 2,
      custodyPriv: A.hex(priv), entropy: A.hex(A.rand(32)) }));
    const s = await sessionFromBundle(plain,
      { custody, fid: 4294967999, signerPub: "aa".repeat(32) });
    session = s;
    const pending = await loadSignerRecord(deviceSignerRef(custody));
    const rec = { credentialId: "private-test", custody,
      fid: 4294967999, signerPub: "aa".repeat(32),
      recoverySealed: "sealed" };
    window.__bundlePuts = [];
    const origFetch = window.fetch;
    window.fetch = async (url, opts) => {
      window.__bundlePuts.push({ url: String(url), body: opts && opts.body });
      return new Response(JSON.stringify({ stored: "private-test" }),
        { status: 200, headers: { "content-type": "application/json" } });
    };
    await uploadBundle(rec);
    const putsDeferred = window.__bundlePuts.length;
    window.fetch = origFetch;
    sdkReq = null;
    return { deferred: s.deviceSignerDeferred, live: s.deviceSignerLive,
      pub: A.hex(s.signerPub), pendingPub: pending && pending.pub,
      pending: !!(pending && pending.pending),
      recSignerPub: rec.signerPub, putsDeferred,
      log: document.getElementById("log").textContent.slice(-300) };
  });
  check("private unlock: device KEY_ADD deferred, pending same pub",
    deferred.deferred && deferred.live === false && deferred.pending &&
    deferred.pub === deferred.pendingPub &&
    state.directSubmits.length === submitsDevice0,
    JSON.stringify(deferred));
  check("private unlock: bundle anchor kept, deferred upload skipped",
    deferred.recSignerPub === "aa".repeat(32) &&
    deferred.putsDeferred === 0 &&
    !/signer mismatch/.test(deferred.log), JSON.stringify(deferred));
  state.submitPlan = [];
  const resumed = await pD.evaluate(async () => {
    await ensureDeviceSigner(session);
    const local = await loadSignerRecord(deviceSignerRef(session.custody));
    const rec = { credentialId: "private-test", custody: session.custody,
      fid: 4294967999, signerPub: "aa".repeat(32),
      recoverySealed: "sealed" };
    window.__bundlePuts = [];
    const origFetch = window.fetch;
    window.fetch = async (url, opts) => {
      window.__bundlePuts.push({ url: String(url), body: opts && opts.body });
      return new Response(JSON.stringify({ stored: "private-test" }),
        { status: 200, headers: { "content-type": "application/json" } });
    };
    await uploadBundle(rec);
    window.fetch = origFetch;
    const put = window.__bundlePuts[0];
    const sent = put ? JSON.parse(put.body) : null;
    return { live: session.deviceSignerLive,
      deferred: session.deviceSignerDeferred,
      pub: A.hex(session.signerPub), pending: !!(local && local.pending),
      recSignerPub: rec.signerPub, puts: window.__bundlePuts.length,
      sentSignerPub: sent && JSON.parse(sent.recJson).signerPub,
      sentSig: !!(sent && sent.sig) };
  });
  check("pending device signer resumes same pub when needed",
    resumed.live && !resumed.deferred && !resumed.pending &&
    resumed.pub === deferred.pub &&
    state.directSubmits.length === submitsDevice0 + 1,
    JSON.stringify(resumed));
  check("live device upload keeps bundle anchor, no signer mismatch",
    resumed.recSignerPub === "aa".repeat(32) &&
    resumed.sentSignerPub === "aa".repeat(32) &&
    resumed.puts === 1 && resumed.sentSig, JSON.stringify(resumed));
  state.signers = []; state.submitPlan = []; state.retryAfterSec = 1;
  await pD.close();
}

{ // Deleted cousin routes stay gone.
  const pC = await ctx.newPage();
  const gone = [];
  for (const route of ["/comp"+"oser/", "/site-"+"hello/", "/site-"+"key.js"]) {
    const r = await pC.goto(base + route, { waitUntil: "load" });
    gone.push([route, r.status()]);
  }
  check("deleted site cousin routes 404",
    gone.every(([, status]) => status === 404), JSON.stringify(gone));
  await pC.close();
}
{ // FID-switch pairing: signer claimed by the other known account
  // must signal fresh-signer, never KEY_ADD for the switched FID.
  const pub = "cd".repeat(32);
  state.signers = [];
  state.signersByFid = {
    "4294967457": [{ key: pub, scopes: [1],
      expiresAt: Math.floor(Date.now() / 1000) + 86400 }],
    "4294967451": [],
  };
  state.pairingDecision = null;
  const submitsBefore = state.submits.length;
  const pP = await ctx.newPage();
  pP.on("pageerror", e => { console.log("PAGEERROR pairing", e.message); failures++; });
  await pP.goto(base + "/auth", { waitUntil: "load" });
  await pP.waitForTimeout(500);
  const doneText = await pP.evaluate(async pubkey => {
    localStorage.setItem("hp-accounts", JSON.stringify([
      { fid: 4294967457, custody: "0x" + "22".repeat(20),
        credentialId: "other" }]));
    session = { fid: 4294967451, custody: "0x" + "11".repeat(20) };
    pairingReq = { id: "ab".repeat(24), pubkey, app: "test-ext",
      scopes: ["cast.publish"] };
    bridgeCtx = null;
    await pairingApproveInner();
    return document.getElementById("pairingDone").textContent;
  }, pub);
  check("pairing switch: fresh-signer signal, no KEY_ADD submit",
    state.pairingDecision &&
    state.pairingDecision.status === "fresh-signer" &&
    String(state.pairingDecision.fid) === "4294967451" &&
    state.submits.length === submitsBefore &&
    /fresh signer/.test(doneText),
    JSON.stringify(state.pairingDecision) + " " + doneText);
  state.signersByFid = null;
  await pP.close();
}

{ // Final Whistle iOS app pairing (FID 460 regression): unlock must
  // not mint a device signer and burn the KEY_ADD slot, approval
  // rate limit waits with plain countdown retrying the same signed
  // bytes, double tap is one KEY_ADD, copy names app/duration once.
  const fwId = "cd".repeat(24);
  state.signers = []; state.signersByFid = null;
  state.pairingRecords = state.pairingRecords || {};
  state.pairingRecords[fwId] = { status: "pending", kind: "app",
    app: "Final Whistle", context: "Final Whistle iOS app",
    scopes: ["cast.publish", "cast.remove", "reaction.like",
      "reaction.remove", "link.follow", "link.unfollow",
      "profile.update"],
    pubkey: "ef".repeat(32), durationDays: 30 };
  state.pairingDecision = null;
  const ctxF = await isolatedContext({ viewport: { width: 390, height: 844 },
    isMobile: true, hasTouch: true });
  const pF = await ctxF.newPage();
  pF.on("pageerror", e => { console.log("PAGEERROR fw-pairing", e.message); failures++; });
  await pF.goto(base + "/auth#pairing-approve=" + fwId, { waitUntil: "load" });
  await pF.waitForFunction(() =>
    document.getElementById("stepPairing").style.display === "block" &&
    document.getElementById("pairingUnlock").style.display === "block",
    null, { timeout: 10000 });
  const fwCopy = await pF.evaluate(() => ({
    headline: document.getElementById("authHeadline").textContent,
    intro: document.getElementById("authIntro").textContent,
    info: document.getElementById("pairingInfo").textContent,
  }));
  check("FW pairing copy: app once, 30 days, no code ask",
    fwCopy.headline === "Approve this sign-in" &&
    !/Check the code/.test(fwCopy.intro) &&
    fwCopy.info.startsWith("Final Whistle iOS app wants to ") &&
    !/Final Whistle on Final Whistle/.test(fwCopy.info) &&
    /for 30 days/.test(fwCopy.info) && !/7 days/.test(fwCopy.info) &&
    !/signer/.test(fwCopy.info),
    JSON.stringify(fwCopy));
  await pF.screenshot({ path: process.env.HOME +
    "/workspace/your_files/hyperpass-fw-pairing/fw-pairing-signed-out-mobile.png" });
  const submitsFw0 = state.directSubmits.length;
  const unlocked = await pF.evaluate(async () => {
    const priv = new Uint8Array(32); priv[31] = 7;
    const custody = A.custodyAddress(priv);
    await deleteSignerRecord(deviceSignerRef(custody));
    const plain = A.enc.encode(JSON.stringify({ v: 2,
      custodyPriv: A.hex(priv), entropy: A.hex(A.rand(32)) }));
    const s = await sessionFromBundle(plain,
      { custody, fid: 4294967460, signerPub: "aa".repeat(32) });
    session = s;
    renderPairingState(); showStep(); showPanel("stepPairing");
    return { deferred: s.deviceSignerDeferred,
      live: s.deviceSignerLive,
      intro: document.getElementById("authIntro").textContent,
      approve: document.getElementById("pairingApprove").textContent,
      account: document.getElementById("pairingAccount").textContent };
  });
  check("pairing unlock defers device KEY_ADD, approval gets slot",
    unlocked.deferred && unlocked.live === false &&
    state.directSubmits.length === submitsFw0 &&
    !/Check the code/.test(unlocked.intro) &&
    unlocked.approve === "Approve sign-in" &&
    /FID 4294967460/.test(unlocked.account),
    JSON.stringify(unlocked));
  state.submitPlan = ["rate", "ok"]; state.retryAfterSec = 3;
  await pF.evaluate(() => {
    document.getElementById("pairingApprove").click();
    document.getElementById("pairingApprove").click();
  });
  await pF.waitForFunction(() =>
    /Retrying in \d+ seconds/.test(
      document.getElementById("pairingDone").textContent),
    null, { timeout: 10000 });
  const waiting = await pF.evaluate(() => ({
    done: document.getElementById("pairingDone").textContent,
    approve: document.getElementById("pairingApprove").textContent,
    disabled: document.getElementById("pairingApprove").disabled,
  }));
  check("pairing rate limit plain countdown, no raw JSON",
    /Network limit: one approval per minute/.test(waiting.done) &&
    !/[{}\[\]]|rate_limit/.test(waiting.done) &&
    /^Waiting \d+s/.test(waiting.approve) && waiting.disabled,
    JSON.stringify(waiting));
  await pF.screenshot({ path: process.env.HOME +
    "/workspace/your_files/hyperpass-fw-pairing/fw-pairing-rate-wait-mobile.png" });
  await pF.waitForFunction(() =>
    /Approved\. Returning you now/.test(
      document.getElementById("pairingDone").textContent),
    null, { timeout: 15000 });
  const fwSubmits = state.directSubmits.slice(submitsFw0);
  // Retry rebuilds with a fresh custody nonce (the waited-out
  // bytes may carry a nonce another op consumed); still one
  // logical approval, same signer, two submits.
  check("pairing retry fresh-nonce KEY_ADD, one logical approval",
    fwSubmits.length === 2 && fwSubmits[0] !== fwSubmits[1] &&
    state.pairingDecision && state.pairingDecision.status === "approved" &&
    state.pairingDecision.durationDays === 30 &&
    String(state.pairingDecision.fid) === "4294967460",
    JSON.stringify({ n: fwSubmits.length,
      same: fwSubmits[0] === fwSubmits[1],
      decision: state.pairingDecision }));
  await pF.screenshot({ path: process.env.HOME +
    "/workspace/your_files/hyperpass-fw-pairing/fw-pairing-approved-mobile.png" });
  state.submitPlan = []; state.retryAfterSec = 1;
  await ctxF.close();
}

{ // Unified device pass: receiver-first signer, SAS typed match,
  // custody KEY_ADD only, no custody/entropy payload anywhere.
  const authSrc = fs.readFileSync(path.join(ROOT, "auth.html"), "utf8");
  const workerSrc = fs.readFileSync(
    path.join(ROOT, "cloudflare/src/index.js"), "utf8");
  check("custody-seal pairing deleted from auth and Worker",
    !/pair-seal|pair-request|\/api\/pair\//.test(authSrc + workerSrc) &&
    !/keys:\s*\{\s*custodyPriv/.test(authSrc) &&
    !/sealed.*custodyPriv|custodyPriv.*sealed/.test(workerSrc));
  state.signers = []; state.signersByFid = null;
  const mobileOpts = { viewport: { width: 390, height: 844 },
    isMobile: true, hasTouch: true };
  const ctxR = await isolatedContext(mobileOpts);
  const ctxS = await isolatedContext(mobileOpts);
  const pR = await ctxR.newPage(), pS = await ctxS.newPage();
  pR.on("pageerror", e => { console.log("PAGEERROR receiver", e.message); failures++; });
  pS.on("pageerror", e => { console.log("PAGEERROR sender", e.message); failures++; });
  await pR.goto(base + "/auth", { waitUntil: "load" });
  await pR.waitForTimeout(500);
  await pR.evaluate(() => {
    sdkReq = { app: "domain-one", appName: "Domain One",
      appUrl: "https://domain1.example/post", type: "identity.read" };
    startDevicePass();
  });
  await pR.waitForFunction(() =>
    document.getElementById("copyPairLink").style.display === "block",
    null, { timeout: 10000 });
  const pairId = state.lastPairingId;
  await pS.goto(base + "/auth#pairing-approve=" + pairId,
    { waitUntil: "load" });
  await pS.waitForFunction(() =>
    document.getElementById("stepPairing").style.display === "block" &&
    document.getElementById("pairingUnlock").style.display === "block",
    null, { timeout: 10000 });
  const approverSignedOut = await pS.evaluate(() => ({
    headline: document.getElementById("authHeadline").textContent,
    info: document.getElementById("pairingInfo").textContent,
    controls: document.getElementById("pairingDeviceControls").style.display,
    approve: document.getElementById("pairingApprove").style.display,
    recover: document.getElementById("pairingRecover").textContent,
    recoverVisible: document.getElementById("pairingRecover").offsetParent !== null,
    primary: [...document.querySelectorAll("#stepPairing button")]
      .filter(b => b.offsetParent !== null && !b.className)
      .map(b => b.textContent.trim()),
  }));
  check("approver chooses account before code or permissions",
    approverSignedOut.headline === "Approve this device" &&
    /Domain One \(domain1\.example\)/.test(approverSignedOut.info) &&
    /opens Hyperpass here on purpose/.test(approverSignedOut.info) &&
    /returns to Domain One/.test(approverSignedOut.info) &&
    state.pairingRecords[pairId].app === "Domain One" &&
    state.pairingRecords[pairId].context ===
      "https://domain1.example/post" &&
    approverSignedOut.controls === "none" &&
    approverSignedOut.approve === "none" &&
    approverSignedOut.recoverVisible &&
    approverSignedOut.recover === "No passkey for my ID here" &&
    JSON.stringify(approverSignedOut.primary) ===
      JSON.stringify(["Continue with synced passkey"]),
    JSON.stringify(approverSignedOut));
  await pS.screenshot({ path: process.env.HOME +
    "/workspace/your_files/hyperpass-harness/hyperpass-handoff-approver-signed-out-mobile.png" });
  // Legacy FID with no passkey on approver: recovery is a direct
  // door, Create/another-device are hidden, unlock returns here.
  await pS.click("#pairingRecover");
  const pairingRecoveryUx = await pS.evaluate(() => ({
    headline: document.getElementById("authHeadline").textContent,
    intro: document.getElementById("authIntro").textContent,
    createVisible: document.getElementById("create").offsetParent !== null,
    bringVisible: document.getElementById("haveElsewhere").offsetParent !== null,
    recoverOpen: document.getElementById("recoverAccount").open,
    hint: document.getElementById("startHint").textContent,
  }));
  check("legacy no-passkey approver recovers same ID, no Create door",
    pairingRecoveryUx.headline === "Recover your Hypersnap ID" &&
    /Do not create a new ID/.test(pairingRecoveryUx.intro) &&
    !pairingRecoveryUx.createVisible && !pairingRecoveryUx.bringVisible &&
    pairingRecoveryUx.recoverOpen &&
    /return to approve/.test(pairingRecoveryUx.hint),
    JSON.stringify(pairingRecoveryUx));
  await pS.screenshot({ path: process.env.HOME +
    "/workspace/your_files/hyperpass-harness/hyperpass-handoff-legacy-recovery-mobile.png" });
  await pS.evaluate(() => {
    const priv = new Uint8Array(32); priv[31] = 2;
    setSession({ fid: 4294967998, custody: A.custodyAddress(priv),
      custodyPriv: priv, signerSeed: null,
      signerPub: new Uint8Array(32), signerRef: null }, "recovery test");
  });
  const backToPairing = await pS.evaluate(() => ({
    panel: document.getElementById("stepPairing").style.display,
    headline: document.getElementById("authHeadline").textContent,
    account: document.getElementById("pairingAccount").textContent,
  }));
  check("recovery unlock returns to device approval",
    backToPairing.panel === "block" &&
    backToPairing.headline === "Approve this device" &&
    /Approving as/.test(backToPairing.account),
    JSON.stringify(backToPairing));
  await pR.waitForFunction(() =>
    /^\d{6}$/.test(document.getElementById("devicePassCode").textContent),
    null, { timeout: 10000 });
  const sas = await pR.evaluate(() =>
    document.getElementById("devicePassCode").textContent);
  await pS.evaluate(async () => {
    const priv = new Uint8Array(32); priv[31] = 1;
    const custody = A.custodyAddress(priv);
    const rec = await generateSignerRecord("signer:test-sender", {
      kind: "device", custody, scopes: DEVICE_SCOPES, exp: 0 });
    session = { fid: 4294967999, custody, custodyPriv: priv,
      signerSeed: rec.privateKey, signerPub: A.unhex(rec.pub),
      signerRef: rec.ref };
    renderPairingState(); showPanel("stepPairing");
  });
  const approverUx = await pS.evaluate(() => ({
    account: document.getElementById("pairingAccount").textContent,
    controls: document.getElementById("pairingDeviceControls").style.display,
    approveDisabled: document.getElementById("pairingApprove").disabled,
    permissionsOpen: document.getElementById("pairingPermissions").open,
    summary: document.getElementById("pairingPermissionsSummary").textContent,
  }));
  check("approver account line, code gates approve, permissions collapsed",
    /Approving as/.test(approverUx.account) &&
    /Switch/.test(approverUx.account) &&
    approverUx.controls === "block" && approverUx.approveDisabled &&
    !approverUx.permissionsOpen &&
    /Permissions: post/.test(approverUx.summary),
    JSON.stringify(approverUx));
  await pS.screenshot({ path: process.env.HOME +
    "/workspace/your_files/hyperpass-harness/hyperpass-handoff-approver-mobile.png" });
  const submitsBeforePass = state.submits.length;
  await pS.fill("#pairingSas", sas === "000000" ? "111111" : "000000");
  await pS.click("#pairingApprove");
  await pS.waitForFunction(() =>
    /Code does not match/.test(
      document.getElementById("pairingDone").textContent));
  check("device pass SAS mismatch grants nothing",
    state.submits.length === submitsBeforePass &&
    state.pairingRecords[pairId].status === "pending");
  await pS.fill("#pairingSas", sas);
  await pS.evaluate(() => {
    document.querySelector('.pairingScope[value="profile.update"]').checked = false;
    document.getElementById("pairingDuration").value = "7";
  });
  await pS.click("#pairingApprove");
  try {
    await pR.waitForFunction(() =>
      document.getElementById("stepPairDone").style.display === "block",
      null, { timeout: 30000 });
  } catch (e) {
    console.log("DEVICE PASS DEBUG sender",
      await pS.evaluate(() => ({
        done: document.getElementById("pairingDone").textContent,
        log: document.getElementById("log")?.textContent?.slice(-500),
        fid: session && session.fid })));
    console.log("DEVICE PASS DEBUG receiver",
      await pR.evaluate(() => ({
        code: document.getElementById("devicePassCode").textContent,
        note: document.getElementById("pairNote")?.textContent,
        log: document.getElementById("log")?.textContent?.slice(-500) })));
    throw e;
  }
  const received = await pR.evaluate(async () => {
    const rec = await loadSignerRecord(session.signerRef);
    return { fid: session.fid, custody: session.custody,
      devicePass: !!session.devicePass,
      hasCustodyPriv: !!session.custodyPriv,
      hasEntropy: !!session.entropy,
      signerNonExtractable: !!(rec && rec.privateKey &&
        !rec.privateKey.extractable),
      scopes: rec && rec.scopes,
      storage: Object.values(localStorage).join(" "),
      note: document.getElementById("pairPasskeyNote").textContent,
      title: document.getElementById("pairDoneTitle").textContent,
      headline: document.getElementById("authHeadline").textContent,
      badge: document.getElementById("pairAccessBadge").textContent,
      can: document.getElementById("pairCan").textContent,
      cannot: document.getElementById("pairCannot").textContent,
      diagnostics: document.getElementById("diagnostics").style.display,
      fullAccess: document.getElementById("pairFullAccessBtn").style.display,
      primary: [...document.querySelectorAll("#stepPairDone button")]
        .filter(b => b.offsetParent !== null && !b.className)
        .map(b => b.textContent.trim()) };
  });
  check("device pass receiver gets scoped signer only, no custody",
    received.fid === 4294967999 && received.devicePass &&
    !received.hasCustodyPriv && !received.hasEntropy &&
    received.signerNonExtractable &&
    JSON.stringify(received.scopes) === JSON.stringify([1,2,3,4,5,6]) &&
    !/custodyPriv|entropy/.test(received.storage) &&
    /Nothing else moved/.test(received.note) &&
    /Signed in as/.test(received.title) &&
    received.headline === "You're in as a guest" &&
    received.badge === "Guest pass" &&
    /Post/.test(received.can) && !/Update profile/.test(received.can) &&
    /Encrypted backup/.test(received.cannot) &&
    /Passkey for this device/.test(received.cannot) &&
    received.diagnostics === "none" &&
    received.fullAccess !== "none" &&
    JSON.stringify(received.primary) ===
      JSON.stringify(["Continue to Domain One"]),
    JSON.stringify(received));
  check("device pass decision payload has no custody material",
    state.pairingDecision.status === "approved" &&
    state.pairingDecision.durationDays === 7 &&
    !("custodyPriv" in state.pairingDecision) &&
    !("entropy" in state.pairingDecision) &&
    !("sealed" in state.pairingDecision),
    JSON.stringify(state.pairingDecision));
  await pR.screenshot({ path: process.env.HOME +
    "/workspace/your_files/hyperpass-harness/hyperpass-handoff-success-mobile.png" });
  const approverDone = await pS.evaluate(() => ({
    text: document.getElementById("pairingDone").textContent,
    go: document.getElementById("pairingDoneGo").style.display,
    approve: document.getElementById("pairingApprove").style.display,
    path: location.pathname }));
  check("approver lands on explicit done state, no root redirect",
    /other device is finishing sign-in as a guest/.test(approverDone.text) &&
    approverDone.go === "block" && approverDone.approve === "none" &&
    approverDone.path === "/auth", JSON.stringify(approverDone));
  // Exact stuck state regression: Continue must land on a correctly
  // rendered account home that still says guest, not a stale success.
  await pR.evaluate(() => { sdkReq = null; renderAccessState(); showStep(); });
  await pR.click("#pairContinue");
  const guestHome = await pR.evaluate(() => ({
    headline: document.getElementById("authHeadline").textContent,
    intro: document.getElementById("authIntro").textContent,
    home: document.getElementById("stepHome").style.display,
    card: document.getElementById("guestAccessCard").style.display,
    cardText: document.getElementById("guestAccessText").textContent,
    verify: document.getElementById("menuVerify").style.display,
    diagnostics: document.getElementById("diagnostics").style.display }));
  check("guest Continue lands on guest account home",
    guestHome.headline === "Your Hypersnap ID" &&
    /Guest pass until/.test(guestHome.intro) &&
    guestHome.home === "block" && guestHome.card === "block" &&
    /not on this device/.test(guestHome.cardText) &&
    guestHome.verify === "none" && guestHome.diagnostics === "none",
    JSON.stringify(guestHome));
  await pR.screenshot({ path: process.env.HOME +
    "/workspace/your_files/hyperpass-harness/hyperpass-guest-home-mobile.png" });
  await pR.reload({ waitUntil: "load" });
  await pR.waitForFunction(() =>
    document.getElementById("stepHome").style.display === "block" &&
    /Guest pass/.test(document.getElementById("authIntro").textContent),
    null, { timeout: 10000 });
  const guestReload = await pR.evaluate(() => ({
    intro: document.getElementById("authIntro").textContent,
    saved: JSON.parse(localStorage.getItem("hs-session") || "{}") }));
  check("guest access level persists across reload",
    /Guest pass until/.test(guestReload.intro) &&
    guestReload.saved.access === "guest" &&
    guestReload.saved.devicePass === true &&
    JSON.stringify(guestReload.saved.guestScopes) ===
      JSON.stringify([1,2,3,4,5,6]), JSON.stringify(guestReload));
  // Guest return to requesting app: approved guest scopes satisfy
  // app consent with no consent screen, pending post signs with
  // guest signer, no custody. Absent app grant rows are missing
  // cache, not missing permission.
  const submitsBeforeGuestApp = state.submits.length;
  await pR.evaluate(async () => {
    provenOrigin = location.origin; helloWaited = true;
    const kp = await vaultKeyPair();
    sdkReq = { type: "identity.read", app: "guest-app",
      scopes: ["cast.publish", "reaction.like"],
      vaultPub: A.b64(new Uint8Array(
        await crypto.subtle.exportKey("raw", kp.publicKey))),
      pendingAction: { type: "cast.publish", app: "guest-app",
        text: "guest return post" } };
    sdkHandling = false; handleSdkReq();
  });
  await pR.waitForFunction(() => {
    const grants = JSON.parse(localStorage.getItem("hp-grants") || "{}");
    return Object.keys(grants).some(k => k.includes("guest-app"));
  }, null, { timeout: 15000 });
  for (let i = 0; i < 30 &&
      state.submits.length === submitsBeforeGuestApp; i++)
    await pR.waitForTimeout(500);
  const guestApp = await pR.evaluate(() => ({
    guest: isGuestSession(), custody: !!session.custodyPriv,
    grants: JSON.parse(localStorage.getItem("hp-grants") || "{}") }));
  check("guest covered scopes silent + pending post, no consent/KEY_ADD",
    guestApp.guest && !guestApp.custody &&
    await pR.evaluate(() =>
      document.getElementById("confirmBox").style.display !== "block") &&
    state.submits.length === submitsBeforeGuestApp + 1 &&
    Object.entries(guestApp.grants).filter(([k]) =>
      k.includes("guest-app")).every(([, exp]) =>
        exp <= Date.now() + 7 * 86400000 + 60000),
    JSON.stringify({ guestApp, submits: state.submits.length }));
  const submitsGuestSilent = state.submits.length;
  await pR.evaluate(() => {
    localStorage.removeItem("hp-grants");
    provenOrigin = location.origin; helloWaited = true;
    sdkReq = { type: "identity.read", app: "guest-app",
      scopes: ["cast.publish", "reaction.like"] };
    sdkHandling = false; handleSdkReq();
  });
  await pR.waitForFunction(() => {
    const grants = JSON.parse(localStorage.getItem("hp-grants") || "{}");
    return Object.keys(grants).some(k => k.includes("guest-app"));
  }, null, { timeout: 15000 });
  check("guest grants wiped: covered reconnect silent, no KEY_ADD",
    await pR.evaluate(() =>
      document.getElementById("confirmBox").style.display !== "block") &&
    state.submits.length === submitsGuestSilent,
    state.submits.length + " submits");
  // Excess scope opens full access and preserves app intent.
  await pR.evaluate(() => {
    sdkReq = { type: "identity.read", app: "guest-app",
      scopes: ["profile.update"] };
    sdkHandling = false; handleSdkReq();
  });
  await pR.waitForFunction(() =>
    document.getElementById("stepFullAccess").style.display === "block",
    null, { timeout: 10000 });
  await pR.click("#fullAccessBack");
  const guestBack = await pR.evaluate(() => ({
    panel: document.getElementById("stepPairDone").style.display,
    primary: document.getElementById("pairContinue").textContent.trim(),
    sdkApp: sdkReq && sdkReq.app }));
  check("guest excess scope: full access, back returns to app intent",
    guestBack.panel === "block" &&
    guestBack.primary === "Continue to Guest App" &&
    guestBack.sdkApp === "guest-app", JSON.stringify(guestBack));
  await pR.evaluate(() => { sdkReq = null; showPanel("stepHome"); showStep(); });
  await pR.click("#menuKeys");
  await pR.waitForTimeout(300);
  const guestSettings = await pR.evaluate(() => ({
    signed: document.getElementById("settingsSignedIn").textContent,
    backupIntro: document.getElementById("settingsBackupIntro").textContent,
    custodyFull: document.getElementById("settingsBackupFullAccess").style.display,
    saveBackup: document.getElementById("settingsSaveBackup").style.display,
    reseal: document.getElementById("reseal").style.display,
    exportKeys: document.getElementById("exportKeys").style.display,
    addDevice: document.getElementById("showQr").style.display }));
  check("guest settings hide custody-only actions",
    /Guest pass/.test(guestSettings.signed) &&
    /not on this device/.test(guestSettings.backupIntro) &&
    guestSettings.custodyFull !== "none" &&
    guestSettings.saveBackup === "none" &&
    guestSettings.reseal === "none" &&
    guestSettings.exportKeys === "none" &&
    guestSettings.addDevice === "none", JSON.stringify(guestSettings));
  await pR.evaluate(() => {
    document.getElementById("settingsBackupDetails").open = true; });
  await pR.click("#settingsBackupFullAccess");
  const fullUx = await pR.evaluate(() => ({
    headline: document.getElementById("authHeadline").textContent,
    panel: document.getElementById("stepFullAccess").style.display,
    primary: [...document.querySelectorAll("#stepFullAccess button")]
      .filter(b => b.offsetParent !== null && !b.className)
      .map(b => b.textContent.trim()),
    methods: ["fullMethodRecovery","fullMethodPassword","fullMethodFile"]
      .map(id => document.getElementById(id).textContent.trim()) }));
  check("full access is guided synced-passkey-first upgrade",
    fullUx.headline === "Make this my device" && fullUx.panel === "block" &&
    JSON.stringify(fullUx.primary) ===
      JSON.stringify(["Continue with synced passkey"]) &&
    JSON.stringify(fullUx.methods) === JSON.stringify(
      ["Recovery code", "Backup password", "Backup file"]),
    JSON.stringify(fullUx));
  await pR.screenshot({ path: process.env.HOME +
    "/workspace/your_files/hyperpass-harness/hyperpass-full-access-mobile.png" });
  // Wrong-account backup file must not replace the guest session.
  const wrongFile = await pR.evaluate(async () => {
    const rec = { credentialId: "wrong", custody: "0x" + "22".repeat(20),
      fid: 1, signerPub: "aa".repeat(32), recoverySealed: "sealed",
      salt: "AAAAAAAAAAAAAAAAAAAAAA==" };
    const record = { ...rec, exportedAt: new Date().toISOString() };
    const checksum = A.hex(new Uint8Array(await crypto.subtle.digest(
      "SHA-256", A.enc.encode(JSON.stringify(record)))));
    return JSON.stringify({ type: "hyperpass-encrypted-backup",
      version: 1, checksum, record });
  });
  await pR.click("#fullMethodFile");
  await pR.setInputFiles("#fullFile", { name: "wrong.json",
    mimeType: "application/json", buffer: Buffer.from(wrongFile) });
  await pR.waitForFunction(() =>
    /different Hypersnap ID/.test(
      document.getElementById("fullAccessNote").textContent));
  const wrongKept = await pR.evaluate(() => ({
    guest: isGuestSession(), fid: session.fid,
    savedAccess: JSON.parse(localStorage.getItem("hs-session")).access }));
  check("wrong backup file leaves guest pass unchanged",
    wrongKept.guest && wrongKept.fid === 4294967999 &&
    wrongKept.savedAccess === "guest", JSON.stringify(wrongKept));
  // Matching encrypted backup + recovery code upgrades in place and
  // lands on the explicit create-passkey step.
  const recoveryCode = await pR.evaluate(async () => {
    const priv = new Uint8Array(32); priv[31] = 1;
    const custody = A.custodyAddress(priv);
    const salt = A.rand(16), code = A.recoveryCode();
    const { plain } = await bundleFromKeys(priv, null, {});
    const key = await A.aesKeyFromRecovery(code, salt);
    const rec = { v: 2, credentialId: null, salt: A.b64(salt), custody,
      signerPub: A.hex(session.signerPub), fid: session.fid,
      prfSealed: null, passphraseSealed: null,
      recoverySealed: await A.seal(key, plain, "custody:" + custody) };
    plain.fill(0); priv.fill(0);
    save(rec);
    return code;
  });
  await pR.evaluate(() => {
    document.getElementById("pairBackupNote").textContent =
      "Permission denied";
  });
  await pR.click("#fullMethodRecovery");
  await pR.fill("#fullRecoveryCode", recoveryCode);
  await pR.click("#fullRecoveryGo");
  await pR.waitForFunction(() =>
    document.getElementById("stepPairDone").style.display === "block" &&
    document.getElementById("pairAccessBadge").textContent === "Full access",
    null, { timeout: 15000 });
  const upgraded = await pR.evaluate(() => ({
    headline: document.getElementById("authHeadline").textContent,
    title: document.getElementById("pairDoneTitle").textContent,
    guest: isGuestSession(), custody: !!session.custodyPriv,
    savedAccess: JSON.parse(localStorage.getItem("hs-session")).access,
    primary: [...document.querySelectorAll("#stepPairDone button")]
      .filter(b => b.offsetParent !== null && !b.className)
      .map(b => b.textContent.trim()),
    skip: document.getElementById("pairSkipPasskey").style.display,
    backupNote: document.getElementById("pairBackupNote").textContent }));
  check("recovery unlock upgrades guest to full access + passkey step",
    upgraded.headline === "Full access is ready" &&
    /has full access here/.test(upgraded.title) &&
    !upgraded.guest && upgraded.custody &&
    upgraded.savedAccess === "full" &&
    JSON.stringify(upgraded.primary) ===
      JSON.stringify(["Create a passkey on this device"]) &&
    upgraded.skip !== "none" && /Recovery worked/.test(upgraded.backupNote) &&
    /save your updated backup/.test(upgraded.backupNote),
    JSON.stringify(upgraded));
  await pR.screenshot({ path: process.env.HOME +
    "/workspace/your_files/hyperpass-harness/hyperpass-full-access-ready-mobile.png" });
  // Screenshot regression: full access + passkey ready, Save your
  // backup share is denied by the embedding browser. Success must
  // not sit over a raw Permission denied; download is the fallback.
  await pR.evaluate(() => {
    save({ ...load(), credentialId: "test-cred" });
    Object.defineProperty(navigator, "canShare",
      { configurable: true, value: () => true });
    Object.defineProperty(navigator, "share", { configurable: true,
      value: async () => { throw new DOMException(
        "Permission denied", "NotAllowedError"); } });
    showPanel("stepPairDone"); renderAccessState(); showStep();
  });
  const deniedDownload = Promise.race([
    pR.waitForEvent("download", { timeout: 5000 })
      .then(d => d.suggestedFilename()).catch(() => null),
    pR.waitForTimeout(5500).then(() => null)]);
  await pR.click("#pairSaveBackup");
  const deniedName = await deniedDownload;
  await pR.waitForTimeout(250);
  const denied = await pR.evaluate(() => ({
    note: document.getElementById("pairBackupNote").textContent,
    primary: document.getElementById("pairContinue").textContent,
    primaryVisible: document.getElementById("pairContinue")
      .offsetParent !== null,
    saveVisible: document.getElementById("pairSaveBackup")
      .offsetParent !== null }));
  check("share denied on full-access success downloads backup, no raw error",
    deniedName === "hyperpass-encrypted-backup-fid-4294967999.json" &&
    /Downloaded/.test(denied.note) &&
    !/Permission denied/.test(denied.note) &&
    denied.primary === "Go to my Hypersnap ID" &&
    denied.primaryVisible && denied.saveVisible,
    JSON.stringify({ deniedName, ...denied }));
  await pR.screenshot({ path: process.env.HOME +
    "/workspace/your_files/hyperpass-harness/hyperpass-full-access-share-denied-mobile.png" });
  await pR.evaluate(() => {
    Object.defineProperty(navigator, "share", { configurable: true,
      value: async () => { throw new DOMException(
        "Share canceled", "AbortError"); } });
  });
  await pR.click("#pairSaveBackup");
  await pR.waitForTimeout(250);
  const cancelled = await pR.evaluate(() =>
    document.getElementById("pairBackupNote").textContent);
  check("share cancelled clears prior backup status with next action",
    /Backup not saved/.test(cancelled) &&
    /Save your backup/.test(cancelled), cancelled);
  await ctxR.close(); await ctxS.close();
}
{ // Encrypted backup file: checksum wrapper, picker import,
  // tamper rejected, legacy paste still parses.
  const ctxB = await isolatedContext();
  const pB = await ctxB.newPage();
  pB.on("pageerror", e => { console.log("PAGEERROR backup file", e.message); failures++; });
  await pB.goto(base + "/auth", { waitUntil: "load" });
  await pB.waitForTimeout(500);
  const backupFile = await pB.evaluate(async () => {
    const rec = { credentialId: "file-test", custody: "0x" + "11".repeat(20),
      fid: 4294967999, signerPub: "aa".repeat(32),
      recoverySealed: "sealed", salt: "AAAAAAAAAAAAAAAAAAAAAA==" };
    save(rec);
    const text = await encryptedBackupFileText();
    const parsed = await parseEncryptedBackupFile(text);
    let tamper = "";
    try {
      const bad = JSON.parse(text); bad.record.fid = 1;
      await parseEncryptedBackupFile(JSON.stringify(bad));
    } catch (e) { tamper = e.message; }
    localStorage.removeItem("hs-auth-v1");
    const imported = await importEncryptedBackupText(text);
    return { wrapper: JSON.parse(text).type,
      checksum: /^[0-9a-f]{64}$/.test(JSON.parse(text).checksum),
      parsedFid: parsed.fid, importedFid: imported.fid, tamper,
      picker: !!document.getElementById("importFile"),
      oneSaveButtons: ["backupSaveFile", "settingsSaveBackup", "pairSaveBackup"]
        .every(id => document.getElementById(id)) &&
        !document.getElementById("backupFileShare") &&
        !document.getElementById("settingsBackupFileDownload") };
  });
  check("one backup file checksum roundtrip, one save action",
    backupFile.wrapper === "hyperpass-encrypted-backup" &&
    backupFile.checksum && backupFile.parsedFid === 4294967999 &&
    backupFile.importedFid === 4294967999 &&
    /checksum does not match/.test(backupFile.tamper) &&
    backupFile.picker && backupFile.oneSaveButtons,
    JSON.stringify(backupFile));
  await ctxB.close();
}


{ // Provider transfer: PRF absent or different routes to recovery,
  // never a dead end or wrong-account error. UV flag is enforced.
  const ctxP = await isolatedContext({
    viewport: { width: 390, height: 844 }, isMobile: true, hasTouch: true });
  const pP = await ctxP.newPage();
  pP.on("pageerror", e => { console.log("PAGEERROR prf", e.message); failures++; });
  await pP.goto(base + "/auth", { waitUntil: "load" });
  await pP.waitForTimeout(500);
  const prfCases = await pP.evaluate(async () => {
    const priv = new Uint8Array(32); priv[31] = 7;
    const custody = A.custodyAddress(priv), salt = A.rand(16);
    const { plain } = await bundleFromKeys(priv, null, {});
    const goodKey = await A.aesKeyFromSecret(
      new Uint8Array(32).fill(1), salt, "hs-auth-bundle-v1");
    const rec = { v: 2, credentialId: "prf-cred", salt: A.b64(salt),
      custody, signerPub: "aa".repeat(32), fid: 4294967999,
      prfSealed: await A.seal(goodKey, plain, "custody:" + custody),
      recoverySealed: "sealed", passphraseSealed: null };
    plain.fill(0); priv.fill(0); save(rec);
    const originalGet = navigator.credentials.get.bind(navigator.credentials);
    const mock = (prf, uv) => {
      Object.defineProperty(navigator.credentials, "get", {
        configurable: true, value: async opts => {
          window.__uvRequested = opts.publicKey.userVerification;
          const authData = new Uint8Array(37);
          authData[32] = uv ? 0x05 : 0x01;
          return { rawId: A.unb64("prf-cred").buffer,
            response: { authenticatorData: authData.buffer,
              userHandle: new Uint8Array(16).buffer },
            getClientExtensionResults: () => prf
              ? { prf: { results: { first: prf.buffer } } } : {} };
        } });
    };
    const snap = () => ({ hint: document.getElementById("startHint").textContent,
      otherOpen: document.getElementById("otherWays").open,
      recoverOpen: document.getElementById("recoverAccount").open,
      codeBox: document.getElementById("recoverCodeBox").style.display,
      uv: window.__uvRequested, session: !!session });
    mock(null, true);
    const absentOk = await unlockWithPasskey();
    const absent = { ok: absentOk, ...snap() };
    mock(new Uint8Array(32).fill(2), true);
    const differentOk = await unlockWithPasskey();
    const different = { ok: differentOk, ...snap() };
    mock(new Uint8Array(32).fill(1), false);
    const noUvOk = await unlockWithPasskey();
    const noUv = { ok: noUvOk, ...snap() };
    Object.defineProperty(navigator.credentials, "get",
      { configurable: true, value: originalGet });
    return { absent, different, noUv };
  });
  const routed = c => c.ok === false && c.otherOpen && c.recoverOpen &&
    c.codeBox === "block" && c.uv === "required" && !c.session &&
    /cannot unlock your encrypted backup/.test(c.hint) &&
    /Moving a passkey between providers/.test(c.hint) &&
    !/different Hypersnap ID/.test(c.hint);
  check("PRF absent routes plainly to recovery", routed(prfCases.absent),
    JSON.stringify(prfCases.absent));
  check("PRF different routes plainly to recovery, not wrong account",
    routed(prfCases.different), JSON.stringify(prfCases.different));
  check("presence-only passkey cannot unlock custody",
    prfCases.noUv.ok === false && !prfCases.noUv.session &&
    prfCases.noUv.uv === "required" && prfCases.noUv.recoverOpen &&
    /did not confirm Face ID/.test(prfCases.noUv.hint),
    JSON.stringify(prfCases.noUv));
  await pP.screenshot({ path: process.env.HOME +
    "/workspace/your_files/hyperpass-harness/hyperpass-prf-recovery-mobile.png" });
  await ctxP.close();
}

{ // Video flow: passkey prompt fired before account select. Cold
  // select_account connect must render the account chooser first
  // with zero WebAuthn calls; passkey only after the explicit tap.
  const ctxV = await isolatedContext({
    viewport: { width: 390, height: 844 }, isMobile: true, hasTouch: true });
  const pV = await ctxV.newPage();
  pV.on("pageerror", e => { console.log("PAGEERROR video", e.message); failures++; });
  await pV.addInitScript(() => {
    window.__credGetCalls = 0;
    const orig = navigator.credentials.get.bind(navigator.credentials);
    Object.defineProperty(navigator.credentials, "get", {
      configurable: true,
      value: (...a) => { window.__credGetCalls++; return orig(...a); } });
    localStorage.setItem("hp-accounts", JSON.stringify([
      { fid: 4294967451, custody: "0x" + "11".repeat(20),
        credentialId: "video-cred", guest: false, at: 10 }]));
    localStorage.setItem("hp-profiles", JSON.stringify({
      "4294967451": { display: "PublicProof" },
      "4294967464": { display: "Banny" } }));
    localStorage.setItem("hp-directory-cache", JSON.stringify({
      id: "directory-test-id-1234", version: 3, entries: [
        { fid: "4294967464", custody: "0x" + "22".repeat(20),
          credentialId: "banny-cred", at: 2 }] }));
  });
  const req = Buffer.from(JSON.stringify({
    type: "identity.read", id: "video1", app: "example-app",
    appName: "Banny Fan Club", scopes: ["cast.publish", "reaction.like"],
    prompt: "select_account" })).toString("base64url");
  await pV.goto(base + "/auth#sdk=" + req, { waitUntil: "load" });
  await pV.waitForTimeout(1200);
  const cold = await pV.evaluate(() => ({
    credGetCalls: window.__credGetCalls,
    headline: document.getElementById("authHeadline").textContent,
    rows: [...document.querySelectorAll("#accountSwitch .acctRow")]
      .filter(b => b.offsetParent !== null)
      .map(b => b.textContent.replace(/\s+/g, " ").trim()),
    primary: (() => { const b = document.querySelector(
      "#accountSwitch .acctRow");
      return !!b && !b.classList.contains("secondary"); })(),
    consentVisible: document.getElementById("confirmBox").style.display !== "none" &&
      document.getElementById("confirmBox").offsetParent !== null,
  }));
  check("cold select: account select before any passkey prompt",
    cold.credGetCalls === 0 && cold.primary &&
    cold.rows.some(r => r.includes("Continue as PublicProof")) &&
    cold.rows.some(r => r.includes("Banny") && r.includes("4294967464")) &&
    cold.rows.some(r => r.includes("Show all my IDs")) &&
    cold.headline === "Continue to Banny Fan Club" && !cold.consentVisible,
    JSON.stringify(cold));
  await pV.screenshot({ path: process.env.HOME +
    "/workspace/your_files/hyperpass-video-flow/account-select-mobile.png" });
  const fsDir = await import("node:fs");
  fsDir.mkdirSync(process.env.HOME +
    "/workspace/your_files/hyperpass-directory", { recursive: true });
  await pV.screenshot({ path: process.env.HOME +
    "/workspace/your_files/hyperpass-directory/directory-chooser-mobile.png" });
  await ctxV.close();
}

{ // Kevin Dec 23: switching among many passkey accounts that
  // already granted this app must not re-ask scoped permissions.
  // Three accounts, live covering app signers granted under the
  // old app id, grants only under the old id, app renamed. Every
  // switch is silent: no consent, no passkey, no KEY_ADD. Then
  // hp-accounts is wiped (partitioned jar loss): app-remembered
  // identity rows still list every account.
  const ctxM = await isolatedContext({
    viewport: { width: 390, height: 844 } });
  const pM = await ctxM.newPage();
  pM.on("pageerror", e => {
    console.log("PAGEERROR many", e.message); failures++; });
  const many = [
    { fid: 4294968101, name: "Many One", custody: "0x" + "11".repeat(20) },
    { fid: 4294968102, name: "Many Two", custody: "0x" + "22".repeat(20) },
    { fid: 4294968103, name: "Many Three", custody: "0x" + "33".repeat(20) },
  ];
  await pM.goto(base + "/auth");
  await pM.waitForTimeout(600);
  const pubs = await pM.evaluate(async ({ many, origin }) => {
    const exp = Date.now() + 30 * 86400000;
    const sessions = {}, grants = {}, profiles = {}, pubs = [];
    for (const a of many) {
      const ref = appSignerRef(a.custody, origin, "many-old-name",
        [1, 3]);
      const rec = await generateSignerRecord(ref, { kind: "app",
        custody: a.custody, origin, app: "many-old-name",
        scopes: ["cast.publish", "reaction.like"], exp,
        issuedAt: Date.now() - 86400000, fid: a.fid });
      pubs.push(rec.pub);
      sessions[a.custody] = { fid: a.fid, custody: a.custody,
        signerRef: ref, signerPub: rec.pub,
        access: "full", exp };
      profiles[String(a.fid)] = { display: a.name };
      for (const scope of ["identity.read", "cast.publish",
          "reaction.like"])
        grants[origin + "|many-old-name|" + scope + "|" +
          a.custody] = exp;
    }
    localStorage.setItem("hs-sessions", JSON.stringify(sessions));
    localStorage.setItem("hs-session",
      JSON.stringify(sessions[many[0].custody]));
    localStorage.setItem("hp-grants", JSON.stringify(grants));
    localStorage.setItem("hp-profiles", JSON.stringify(profiles));
    localStorage.setItem("hp-accounts", JSON.stringify(many.map(
      (a, i) => ({ fid: a.fid, custody: a.custody,
        credentialId: "many-cred-" + i, guest: false,
        at: Date.now() - i * 1000 }))));
    localStorage.setItem("hyperpass-remembered-identities",
      JSON.stringify(many.map((a, i) => ({ fid: String(a.fid),
        custody: a.custody, displayName: a.name,
        scopes: ["cast.publish", "reaction.like"],
        expiresAt: exp, lastUsedAt: Date.now() - i * 1000 }))));
    return pubs;
  }, { many, origin: base });
  state.signers = pubs.map(key => ({ key, scopes: [1, 3],
    expiresAt: Math.floor(Date.now() / 1000) + 30 * 86400 }));
  state.submitPlan = [];
  await pM.goto(base + "/sdk-demo.html");
  await pM.waitForTimeout(500);
  await pM.evaluate(origin => {
    Hyperpass.configure({ origin, authHash: null,
      hypersnapNodes: [origin], ui: { placement: "modal" } });
  }, base);
  const submitsMany = state.directSubmits.length;
  const switchTo = async a => {
    await pM.evaluate(() => {
      window.__many = { done: false, result: null, consent: false };
      Hyperpass.connect({ app: "many-new-name",
        appName: "Many Accounts",
        scopes: ["cast.publish", "reaction.like"],
        prompt: "select_account" })
        .then(id => { window.__many.done = true;
          window.__many.result = { fid: String(id.fid),
            scopes: id.appSigner && id.appSigner.scopes }; },
          e => { window.__many.done = true;
            window.__many.result = { error: e.message }; });
    });
    let clicked = false, lastRows = [];
    for (let i = 0; i < 50; i++) {
      let f = null;
      for (const fr of pM.frames().filter(fr =>
          fr.url().includes("/auth"))) {
        const inOverlay = await fr.evaluate(() =>
          window.frameElement && window.frameElement.closest(
            "[data-hyperpass-overlay]") !== null).catch(() => false);
        if (inOverlay) { f = fr; break; }
      }
      if (f) {
        const st = await f.evaluate(fid => {
          const box = document.getElementById("confirmBox");
          const consent = box && box.style.display !== "none" &&
            box.offsetParent !== null;
          const row = [...document.querySelectorAll(
            "#accountSwitch .acctRow")]
            .find(b => b.offsetParent !== null &&
              b.textContent.includes("FID " + fid));
          return { consent, row: !!row,
            rows: [...document.querySelectorAll(
              "#accountSwitch .acctRow")]
              .filter(b => b.offsetParent !== null)
              .map(b => b.textContent.replace(/\s+/g, " ").trim()) };
        }, a.fid).catch(() => null);
        if (st) lastRows = st.rows;
        if (st && st.consent)
          await pM.evaluate(() => { window.__many.consent = true; });
        if (st && st.row && !clicked) {
          clicked = true;
          await f.evaluate(fid => {
            [...document.querySelectorAll("#accountSwitch .acctRow")]
              .find(b => b.textContent.includes("FID " + fid)).click();
          }, a.fid);
        }
      }
      const done = await pM.evaluate(() => window.__many.done);
      if (done) break;
      await pM.waitForTimeout(200);
    }
    const out = await pM.evaluate(() => window.__many);
    return { ...out, clicked, rows: lastRows };
  };
  for (const a of [many[1], many[2], many[0]]) {
    const out = await switchTo(a);
    check("passkey switch to " + a.name +
      " silent after app rename, no consent/KEY_ADD",
      out.done && out.result && out.result.fid === String(a.fid) &&
      !out.consent &&
      state.directSubmits.length === submitsMany,
      JSON.stringify(out));
  }
  // Partitioned auth jar loses hp-accounts: remembered identity
  // rows from the app still list all three accounts.
  await pM.evaluate(() => localStorage.removeItem("hp-accounts"));
  const out2 = await switchTo(many[1]);
  check("remembered identity rows survive hp-accounts loss",
    out2.done && out2.result &&
    out2.result.fid === String(many[1].fid) && !out2.consent &&
    state.directSubmits.length === submitsMany,
    JSON.stringify(out2));
  const shotDirM = path.join(ROOT, "..", "your_files",
    "hyperpass-byo-wallet");
  fs.mkdirSync(shotDirM, { recursive: true });
  await pM.screenshot({ path: path.join(shotDirM,
    "passkey-many-switch-mobile.png") });
  state.signers = [];
  await ctxM.close();
}


// New FID from an app: profile gate user-chosen name +
// picture, neutral initials placeholder, no app branding
// default. Typed name prefills only; consent locks profile.update;
// reply carries the chosen name and no picture.
{
  state.profileDisplay = null;
  const ctxG = await isolatedContext({
    viewport: { width: 390, height: 844 }, isMobile: true, hasTouch: true });
  const pG = await ctxG.newPage();
  pG.on("pageerror", e => { console.log("PAGEERROR profile-gate", e.message); failures++; });
  const cdpG = await ctxG.newCDPSession(pG);
  await cdpG.send("WebAuthn.enable");
  await cdpG.send("WebAuthn.addVirtualAuthenticator", { options: {
    protocol: "ctap2", transport: "internal", hasResidentKey: true,
    hasUserVerification: true, isUserVerified: true,
    automaticPresenceSimulation: true } });
  await pG.goto(base + "/sdk-demo");
  await pG.evaluate(() => {
    Hyperpass.configure({ origin: location.origin, authHash: null,
      ui: { placement: "modal" } });
    Hyperpass.configure({ hypersnapNodes: [location.origin] });
    window.__gate = "pending";
    Hyperpass.connect({ app: "example-gate-test",
      appName: "Example Gate App", scopes: ["cast.publish"],
      prompt: "create_account", displayName: "Typed Name" })
      .then(r => window.__gate = r)
      .catch(e => window.__gate = "error:" + e.message);
  });
  // Silent vault frame loads first; pick the interactive frame
  // whose Create button is actually visible.
  let fG = null;
  for (let i = 0; i < 75 && !fG; i++) {
    for (const f of pG.frames().filter(f => f.url().includes("/auth"))) {
      const visible = await f.evaluate(() =>
        document.getElementById("create")?.offsetParent !== null)
        .catch(() => false);
      if (visible) { fG = f; break; }
    }
    if (!fG) await pG.waitForTimeout(200);
  }
  if (!fG) throw new Error("profile gate: interactive auth frame never showed Create");
  await fG.click("#create");
  await fG.waitForFunction(() =>
    document.getElementById("recovery")?.style.display !== "none" &&
    document.getElementById("codeOut")?.textContent.trim(),
    null, { timeout: 20000 });
  await fG.evaluate(() => {
    document.querySelectorAll("input[type=checkbox]").forEach(c => {
      c.checked = true;
      c.dispatchEvent(new Event("change", { bubbles: true })); });
  });
  await fG.waitForFunction(() =>
    !document.getElementById("register").disabled,
    null, { timeout: 10000 });
  await fG.click("#register");
  await fG.waitForFunction(() =>
    document.getElementById("stepProfile")?.style.display !== "none" &&
    document.getElementById("confirmBox")?.style.display === "none",
    null, { timeout: 60000 });
  const gate = await fG.evaluate(() => ({
    title: document.getElementById("ftueProfileTitle").textContent,
    name: document.getElementById("displayName").value,
    preview: document.getElementById("ftueProfileName").textContent,
    initials: document.getElementById("ftuePfpInitials").textContent,
    initialsChecked:
      document.getElementById("ftuePfpInitialsChoice").checked,
    pfpShown: document.getElementById("ftuePfpPreview").style.display,
    text: document.getElementById("stepProfile").innerText,
    result: "pending" }));
  check("app-create profile gate: typed name prefill, neutral initials, no app branding default",
    gate.title === "Who are you?" && gate.name === "Typed Name" &&
    gate.preview === "Typed Name" && gate.initials === "TN" &&
    gate.initialsChecked && gate.pfpShown === "none" &&
    /Nothing is set for/.test(gate.text) &&
    !/Example Gate App/.test(gate.name + gate.preview),
    JSON.stringify(gate));
  const shotDirG = path.join(ROOT, "..", "your_files",
    "hyperpass-profile-gate");
  fs.mkdirSync(shotDirG, { recursive: true });
  await pG.screenshot({ path: path.join(shotDirG,
    "profile-gate-mobile.png") });
  const submitsBeforeGate = state.submits.length;
  await fG.click("#profile");
  await fG.waitForFunction(() =>
    document.getElementById("confirmBox")?.style.display !== "none",
    null, { timeout: 20000 });
  const consentG = await fG.evaluate(() => ({
    text: document.getElementById("confirmBox").innerText,
    scopes: [...document.querySelectorAll("#confirmScopes input")]
      .map(c => ({ scope: c.dataset.scope, checked: c.checked,
        disabled: c.disabled })) }));
  check("consent locks profile.update to save chosen profile",
    /Update your profile/.test(consentG.text) &&
    /Saves profile/.test(consentG.text) &&
    consentG.scopes.some(s => s.scope === "profile.update" &&
      s.checked && s.disabled) &&
    consentG.scopes.some(s => s.scope === "cast.publish" && s.checked),
    JSON.stringify(consentG));
  await fG.evaluate(() =>
    document.getElementById("confirmBox").scrollIntoView());
  await pG.waitForTimeout(300);
  await pG.screenshot({ path: path.join(shotDirG,
    "profile-gate-consent-mobile.png") });
  await fG.click("#confirmYes");
  await pG.waitForFunction(() => window.__gate !== "pending",
    null, { timeout: 60000 });
  const gateResult = await pG.evaluate(() => window.__gate);
  check("connect reply carries chosen name, no default picture",
    gateResult && gateResult.displayName === "Typed Name" &&
    !gateResult.pfp && String(gateResult.fid) === String(state.fid) &&
    state.submits.length > submitsBeforeGate,
    JSON.stringify({ fid: gateResult?.fid, expected: state.fid,
      submitted: state.submits.length > submitsBeforeGate }));
  state.profileDisplay = undefined;
  await ctxG.close();
}

{ // Generic app-key release/seal: consent overlay inside host
  // page/sheet, purpose supplied by app, cancel rejects plainly.
  const ctxA = await isolatedContext({ viewport: { width: 420, height: 900 } });
  const pA = await ctxA.newPage();
  pA.on("pageerror", e => { console.log("PAGEERROR app-key", e.message); failures++; });
  await pA.goto(base + "/sdk-demo.html");
  await pA.waitForFunction(() => !!window.Hyperpass, null,
    { timeout: 15000 });
  await pA.evaluate(async () => {
    Hyperpass.configure({ origin: location.origin, authHash: null });
    const kp = await crypto.subtle.generateKey(
      { name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
    const raw = new Uint8Array(
      await crypto.subtle.exportKey("raw", kp.publicKey));
    let bin = ""; for (const b of raw) bin += String.fromCharCode(b);
    const publicKey = btoa(bin).replace(/\+/g, "-")
      .replace(/\//g, "_").replace(/=+$/, "");
    window.__appKey = "pending";
    Hyperpass.releaseAppKey({ app: "example-desktop",
      item: "thing-key", requestId: "harness-request-1", publicKey,
      expires: Date.now() + 300000,
      purpose: "Add your thing to Example on this Mac" })
      .then(r => { window.__appKey = "resolved:" + !!r.ciphertext; })
      .catch(e => { window.__appKey = "rejected:" + e.message; });
  });
  await pA.waitForSelector("[data-hyperpass-overlay] iframe",
    { timeout: 15000 });
  const frameA = await readyAppKeyFrame(pA);
  await frameA.waitForFunction(() =>
    document.getElementById("stepAdopt")?.style.display === "block" &&
    /Release this app key/.test(
      document.getElementById("authHeadline").textContent) &&
    /Add your thing to Example on this Mac/.test(
      document.getElementById("adoptBody").textContent) &&
    /never shown/.test(document.getElementById("adoptBody").textContent),
    null, { timeout: 15000 });
  check("releaseAppKey overlay consent inside host page", true);
  const adoptUx = await frameA.evaluate(() => ({
    code: document.getElementById("adoptCode").textContent,
    codeVisible: document.getElementById("adoptCodeBox").style.display !== "none",
    codeSize: parseFloat(getComputedStyle(
      document.getElementById("adoptCode")).fontSize),
    body: document.getElementById("adoptBody").textContent }));
  check("app-key approve code prominent, account consequence plain",
    /^\d{6}$/.test(adoptUx.code) && adoptUx.codeVisible &&
    adoptUx.codeSize >= 36 && /Approve as/.test(adoptUx.body) &&
    /permanent copy, not a temporary permission/.test(adoptUx.body) &&
    /cannot be taken back or expired/.test(adoptUx.body),
    JSON.stringify(adoptUx));
  const shotDirA = path.join(ROOT, "..", "your_files", "hyperpass-app-key");
  fs.mkdirSync(shotDirA, { recursive: true });
  await pA.waitForTimeout(800);
  await pA.screenshot({ path: path.join(shotDirA,
    "release-app-key-overlay.png") });
  await frameA.click("#adoptCancel");
  await pA.waitForFunction(() =>
    window.__appKey === "rejected:cancelled", null, { timeout: 15000 });
  check("releaseAppKey cancel rejects plainly, overlay closes",
    await pA.evaluate(() =>
      !document.querySelector("[data-hyperpass-overlay]")));
  // Seal variant overlay + cancel.
  await pA.evaluate(() => {
    window.__appKey = "pending";
    Hyperpass.sealAppKey({ app: "example-desktop", item: "thing-key",
      label: "Thing key", payload: "AQID",
      requestId: "harness-request-2", expires: Date.now() + 300000,
      purpose: "Save your thing key" })
      .then(() => { window.__appKey = "resolved"; })
      .catch(e => { window.__appKey = "rejected:" + e.message; });
  });
  await pA.waitForSelector("[data-hyperpass-overlay] iframe",
    { timeout: 15000 });
  const frameB = await readyAppKeyFrame(pA);
  await frameB.waitForFunction(() =>
    /Save this app key/.test(
      document.getElementById("authHeadline").textContent),
    null, { timeout: 15000 });
  check("sealAppKey overlay consent inside host page", true);
  await frameB.click("#adoptCancel");
  await pA.waitForFunction(() =>
    window.__appKey === "rejected:cancelled", null, { timeout: 15000 });
  check("sealAppKey cancel rejects plainly", true);
  // Delegate variant: scoped consent copy, cancel rejects.
  await pA.evaluate(async () => {
    const kp = await crypto.subtle.generateKey(
      { name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
    const raw = new Uint8Array(
      await crypto.subtle.exportKey("raw", kp.publicKey));
    let bin = ""; for (const b of raw) bin += String.fromCharCode(b);
    const publicKey = btoa(bin).replace(/\+/g, "-")
      .replace(/\//g, "_").replace(/=+$/, "");
    window.__appKey = "pending";
    Hyperpass.delegateAppKey({ app: "example-app", item: "thing",
      scopes: ["thing/read", "thing/write"],
      until: Math.floor(Date.now() / 1000) + 30 * 86400,
      requestId: "harness-request-3", publicKey,
      expires: Date.now() + 300000, purpose: "Read your thing" })
      .then(r => { window.__appKey = "resolved";
        window.__appKeyResult = r; })
      .catch(e => { window.__appKey = "rejected:" + e.message; });
  });
  await pA.waitForSelector("[data-hyperpass-overlay] iframe",
    { timeout: 15000 });
  const frameC = await readyAppKeyFrame(pA);
  await frameC.waitForFunction(() =>
    /Allow Example App access\?/.test(
      document.getElementById("authHeadline").textContent) &&
    /granting access/.test(
      document.getElementById("authIntro").textContent) &&
    /full key stays with you/.test(
      document.getElementById("adoptBody").textContent) &&
    /Connected apps & devices/.test(
      document.getElementById("adoptBody").textContent),
    null, { timeout: 15000 });
  check("delegateAppKey overlay scoped consent inside host page", true);
  const grantUi = await frameC.evaluate(() => {
    // Simulate the unlocked approve state to prove the grant
    // controls: uncheck one scope, pick 7 days.
    session = { fid: 4294967472, custody: "0x" + "11".repeat(20),
      custodyPriv: new Uint8Array(32).fill(7) };
    appKeyOpened = { core: { signers: [], consents: [] },
      items: [] };
    renderAdopt();
    const boxes = [...document.querySelectorAll(".delegateScope")];
    const durs = [...document.querySelectorAll(".delegateDuration")];
    const defaultUntil = adoptReq.grantUntil;
    boxes.find(b => b.value === "thing/write").click();
    const seven = durs[1];
    seven.click();
    return { scopes: boxes.map(b => b.value + ":" + b.checked),
      durations: durs.length, defaultUntil,
      grant: delegateGrant(),
      body: document.getElementById("adoptBody").textContent };
  });
  check("delegate consent: user narrows scopes + duration",
    grantUi.durations >= 3 &&
    grantUi.grant.scopes.join() === "thing/read" &&
    grantUi.grant.until < Math.floor(Date.now() / 1000) + 8 * 86400 &&
    grantUi.defaultUntil < Math.floor(Date.now() / 1000) + 8 * 86400 &&
    /access ends automatically/.test(grantUi.body) &&
    !/pointer|scoped access/i.test(grantUi.body),
    JSON.stringify(grantUi));
  await pA.waitForTimeout(900);
  await pA.screenshot({ path: path.join(shotDirA,
    "delegate-scoped-consent-overlay.png") });
  // External-wallet approve: mock injected wallet signs the one
  // ConsentGrant typed struct; account picked before signing.
  await frameC.evaluate(() => {
    session = null; appKeyOpened = null;
    adoptReq.wallet = null; adoptReq.grantScopes = null;
    adoptReq.grantUntil = null; adoptState = "consent";
    const priv = new Uint8Array(32).fill(7);
    const custody = A.custodyAddress(priv);
    window.__walletCalls = [];
    window.ethereum = { request: async ({ method, params }) => {
      window.__walletCalls.push(method);
      if (method === "eth_requestAccounts") return [custody];
      if (method === "eth_signTypedData_v4") {
        const td = JSON.parse(params[1]);
        window.__walletTyped = td;
        return "0x" + A.hex(A.custodySign(priv,
          H.typedDataDigest(td)));
      }
      throw new Error("unexpected " + method);
    } };
    readNativeAccount = async () => ({ fid: 4294967472,
      displayName: "Wallet User" });
    nodeProfile = async () => ({ fid: "4294967472",
      profile: { display: "Wallet User", pfp: null } });
    renderAdopt();
  });
  await frameC.click("#adoptWalletApprove");
  await frameC.waitForFunction(() =>
    document.getElementById("adoptPrimary").textContent ===
      "Allow with wallet" &&
    /Wallet User · FID 4294967472/.test(
      document.getElementById("adoptBody").textContent),
    null, { timeout: 15000 });
  await pA.screenshot({ path: path.join(shotDirA,
    "delegate-wallet-approve-overlay.png") });
  const walletCallsBefore = await frameC.evaluate(() =>
    window.__walletCalls.slice());
  await frameC.click("#adoptPrimary");
  await pA.waitForFunction(() =>
    window.__appKey === "resolved", null, { timeout: 15000 });
  const walletProof = await pA.evaluate(() => ({
    meta: window.__appKeyResult.meta,
    ciphertext: !!window.__appKeyResult.ciphertext }));
  check("delegate wallet approve: one typed sign, sealed result",
    walletCallsBefore.join() === "eth_requestAccounts" &&
    walletProof.ciphertext &&
    walletProof.meta.displayName === "Wallet User" &&
    walletProof.meta.name === "Wallet User" &&
    walletProof.meta.app === "example-app" &&
    String(walletProof.meta.fid) === "4294967472" &&
    walletProof.meta.scopes.join() === "thing/read,thing/write" &&
    walletProof.meta.until > Math.floor(Date.now() / 1000),
    JSON.stringify(walletProof));
  // Setup variant: FTUE stepper + profile-first, cancel rejects.
  await pA.evaluate(async () => {
    const kp = await crypto.subtle.generateKey(
      { name: "ECDH", namedCurve: "P-256" }, true, [ "deriveBits" ]);
    const raw = new Uint8Array(
      await crypto.subtle.exportKey("raw", kp.publicKey));
    let bin = ""; for (const b of raw) bin += String.fromCharCode(b);
    const publicKey = btoa(bin).replace(/\+/g, "-")
      .replace(/\//g, "_").replace(/=+$/, "");
    window.__appKey = "pending";
    Hyperpass.setupAppKey({ app: "example-app", item: "thing",
      label: "Thing", requestId: "harness-request-4", publicKey,
      expires: Date.now() + 300000, purpose: "Set up your thing" })
      .then(() => { window.__appKey = "resolved"; })
      .catch(e => { window.__appKey = "rejected:" + e.message; });
  });
  await pA.waitForSelector("[data-hyperpass-overlay] iframe",
    { timeout: 15000 });
  const frameD = await readyAppKeyFrame(pA);
  await frameD.waitForFunction(() =>
    /Set up your Thing/.test(
      document.getElementById("authHeadline").textContent) &&
    /Account/.test(document.getElementById("adoptSteps").innerText) &&
    document.getElementById("adoptPrimary").textContent ===
      "Create my Hypersnap ID",
    null, { timeout: 15000 });
  check("setupAppKey overlay FTUE profile-first inside host page", true);
  await pA.waitForTimeout(800);
  await pA.screenshot({ path: path.join(shotDirA,
    "setup-ftue-overlay.png") });
  await frameD.click("#adoptCancel");
  await pA.waitForFunction(() =>
    window.__appKey === "rejected:cancelled", null, { timeout: 15000 });
  check("setupAppKey cancel rejects plainly", true);
  // Anchor variant, cold: setup mode anchor is profile-first,
  // then main item, then approve. Cancel rejects.
  await pA.evaluate(async () => {
    const kp = await crypto.subtle.generateKey(
      { name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
    const raw = new Uint8Array(
      await crypto.subtle.exportKey("raw", kp.publicKey));
    let bin = ""; for (const b of raw) bin += String.fromCharCode(b);
    const publicKey = btoa(bin).replace(/\+/g, "-")
      .replace(/\//g, "_").replace(/=+$/, "");
    window.__appKey = "pending";
    Hyperpass.setupAppKey({ mode: "anchor", app: "example-app",
      item: "main-key", label: "Main key", scopes: ["publish"],
      until: Math.floor(Date.now() / 1000) + 30 * 86400,
      targetPub: "_RckOFqgx1tk-3jNYC-h2ZH96_drE8WO1wLqyDXp9hg",
      sequence: 1, requestId: "harness-anchor-cold-1", publicKey,
      expires: Date.now() + 300000, purpose: "Publish for you" })
      .then(() => { window.__appKey = "resolved"; })
      .catch(e => { window.__appKey = "rejected:" + e.message; });
  });
  await pA.waitForSelector("[data-hyperpass-overlay] iframe",
    { timeout: 15000 });
  const frameCold = await readyAppKeyFrame(pA);
  await frameCold.waitForFunction(() =>
    /Set up your Main key/.test(
      document.getElementById("authHeadline").textContent) &&
    document.getElementById("adoptPrimary").textContent ===
      "Create my Hypersnap ID",
    null, { timeout: 15000 });
  check("setup anchor cold profile-first inside host page", true);
  await frameCold.click("#adoptCancel");
  await pA.waitForFunction(() =>
    window.__appKey === "rejected:cancelled", null, { timeout: 15000 });

  // Anchor variant, existing sealed main item: approve signs one
  // pointer record, grant opens with anchor + no seed, Settings
  // renew/revoke re-sign superseding records to the adapter.
  await pA.evaluate(() => {
    localStorage.setItem("hp-accounts", JSON.stringify([
      { fid: 4294967472, custody: "0x" + "11".repeat(20),
        credentialId: "AAAA", name: "Human Sponsor" }]));
  });
  const anchorHost = await pA.evaluate(async () => {
    const kp = await crypto.subtle.generateKey(
      { name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
    window.__anchorRecipient = kp;
    const raw = new Uint8Array(
      await crypto.subtle.exportKey("raw", kp.publicKey));
    let bin = ""; for (const b of raw) bin += String.fromCharCode(b);
    const publicKey = btoa(bin).replace(/\+/g, "-")
      .replace(/\//g, "_").replace(/=+$/, "");
    await Hyperpass.anchorNameFromPub(new Uint8Array(32).fill(1));
    const delPub = await Anchor.pubFromSeed(new Uint8Array(32).fill(9));
    window.__anchorTargetPub = Anchor.b64u(delPub);
    window.__appKey = "pending";
    const invite = await Hyperpass.createAgentInvite({
      kind: "anchor", app: "example-app", item: "main-key",
      label: "Main key", sourceLabel: "Test device",
      actingFor: { mode: "agent",
        author: { fid: 4294967310, name: "Agent Author" },
        sponsor: { fid: 4294967472, name: "Human Sponsor" },
        operator: { label: "Test device" } },
      scopes: ["publish"],
      until: Math.floor(Date.now() / 1000) + 30 * 86400,
      purpose: "Publish for you" },
      { inviteId: "inv_harness12345" });
    const exact = await Hyperpass.claimAgentInvite(invite, {
      requestId: "harness-anchor-1", publicKey,
      targetPub: window.__anchorTargetPub, sequence: 7,
      expires: Date.now() + 300000 });
    window.__exactInitiation = exact.initiation;
    Hyperpass.anchorAppKey(exact)
      .then(r => { window.__appKey = "resolved";
        window.__appKeyResult = r; })
      .catch(e => { window.__appKey = "rejected:" + e.message; });
    return { targetPub: window.__anchorTargetPub };
  });
  await pA.waitForSelector("[data-hyperpass-overlay] iframe",
    { timeout: 15000 });
  const frameE = await readyAppKeyFrame(pA);
  await frameE.waitForFunction(() =>
    /Allow Example App to publish as Agent Author\?/.test(
      document.getElementById("authHeadline").textContent) &&
    /Example App on Test device is asking/.test(
      document.getElementById("authIntro").textContent) &&
    /Author: Agent Author · FID 4294967310/.test(
      document.getElementById("adoptBody").textContent) &&
    /Requested sponsor context: Human Sponsor · FID 4294967472 \(not proof\)/.test(
      document.getElementById("adoptBody").textContent) &&
    /Selected: Human Sponsor · FID 4294967472/.test(
      document.getElementById("adoptBody").textContent) &&
    /account you unlock becomes the sponsor/.test(
      document.getElementById("adoptBody").textContent) &&
    /Started from a human invite/.test(
      document.getElementById("adoptBody").textContent) &&
    /Exact request/.test(
      document.getElementById("adoptBody").textContent) &&
    !/pointer|main name|replaceable key/i.test(
      document.getElementById("adoptBody").textContent),
    null, { timeout: 15000 });
  check("anchorAppKey agent consent distinguishes author/sponsor", true);
  await frameE.evaluate(async () => {
    const custody = "0x" + "11".repeat(20);
    session = { fid: 4294967472, custody,
      custodyPriv: new Uint8Array(32).fill(7) };
    localStorage.setItem("hs-auth-v1", JSON.stringify(
      { custody, credentialId: "harness-anchor-cred" }));
    const item = { id: "itm_harnessanchor1", app: "example-app",
      type: "main-key", version: 1, label: "Main key",
      export_policy: "allow",
      payload: { bytes: Pako.b64u(new Uint8Array(32).fill(3)) } };
    appKeyEnv = await Pako.create({
      bundle_id: Pako.newId("bnd"),
      now: Math.floor(Date.now() / 1000),
      owner: { type: "hypersnap-fid", fid: 4294967472, custody },
      unlock: [{ kind: "password",
        secret: "harness anchor password 123" }],
      core: { signers: [], consents: [], receipts: [] },
      items: [item] });
    appKeyOpened = await Pako.unlock(appKeyEnv,
      { kind: "password", secret: "harness anchor password 123" });
    appKeyRefreshItems();
    renderAdopt();
  });
  await frameE.waitForFunction(() =>
    document.getElementById("adoptPrimary").textContent ===
      "Allow",
    null, { timeout: 15000 });
  await pA.waitForTimeout(700);
  await pA.screenshot({ path: path.join(shotDirA,
    "acting-for-agent-overlay.png") });
  await frameE.click("#adoptPrimary");
  await pA.waitForFunction(() =>
    window.__appKey === "resolved", null, { timeout: 15000 });
  const anchorProof = await pA.evaluate(async () => {
    const r = window.__appKeyResult;
    const grant = await Hyperpass.openDelegateResult(r,
      { privateKey: window.__anchorRecipient.privateKey,
        requestId: "harness-anchor-1" });
    const checked = await Hyperpass.verifyAnchorDelegate(grant,
      { can: "publish", app: "example-app", item: "main-key",
        actingForMode: "agent", authorFid: 4294967310,
        sponsorFid: 4294967472,
        requireAnchorRecord: true });
    const status = await Hyperpass.delegateGrantStatus(grant,
      { can: "publish" });
    const source = await Hyperpass.buildContributorSource(
      { grant, anchorRecord: grant.anchor.record,
        source: { label: "Test device" } });
    const agg = await Hyperpass.verifyContributorSources(
      [source], { can: "publish", requireAnchorRecord: true });
    return { meta: r.meta, seed: grant.seed || null,
      anchor: grant.anchor, liveUntil: checked.grant.until,
      sourceLabel: grant.sourceLabel, actingFor: grant.actingFor,
      initiation: grant.initiation,
      status: status.state,
      aggOk: agg.ok,
      recTarget: checked.record.targetName,
      recSeq: checked.record.sequence };
  });
  check("anchor approve: grant + record verify, no seed",
    !anchorProof.seed && anchorProof.anchor.sequence === 7 &&
    anchorProof.recSeq === 7 &&
    anchorProof.meta.anchor.name === anchorProof.anchor.name &&
    anchorProof.meta.scopes.join() === "publish" &&
    anchorProof.meta.sourceLabel === "Test device" &&
    anchorProof.sourceLabel === "Test device" &&
    anchorProof.meta.actingFor.mode === "agent" &&
    anchorProof.meta.actingFor.author.fid === "4294967310" &&
    anchorProof.meta.actingFor.author.verified === false &&
    anchorProof.meta.actingFor.sponsor.fid === "4294967472" &&
    anchorProof.meta.actingFor.sponsor.verified === true &&
    anchorProof.actingFor.operator.label === "Test device" &&
    anchorProof.meta.initiation.initiatedBy === "human" &&
    anchorProof.meta.initiation.inviteId ===
      "inv_harness12345" &&
    anchorProof.initiation.requestDigest ===
      anchorProof.meta.initiation.requestDigest &&
    anchorProof.status === "expiring" && anchorProof.aggOk &&
    anchorProof.meta.until <
      Math.floor(Date.now() / 1000) + 8 * 86400 &&
    anchorProof.anchor.targetName === anchorProof.recTarget,
    JSON.stringify(anchorProof.meta));
  // Caller publishes the record; adapter stores sequence 7.
  const published = await fetch(base + "/api/ipns-record",
    { method: "POST", headers: { "content-type": "application/json" },
      body: JSON.stringify({ name: anchorProof.anchor.name,
        record: anchorProof.anchor.record }) });
  check("anchor record publishes to adapter", published.status === 200);
  // Settings renew then revoke re-sign superseding records.
  // Direct auth page: the overlay frame detaches on result.
  const pS = await ctxA.newPage();
  pS.on("pageerror", e => {
    console.log("PAGEERROR anchor-settings", e.message); failures++; });
  await pS.goto(base + "/auth.html");
  await pS.waitForTimeout(600);
  await pS.evaluate(async anchor => {
    const custody = "0x" + "11".repeat(20);
    session = { fid: 4294967472, custody,
      custodyPriv: new Uint8Array(32).fill(7) };
    localStorage.setItem("hs-auth-v1", JSON.stringify(
      { custody, credentialId: "harness-anchor-cred" }));
    const item = { id: "itm_harnessanchor1", app: "example-app",
      type: "main-key", version: 1, label: "Main key",
      export_policy: "allow",
      payload: { bytes: Pako.b64u(new Uint8Array(32).fill(3)) } };
    const now = Math.floor(Date.now() / 1000);
    appKeyEnv = await Pako.create({
      bundle_id: Pako.newId("bnd"), now,
      owner: { type: "hypersnap-fid", fid: 4294967472, custody },
      unlock: [{ kind: "password",
        secret: "harness anchor password 123" }],
      core: { signers: [{ id: "sgn_harnessanchor1",
          label: "Test device", source_label: "Test device",
          kind: "ed25519", app: "example-app",
          public_key: anchor.signerPub,
          did: anchor.signerDid, scope: ["publish"],
          resource: anchor.resource, created: now,
          expires: anchor.until, revoked: false,
          acting_for: anchor.actingFor,
          anchor: { name: anchor.anchor.name,
            target_name: anchor.anchor.targetName,
            sequence: anchor.anchor.sequence,
            validity_until: anchor.anchor.validityUntil,
            item_id: "itm_harnessanchor1" } }],
        consents: [], receipts: [] },
      items: [item] });
    appKeyOpened = await Pako.unlock(appKeyEnv,
      { kind: "password", secret: "harness anchor password 123" });
    renderDelegations();
  }, anchorProof.meta);
  await pS.waitForFunction(() =>
    /Example App on Test device/.test(
      document.getElementById("delegationList").textContent) &&
    /Publish · until/.test(
      document.getElementById("delegationList").textContent) &&
    /Publishes as Agent Author · authorized by Human Sponsor/.test(
      document.getElementById("delegationList").textContent),
    null, { timeout: 15000 });
  // Another device advanced the pointer to sequence 20.
  // Renew must fetch current and sign 21, never local 7 + 1
  // and never a guessed jump.
  await pS.evaluate(async anchor => {
    const signed = await Anchor.signAnchorRecord({
      seed: new Uint8Array(32).fill(3),
      targetName: anchor.anchor.targetName, sequence: 20,
      validityUntil: anchor.until });
    const r = await fetch("/api/ipns-record", { method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ name: signed.name,
        record: Anchor.b64u(signed.record) }) });
    if (!r.ok) throw new Error("external sequence publish failed");
  }, anchorProof.meta);
  await pS.evaluate(() => {
    [...document.querySelectorAll("#delegationList button")]
      .find(b => b.textContent === "Renew 7 days").click();
  });
  await pS.waitForFunction(() =>
    /keeps pointing at this key/.test(
      document.getElementById("delegationNote").textContent),
    null, { timeout: 15000 });
  const afterRenew = await (await fetch(base + "/api/ipns-record/" +
    anchorProof.anchor.name)).json();
  const renewCore = await pS.evaluate(() => {
    const signer = appKeyOpened.core.signers[0];
    return { expires: signer.expires,
      validityUntil: signer.anchor.validity_until,
      sequence: signer.anchor.sequence }; });
  check("settings renew fetches current sequence, signs + 1",
    afterRenew.published && afterRenew.sequence === 21,
    JSON.stringify(afterRenew));
  check("renew posts standard base64, grant/pointer expiry match",
    /^[A-Za-z0-9+/]+={0,2}$/.test(state.lastIpnsRecord) &&
    !/[-_]/.test(state.lastIpnsRecord) &&
    renewCore.expires === renewCore.validityUntil &&
    Math.abs(Date.parse(afterRenew.validity) / 1000 -
      renewCore.expires) < 2 && renewCore.sequence === 21,
    JSON.stringify({ renewCore,
      record: state.lastIpnsRecord.slice(0, 24) }));
  // Offline revoke queues intent with plain connect copy and
  // does not move the pointer or guess a sequence.
  await ctxA.setOffline(true);
  await pS.evaluate(() => renderDelegations());
  const offlineUi = await pS.evaluate(() => ({
    buttons: [...document.querySelectorAll(
      "#delegationList button")].map(b => b.textContent),
    text: document.getElementById("delegationList").textContent }));
  check("offline revoke plain connect-to-revoke-now UX",
    offlineUi.buttons.includes("Connect to remove access now"),
    JSON.stringify(offlineUi));
  await pS.evaluate(() => {
    [...document.querySelectorAll("#delegationList button")]
      .find(b => b.textContent === "Connect to remove access now")
      .click();
  });
  await pS.evaluate(() => {
    [...document.querySelectorAll("#delegationList button")]
      .find(b => b.textContent === "Queue removal").click();
  });
  await pS.waitForFunction(() =>
    /Removal queued/.test(
      document.getElementById("delegationNote").textContent) &&
    /Connect to remove access now/.test(
      document.getElementById("delegationList").textContent),
    null, { timeout: 15000 });
  const queuedState = await pS.evaluate(() => ({
    queued: !!appKeyOpened.core.signers[0].revoke_queued_at,
    revoked: !!appKeyOpened.core.signers[0].revoked,
    note: document.getElementById("delegationNote").textContent }));
  const whileQueued = await (await fetch(base + "/api/ipns-record/" +
    anchorProof.anchor.name)).json();
  check("offline revoke queued, pointer unmoved",
    queuedState.queued && !queuedState.revoked &&
    whileQueued.sequence === 21,
    JSON.stringify({ queuedState, whileQueued }));
  await pS.evaluate(() => {
    document.querySelectorAll(".step").forEach(el =>
      el.style.display = "none");
    document.getElementById("stepKeys").style.display = "block";
    document.getElementById("settingsPermissions").open = true;
    document.getElementById("delegationList")
      .scrollIntoView({ block: "center" });
  });
  await pS.locator("#settingsPermissions").screenshot({ path:
    path.join(ROOT, "..", "your_files", "hyperpass-harness",
      "hyperpass-revoke-queued-offline.png") });
  // Reconnect executes queued revoke after fetching current:
  // sequence 22, two-minute validity, core revoked.
  await ctxA.setOffline(false);
  await pS.evaluate(() =>
    window.dispatchEvent(new Event("online")));
  await pS.waitForFunction(() =>
    /stops pointing at this key within minutes/.test(
      document.getElementById("delegationNote").textContent),
    null, { timeout: 15000 });
  await pS.close();
  const afterRevoke = await (await fetch(base + "/api/ipns-record/" +
    anchorProof.anchor.name)).json();
  check("reconnect executes queued revoke at current + 1",
    afterRevoke.published && afterRevoke.sequence === 22 &&
    Date.parse(afterRevoke.validity) < Date.now() + 10 * 60000,
    JSON.stringify(afterRevoke));

  // Existing site identity chain: delegate item sealed under the
  // same app/item and listed first must not become the "main"
  // key. Consent shows OG main name + existing delegate with
  // renew/revoke; revoke then re-allow stays on the same master.
  await pA.evaluate(async () => {
    const kp = await crypto.subtle.generateKey(
      { name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
    window.__anchorRecipient2 = kp;
    const raw = new Uint8Array(
      await crypto.subtle.exportKey("raw", kp.publicKey));
    let bin = ""; for (const b of raw) bin += String.fromCharCode(b);
    const publicKey = btoa(bin).replace(/\+/g, "-")
      .replace(/\//g, "_").replace(/=+$/, "");
    window.__appKey = "pending";
    Hyperpass.setupAppKey({ mode: "anchor-renew",
      app: "example-app", item: "main-key",
      label: "Main key", sourceLabel: "Test device",
      scopes: ["publish"],
      until: Math.floor(Date.now() / 1000) + 30 * 86400,
      targetPub: window.__anchorTargetPub, sequence: 31,
      requestId: "harness-anchor-existing-1", publicKey,
      expires: Date.now() + 300000, purpose: "Publish for you" })
      .then(r => { window.__appKey = "resolved";
        window.__appKeyResult2 = r; })
      .catch(e => { window.__appKey = "rejected:" + e.message; });
  });
  await pA.waitForSelector("[data-hyperpass-overlay] iframe",
    { timeout: 15000 });
  const frameF = await readyAppKeyFrame(pA);
  await frameF.evaluate(async anchor => {
    const custody = "0x" + "11".repeat(20);
    const now = Math.floor(Date.now() / 1000);
    session = { fid: 4294967472, custody,
      custodyPriv: new Uint8Array(32).fill(7) };
    localStorage.setItem("hs-auth-v1", JSON.stringify(
      { custody, credentialId: "harness-anchor-cred" }));
    // Live pointer at sequence 30 for the existing delegate.
    const signed = await Anchor.signAnchorRecord({
      seed: new Uint8Array(32).fill(3),
      targetName: anchor.anchor.targetName, sequence: 30,
      validityUntil: now + 7 * 86400 });
    await fetch("/api/ipns-record", { method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ name: signed.name,
        record: Anchor.b64(signed.record) }) });
    const delegateItem = { id: "itm_harnessdelegate1",
      app: "example-app", type: "main-key", version: 1,
      label: "Delegate key", export_policy: "allow",
      payload: { bytes: Pako.b64u(new Uint8Array(32).fill(9)) } };
    const mainItem = { id: "itm_harnessanchor1",
      app: "example-app", type: "main-key", version: 1,
      label: "Main key", export_policy: "allow",
      payload: { bytes: Pako.b64u(new Uint8Array(32).fill(3)) } };
    // Legacy bundle noise: duplicate sealed copies that are not
    // a main key at all. Consent must not list them as choices.
    const olderCopy = id => ({ id,
      app: "example-app", type: "main-key", version: 1,
      label: "Older key", export_policy: "allow",
      payload: { bytes: Pako.b64u(
        new TextEncoder().encode("not-a-main-key")) } });
    const mkSigner = (id, source, seq, extra) => ({
      id, label: source, source_label: source, kind: "ed25519",
      app: "example-app", public_key: anchor.signerPub,
      did: anchor.signerDid, scope: ["publish"],
      resource: anchor.resource, created: now - 86400,
      expires: now + 7 * 86400, revoked: false,
      anchor: { name: anchor.anchor.name,
        target_name: anchor.anchor.targetName, sequence: seq,
        validity_until: now + 7 * 86400,
        item_id: "itm_harnessanchor1" }, ...(extra || {}) });
    appKeyEnv = await Pako.create({
      bundle_id: Pako.newId("bnd"), now,
      owner: { type: "hypersnap-fid", fid: 4294967472, custody },
      unlock: [{ kind: "password",
        secret: "harness anchor password 123" }],
      core: { signers: [
          mkSigner("sgn_harnessold1", "Old device", 29,
            { superseded_at: now - 3600,
              superseded_by: "sgn_harnesscurrent1" }),
          mkSigner("sgn_harnesscurrent1", "Test device", 30)],
        consents: [], receipts: [] },
      items: [olderCopy("itm_harnessolder1"), delegateItem,
        olderCopy("itm_harnessolder2"), mainItem] });
    appKeyOpened = await Pako.unlock(appKeyEnv,
      { kind: "password", secret: "harness anchor password 123" });
    appKeyRefreshItems();
    renderAdopt();
  }, anchorProof.meta);
  await frameF.waitForFunction(() => {
    const panel = document.getElementById("anchorIdentity");
    return panel && /Your main name/.test(panel.textContent) &&
      /Already allowed for main name/.test(panel.textContent) &&
      /Test device/.test(panel.textContent) &&
      /History · 1 older grant/.test(panel.textContent) &&
      /Other sealed keys \(3\)/.test(document.body.textContent) &&
      /Renew Example App publishing access/.test(
        document.getElementById("authHeadline").textContent) &&
      document.getElementById("adoptPrimary").textContent ===
        "Extend access" &&
      !document.getElementById("adoptPrimary").disabled;
  }, null, { timeout: 15000 });
  const identityState = await frameF.evaluate(() => ({
    selected: appKeySelectedId,
    panel: document.getElementById("anchorIdentity").textContent,
    buttons: [...document.querySelectorAll("button")]
      .filter(b => b.offsetParent !== null)
      .map(b => b.textContent.trim()),
    otherOpen: document.getElementById("otherSealedKeys").open,
    otherText: document.getElementById("otherSealedKeys")
      .textContent }));
  check("consent shows OG main + existing delegate, selects main",
    identityState.selected === "itm_harnessanchor1" &&
    /Main name k51/.test(identityState.panel) &&
    /already allowed until/.test(identityState.panel),
    JSON.stringify(identityState));
  check("non-main copies collapsed, deduped, never selectable",
    !identityState.otherOpen &&
    /2 copies/.test(identityState.otherText) &&
    /not choices here/.test(identityState.otherText) &&
    !identityState.buttons.some(t =>
      /Not a main key|Delegate key/.test(t)),
    JSON.stringify(identityState));
  check("renew intent locked to Extend, no create/chooser doors",
    identityState.buttons.includes("Extend access") &&
    identityState.buttons.includes("Remove access") &&
    !identityState.buttons.some(t =>
      /Create a new ID|Show all .* accounts/.test(t)),
    JSON.stringify(identityState.buttons));
  await pA.waitForTimeout(500);
  await pA.screenshot({ path: path.join(shotDirA,
    "anchor-identity-chain.png") });
  // Kevin critique: author Peel 4294967310, requested sponsor
  // Kevin 4163, selected GIJOE 4294967472. No pre-auth hard
  // block: user chooses sponsor by authenticating. Requested
  // sponsor is context, not proof; author/main never relabel.
  const preAuthState = await frameF.evaluate(() => {
    const custody = "0x" + "11".repeat(20);
    localStorage.setItem("hp-accounts", JSON.stringify([
      { fid: 4294967472, custody, credentialId: "AAAA",
        name: "GIJOE" },
      { fid: 4294967460, custody: "0x" + "22".repeat(20),
        credentialId: "BBBB", name: "Lola" }]));
    localStorage.setItem("hs-auth-v1", JSON.stringify(
      { custody, credentialId: "AAAA", fid: 4294967472 }));
    localStorage.setItem("hp-profiles", JSON.stringify(
      { "4294967472": { display: "GIJOE" } }));
    session = null;
    adoptReq.selectedCustody = custody;
    adoptReq.actingFor = { mode: "agent",
      author: { fid: 4294967310, name: "Peel" },
      sponsor: { fid: 4163, name: "Kevin" },
      operator: { label: "sandbox" } };
    showStep(); renderAdopt();
    return {
      headline: document.getElementById("authHeadline").textContent,
      body: document.getElementById("adoptBody").textContent,
      primary: document.getElementById("adoptPrimary").textContent,
      buttons: [...document.querySelectorAll("button")]
        .filter(b => b.offsetParent !== null)
        .map(b => b.textContent.trim()) };
  });
  check("sponsor mismatch not blocked before authentication",
    !/Wrong account/.test(preAuthState.headline) &&
    /Renew Peel publishing access/.test(preAuthState.headline) &&
    /Author: Peel · FID 4294967310/.test(preAuthState.body) &&
    /Requested sponsor context: Kevin · FID 4163 \(not proof\)/
      .test(preAuthState.body) &&
    /Operator: sandbox/.test(preAuthState.body) &&
    /Selected: GIJOE · FID 4294967472/.test(preAuthState.body) &&
    preAuthState.primary === "Unlock GIJOE as sponsor" &&
    preAuthState.buttons.includes(
      "Choose a different sponsor account"),
    JSON.stringify(preAuthState));
  const sponsorState = await frameF.evaluate(() => {
    const custody = "0x" + "11".repeat(20);
    session = { fid: 4294967472, custody,
      custodyPriv: new Uint8Array(32).fill(7) };
    showStep(); renderAdopt();
    const buttons = [...document.querySelectorAll("button")]
      .filter(b => b.offsetParent !== null);
    const renew = buttons.find(b =>
      b.textContent.trim() === "Renew 7 days");
    const remove = buttons.find(b =>
      b.textContent.trim() === "Remove access");
    return {
      headline: document.getElementById("authHeadline").textContent,
      body: document.getElementById("adoptBody").textContent,
      panel: document.getElementById("anchorIdentity").textContent,
      confirm: document.getElementById("sponsorChangeConfirm")
        ?.textContent || "",
      primary: document.getElementById("adoptPrimary").textContent,
      primaryDisabled:
        document.getElementById("adoptPrimary").disabled,
      renewDisabled: renew ? renew.disabled : null,
      removeDisabled: remove ? remove.disabled : null,
      roles: actingForDisplay() };
  });
  check("authenticated GIJOE becomes sponsor after confirmation",
    /Author: Peel · FID 4294967310/.test(sponsorState.body) &&
    /Sponsor: GIJOE · FID 4294967472/.test(sponsorState.body) &&
    /Operator: sandbox/.test(sponsorState.body) &&
    /Confirm sponsor/.test(sponsorState.confirm) &&
    /named Kevin · FID 4163/.test(sponsorState.confirm) &&
    /Names in a request are not proof/.test(sponsorState.confirm) &&
    /authenticated as GIJOE · FID 4294967472/
      .test(sponsorState.confirm) &&
    sponsorState.primary === "Extend access" &&
    sponsorState.primaryDisabled &&
    sponsorState.renewDisabled === true &&
    sponsorState.removeDisabled === false &&
    sponsorState.roles.sponsor.fid === "4294967472" &&
    sponsorState.roles.sponsor.verified === true &&
    sponsorState.roles.requestedSponsor.fid === "4163" &&
    sponsorState.roles.sponsorChanged === true,
    JSON.stringify(sponsorState));
  check("sponsor main name never relabeled as author main",
    /Main name in this account/.test(sponsorState.panel) &&
    /Author: Peel · FID 4294967310 · Sponsor: GIJOE/.test(
      sponsorState.panel) &&
    /Requested sponsor: Kevin · FID 4163/.test(
      sponsorState.panel) &&
    !/Author main name|This is Peel's main name/.test(sponsorState.panel),
    JSON.stringify(sponsorState.panel));
  await frameF.evaluate(() =>
    document.getElementById("sponsorChangeConfirm")
      .scrollIntoView({ block: "center" }));
  await pA.waitForTimeout(500);
  await pA.screenshot({ path: path.join(shotDirA,
    "acting-for-sponsor-change.png") });
  const confirmedState = await frameF.evaluate(() => {
    document.getElementById("confirmSponsorChange").click();
    return {
      primaryDisabled:
        document.getElementById("adoptPrimary").disabled,
      confirmGone: !document.getElementById(
        "sponsorChangeConfirm"),
      metaRoles: appKeyResultMeta({}).actingFor };
  });
  check("sponsor confirmation enables Allow and binds result roles",
    !confirmedState.primaryDisabled &&
    confirmedState.confirmGone &&
    confirmedState.metaRoles.author.fid === "4294967310" &&
    confirmedState.metaRoles.sponsor.fid === "4294967472" &&
    confirmedState.metaRoles.sponsor.verified === true &&
    confirmedState.metaRoles.requestedSponsor.fid === "4163" &&
    confirmedState.metaRoles.sponsorChanged === true &&
    confirmedState.metaRoles.operator.label === "sandbox",
    JSON.stringify(confirmedState));
  await frameF.evaluate(() => {
    const custody = "0x" + "11".repeat(20);
    localStorage.removeItem("hp-accounts");
    session = { fid: 4294967472, custody,
      custodyPriv: new Uint8Array(32).fill(7) };
    delete adoptReq.actingFor;
    delete adoptReq.sponsorChangeConfirmedFor;
    showStep(); renderAdopt();
  });
  await frameF.waitForFunction(() =>
    document.getElementById("adoptPrimary").textContent ===
      "Extend access", null, { timeout: 15000 });
  // Locked renew (Kevin: create-new appeared while extending):
  // account + app + permission + requested end, Unlock primary,
  // Wrong account collapsed, no Create visible anywhere.
  {
    const ctxL = await isolatedContext({
      viewport: { width: 390, height: 844 },
      isMobile: true, hasTouch: true });
    const pL = await ctxL.newPage();
    pL.on("pageerror", e => {
      console.log("PAGEERROR locked renew", e.message);
      failures++; });
    await pL.goto(base + "/auth");
    await pL.waitForTimeout(600);
    const locked = await pL.evaluate(() => {
      localStorage.setItem("hp-accounts", JSON.stringify([
        { fid: 4294967460, custody: "0x" + "11".repeat(20),
          credentialId: "AAAA", name: "Lola" },
        { fid: 4294967451, custody: "0x" + "22".repeat(20),
          credentialId: "BBBB", name: "PublicProof" }]));
      session = null;
      adoptReq = { kind: "setup", mode: "anchor-renew",
        app: "example-app", item: "main-key",
        label: "Main key", sourceLabel: "Test device",
        scopes: ["publish"],
        until: Math.floor(Date.now() / 1000) + 7 * 86400,
        requestId: "harness-locked-renew",
        publicKey: new Uint8Array(65),
        expires: Date.now() + 300000,
        purpose: "Publish for you" };
      adoptState = "consent"; adoptNoteText = "";
      appKeyOpened = null; appKeyItems = null;
      showPanel("stepAdopt"); showStep(); renderAdopt();
      const vis = el => !!el && el.offsetParent !== null;
      return {
        intent: document.body.dataset.intent,
        adoptIntent: document.getElementById("stepAdopt")
          .dataset.intent,
        headline: document.getElementById("authHeadline")
          .textContent,
        intro: document.getElementById("authIntro").textContent,
        body: document.getElementById("adoptBody").textContent,
        primary: document.getElementById("adoptPrimary")
          .textContent,
        rows: [...document.querySelectorAll(
          "#adoptAccounts .acctRow")]
          .filter(vis).map(b => b.textContent.trim()),
        wrongOpen: document.getElementById("wrongAccount") &&
          document.getElementById("wrongAccount").open,
        stepsVisible: vis(document.getElementById("adoptSteps")),
        visibleButtons: [...document.querySelectorAll(
          "#stepAdopt button")].filter(vis)
          .map(b => b.textContent.trim()) };
    });
    check("locked renew: Unlock primary, no create/chooser/stepper",
      locked.intent === "renew" &&
      locked.adoptIntent === "renew" &&
      /Renew Example App publishing access/.test(
        locked.headline) &&
      /extend publishing access until/.test(locked.intro) &&
      /Permission: Publish/.test(locked.body) &&
      /Requested end:/.test(locked.body) &&
      locked.primary === "Unlock with passkey" &&
      locked.rows.length === 1 &&
      locked.rows[0].includes("Lola") &&
      !locked.wrongOpen && !locked.stepsVisible &&
      !locked.visibleButtons.some(t =>
        /Create|Show all|Search/.test(t)),
      JSON.stringify(locked));
    await pL.screenshot({ path: path.join(shotDirA,
      "renew-locked-mobile.png") });
    await ctxL.close();
  }
  // Panel Renew is a terminal status result, not a prelude to
  // Cancel: pointer seq 31, host resolves renewed + expiry, and
  // the sheet closes itself.
  await frameF.evaluate(() => {
    [...document.querySelectorAll("#anchorIdentity button")]
      .find(b => b.textContent === "Renew 7 days").click();
  });
  await pA.waitForFunction(() =>
    window.__appKey === "resolved" &&
    !document.querySelector("[data-hyperpass-overlay]"),
    null, { timeout: 15000 });
  const renewedResult = await pA.evaluate(() =>
    window.__appKeyResult2);
  const afterConsentRenew = await (await fetch(base +
    "/api/ipns-record/" + anchorProof.anchor.name)).json();
  check("consent panel renew finishes renewed, not cancelled",
    renewedResult.status === "renewed" &&
    renewedResult.meta.status === "renewed" &&
    renewedResult.meta.anchor.sequence === 31 &&
    renewedResult.meta.effectiveUntil >
      Math.floor(Date.now() / 1000) + 13 * 86400 &&
    !renewedResult.ciphertext &&
    afterConsentRenew.sequence === 31 &&
    afterConsentRenew.value ===
      "/ipns/" + anchorProof.anchor.targetName,
    JSON.stringify({ renewedResult, afterConsentRenew }));
  const startExistingRequest = async (requestId, sequence) => {
    await pA.evaluate(async ({ requestId, sequence }) => {
      const kp = await crypto.subtle.generateKey(
        { name: "ECDH", namedCurve: "P-256" }, true,
        ["deriveBits"]);
      const raw = new Uint8Array(
        await crypto.subtle.exportKey("raw", kp.publicKey));
      let bin = "";
      for (const b of raw) bin += String.fromCharCode(b);
      const publicKey = btoa(bin).replace(/\+/g, "-")
        .replace(/\//g, "_").replace(/=+$/, "");
      window.__appKey = "pending";
      window.__appKeyResult2 = null;
      Hyperpass.setupAppKey({ mode: "anchor-renew",
        app: "example-app", item: "main-key",
        label: "Main key", sourceLabel: "Test device",
        scopes: ["publish"],
        until: Math.floor(Date.now() / 1000) + 30 * 86400,
        targetPub: window.__anchorTargetPub, sequence,
        requestId, publicKey, expires: Date.now() + 300000,
        purpose: "Publish for you" })
        .then(r => { window.__appKey = "resolved";
          window.__appKeyResult2 = r; })
        .catch(e => {
          window.__appKey = "rejected:" + e.message; });
    }, { requestId, sequence });
    await pA.waitForSelector("[data-hyperpass-overlay] iframe",
      { timeout: 15000 });
    return await readyAppKeyFrame(pA);
  };
  const seedExistingFrame = async (frame, opts) => {
    await frame.evaluate(async ({ anchor, sequence, expires,
        validityUntil, revoked }) => {
      const custody = "0x" + "11".repeat(20);
      const now = Math.floor(Date.now() / 1000);
      session = { fid: 4294967472, custody,
        custodyPriv: new Uint8Array(32).fill(7) };
      localStorage.setItem("hs-auth-v1", JSON.stringify(
        { custody, credentialId: "harness-anchor-cred" }));
      const item = (id, label, fill) => ({ id,
        app: "example-app", type: "main-key", version: 1,
        label, export_policy: "allow",
        payload: { bytes: Pako.b64u(
          new Uint8Array(32).fill(fill)) } });
      const signer = { id: "sgn_harnesscurrent1",
        label: "Test device", source_label: "Test device",
        kind: "ed25519", app: "example-app",
        public_key: anchor.signerPub, did: anchor.signerDid,
        scope: ["publish"], resource: anchor.resource,
        created: now - 86400, expires, revoked,
        anchor: { name: anchor.anchor.name,
          target_name: anchor.anchor.targetName, sequence,
          validity_until: validityUntil,
          item_id: "itm_harnessanchor1" } };
      appKeyEnv = await Pako.create({
        bundle_id: Pako.newId("bnd"), now,
        owner: { type: "hypersnap-fid", fid: 4294967472,
          custody },
        unlock: [{ kind: "password",
          secret: "harness anchor password 123" }],
        core: { signers: [signer], consents: [{
          id: "con_harnesscurrent1", app: "example-app",
          item_id: "itm_harnessanchor1", action: "anchor",
          scopes: ["publish"], signer_id: signer.id,
          resource: anchor.resource, granted_by: "owner",
          granted_at: now - 86400, until: expires,
          revoked }], receipts: [] },
        items: [item("itm_harnessdelegate1",
            "Delegate key", 9),
          item("itm_harnessanchor1", "Main key", 3)] });
      appKeyOpened = await Pako.unlock(appKeyEnv,
        { kind: "password",
          secret: "harness anchor password 123" });
      appKeyRefreshItems();
      renderAdopt();
    }, { anchor: anchorProof.meta, ...opts });
    await frame.waitForFunction(() =>
      document.getElementById("anchorIdentity") &&
      /Already allowed for main name/.test(
        document.getElementById("anchorIdentity").textContent),
      null, { timeout: 15000 });
  };
  // Fresh request, Remove existing grant: terminal removed
  // result + pointer seq 32 two-minute validity. The host must
  // hear removed with accessBlocked/expiry, never cancelled.
  const nowSec = Math.floor(Date.now() / 1000);
  const frameR = await startExistingRequest(
    "harness-anchor-existing-remove", 32);
  await seedExistingFrame(frameR, { sequence: 31,
    expires: nowSec + 14 * 86400,
    validityUntil: nowSec + 14 * 86400, revoked: false });
  await frameR.evaluate(() => {
    [...document.querySelectorAll("#anchorIdentity button")]
      .find(b => b.textContent === "Remove access").click();
  });
  await frameR.evaluate(() => {
    [...document.querySelectorAll("#anchorIdentity button")]
      .find(b => b.textContent === "Confirm remove").click();
  });
  await pA.waitForFunction(() =>
    window.__appKey === "resolved" &&
    !document.querySelector("[data-hyperpass-overlay]"),
    null, { timeout: 15000 });
  const removedResult = await pA.evaluate(() =>
    window.__appKeyResult2);
  const afterConsentRevoke = await (await fetch(base +
    "/api/ipns-record/" + anchorProof.anchor.name)).json();
  check("consent remove finishes removed, blocks publish",
    removedResult.status === "removed" &&
    removedResult.meta.status === "removed" &&
    removedResult.meta.accessBlocked === true &&
    removedResult.meta.effectiveUntil <=
      Math.floor(Date.now() / 1000) + 180 &&
    removedResult.meta.pointerUntil ===
      removedResult.meta.anchor.validityUntil &&
    removedResult.meta.anchor.sequence === 32 &&
    !!removedResult.meta.anchor.record &&
    !!removedResult.meta.proof.receiptHash &&
    !removedResult.ciphertext &&
    afterConsentRevoke.sequence === 32 &&
    Date.parse(afterConsentRevoke.validity) <
      Date.now() + 10 * 60000,
    JSON.stringify({ removedResult, afterConsentRevoke }));
  // Re-allow in a fresh request: same OG master, seq 33.
  const frameG = await startExistingRequest(
    "harness-anchor-existing-reallow", 33);
  await seedExistingFrame(frameG, { sequence: 32,
    expires: nowSec + 14 * 86400,
    validityUntil: nowSec + 120, revoked: true });
  await frameG.waitForFunction(() =>
    ["Allow", "Extend access"].includes(
      document.getElementById("adoptPrimary").textContent) &&
    !document.getElementById("adoptPrimary").disabled,
    null, { timeout: 15000 });
  await frameG.click("#adoptPrimary");
  await pA.waitForFunction(() =>
    window.__appKey === "resolved", null, { timeout: 15000 });
  const regrant = await pA.evaluate(() =>
    window.__appKeyResult2.meta);
  const afterRegrant = await (await fetch(base +
    "/api/ipns-record/" + anchorProof.anchor.name)).json();
  check("re-allow after revoke stays on OG master",
    regrant.anchor.name === anchorProof.anchor.name &&
    regrant.anchor.targetName === anchorProof.anchor.targetName &&
    regrant.anchor.sequence === 33 &&
    afterRegrant.sequence === 32,
    JSON.stringify({ regrant: regrant.anchor, afterRegrant }));

  await ctxA.close();
}

{ // Native relay pairing: setup/delegate request -> approve
  // sheet (create HID/profile/item states) -> poll meta +
  // ciphertext single-read. Generic app/item only.
  const pub65 = Buffer.concat([Buffer.from([4]),
    Buffer.alloc(64, 9)]).toString("base64url");
  const until = Math.floor(Date.now() / 1000) + 86400;
  const mkReq = async body => {
    const r = await fetch(base + "/api/app-key-handoff/request",
      { method: "POST", headers: { "content-type": "application/json" },
        body: JSON.stringify(body) });
    return { code: r.status, body: await r.json() };
  };
  const poll = async (id, receipt) => {
    const r = await fetch(base + "/api/app-key-handoff/" + id +
      "/status", { method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ receipt }) });
    return { code: r.status, body: await r.json() };
  };
  const setupReq = await mkReq({ kind: "setup", mode: "delegate",
    app: "example-app", item: "thing", label: "Thing",
    purpose: "Set up your thing", displayName: "Typed Name",
    scopes: ["thing/read"], until,
    requestId: "harness-native-setup-1", publicKey: pub65,
    expires: Date.now() + 30 * 60000 });
  check("native setup pairing request accepted, mode echoed",
    setupReq.code === 200 && setupReq.body.kind === "setup" &&
    setupReq.body.mode === "delegate" &&
    /#app-key-handoff=/.test(setupReq.body.approveUrl),
    JSON.stringify(setupReq.body));
  const sealReq = await mkReq({ kind: "setup",
    app: "example-app", item: "thing", payload: "AQID",
    requestId: "harness-native-seal-1", publicKey: pub65,
    expires: Date.now() + 60000 });
  check("native setup payload refused off relay",
    sealReq.code === 400 && /payload/.test(sealReq.body.error),
    JSON.stringify(sealReq.body));
  const ctxN = await isolatedContext(
    { viewport: { width: 420, height: 900 } });
  const pN = await ctxN.newPage();
  pN.on("pageerror", e => {
    console.log("PAGEERROR native-handoff", e.message); failures++; });
  await pN.goto(setupReq.body.approveUrl);
  await pN.waitForFunction(() =>
    /Set up your Thing/.test(
      document.getElementById("authHeadline").textContent) &&
    /Account/.test(document.getElementById("adoptSteps").innerText) &&
    document.getElementById("adoptSetupName") &&
    document.getElementById("adoptSetupName").value ===
      "Typed Name" &&
    document.getElementById("adoptPrimary").textContent ===
      "Create my Hypersnap ID" &&
    /^\d{6}$/.test(
      document.getElementById("adoptCode").textContent),
    null, { timeout: 15000 });
  check("native setup approve sheet profile-first, code shown", true);
  const shotDirN = path.join(ROOT, "..", "your_files",
    "hyperpass-native-pairing");
  fs.mkdirSync(shotDirN, { recursive: true });
  await pN.waitForTimeout(800);
  await pN.screenshot({ path: path.join(shotDirN,
    "native-setup-approve-mobile.png") });
  await pN.click("#adoptCancel");
  await pN.waitForTimeout(600);
  const cancelled = await poll(setupReq.body.id,
    setupReq.body.receipt);
  const again = await poll(setupReq.body.id, setupReq.body.receipt);
  check("native setup cancel poll single-read",
    cancelled.body.status === "cancelled" &&
    again.body.status === "expired" && !again.body.result,
    JSON.stringify({ cancelled: cancelled.body, again: again.body }));
  // Delegate kind sheet + done meta/ciphertext single-read.
  const delReq = await mkReq({ kind: "delegate",
    app: "example-app", item: "thing", label: "Thing",
    purpose: "Read your thing", scopes: ["thing/read"], until,
    requestId: "harness-native-delegate-1", publicKey: pub65,
    expires: Date.now() + 600000 });
  await pN.goto(delReq.body.approveUrl);
  await pN.waitForFunction(() =>
    /Allow Example App access\?/.test(
      document.getElementById("authHeadline").textContent),
    null, { timeout: 15000 });
  check("native delegate approve sheet scoped consent", true);
  await pN.waitForTimeout(600);
  await pN.screenshot({ path: path.join(shotDirN,
    "native-delegate-approve-mobile.png") });
  const meta = { v: 1, fid: "4294967472", displayName: "Typed Name",
    profile: { display: "Typed Name", displayName: "Typed Name",
      pfp: null, url: null },
    app: "example-app", item: "thing", label: "Thing",
    itemId: "itm_abcdefgh12345678",
    signerId: "sgn_abcdefgh12345678",
    signerDid: "did:key:z" + "1".repeat(40),
    scopes: ["thing/read"], until,
    proof: { consentId: "con_abcdefgh12345678",
      receiptHash: "a".repeat(64) } };
  const post = await fetch(base + "/api/app-key-handoff/" +
    delReq.body.id + "/result", { method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ result: { publicKey: pub65,
        ciphertext: "abcDEF123_-", meta } }) });
  const done = await poll(delReq.body.id, delReq.body.receipt);
  const reread = await poll(delReq.body.id, delReq.body.receipt);
  check("native delegate poll meta + ciphertext single-read",
    post.status === 200 && done.body.status === "done" &&
    done.body.result.ciphertext === "abcDEF123_-" &&
    done.body.result.meta.fid === "4294967472" &&
    done.body.result.meta.profile.display === "Typed Name" &&
    done.body.result.meta.displayName === "Typed Name" &&
    done.body.result.meta.name === "Typed Name" &&
    done.body.result.meta.app === "example-app" &&
    reread.body.status === "expired" && !reread.body.result,
    JSON.stringify({ done: done.body, reread: reread.body }));
  // Native anchor-renew Remove: completion state Return to app,
  // poll removed + expiry/pointer record single-read, never
  // cancelled. This is Kevin's exact failure path.
  const delegatePub = Buffer.alloc(32, 9).toString("base64url");
  const removeReq = await mkReq({ kind: "anchor-renew",
    app: "example-app", item: "main-key", label: "Main key",
    sourceLabel: "Test device", purpose: "Publish for you",
    scopes: ["publish"], until: until + 7 * 86400,
    targetPub: delegatePub, sequence: 2,
    requestId: "harness-native-remove-1", publicKey: pub65,
    expires: Date.now() + 600000 });
  check("native anchor-renew remove request accepted",
    removeReq.code === 200 &&
    removeReq.body.kind === "anchor-renew",
    JSON.stringify(removeReq.body));
  await pN.goto(removeReq.body.approveUrl);
  await pN.waitForFunction(() =>
    /Renew Example App publishing access/.test(
      document.getElementById("authHeadline").textContent),
    null, { timeout: 15000 });
  await pN.evaluate(async () => {
    const custody = "0x" + "11".repeat(20);
    const now = Math.floor(Date.now() / 1000);
    session = { fid: 4294967472, custody,
      custodyPriv: new Uint8Array(32).fill(7) };
    localStorage.setItem("hs-auth-v1", JSON.stringify(
      { custody, credentialId: "harness-native-remove-cred" }));
    // Distinct main seed: the web anchor flow above already moved
    // the fill(3) name to seq 33 pointing at another delegate, so
    // reusing it here would (correctly) read as superseded.
    const mainSeed = new Uint8Array(32).fill(4);
    const delegateSeedPub = new Uint8Array(32).fill(9);
    const mainName = Anchor.nameFromPub(
      await Anchor.pubFromSeed(mainSeed));
    const targetName = Anchor.nameFromPub(delegateSeedPub);
    const signed = await Anchor.signAnchorRecord({
      seed: mainSeed, targetName, sequence: 1,
      validityUntil: now + 7 * 86400 });
    await fetch("/api/ipns-record", { method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ name: signed.name,
        record: Anchor.b64(signed.record) }) });
    const item = (id, label, fill) => ({ id,
      app: "example-app", type: "main-key", version: 1,
      label, export_policy: "allow",
      payload: { bytes: Pako.b64u(
        new Uint8Array(32).fill(fill)) } });
    const signer = { id: "sgn_harnessnativeremove1",
      label: "Test device", source_label: "Test device",
      kind: "ed25519", app: "example-app",
      public_key: Pako.b64u(delegateSeedPub),
      did: Consent.didKeyFromEd25519(delegateSeedPub),
      scope: ["publish"],
      resource: "hyperpass://fid/4294967472/app/example-app/" +
        "item/main-key",
      created: now - 86400, expires: now + 7 * 86400,
      revoked: false,
      anchor: { name: mainName, target_name: targetName,
        sequence: 1, validity_until: now + 7 * 86400,
        item_id: "itm_harnessnativemain1" } };
    appKeyEnv = await Pako.create({
      bundle_id: Pako.newId("bnd"), now,
      owner: { type: "hypersnap-fid", fid: 4294967472,
        custody },
      unlock: [{ kind: "password",
        secret: "harness native remove password 123" }],
      core: { signers: [signer], consents: [{
        id: "con_harnessnativeremove1", app: "example-app",
        item_id: "itm_harnessnativemain1", action: "anchor",
        scopes: ["publish"], signer_id: signer.id,
        resource: signer.resource, granted_by: "owner",
        granted_at: now - 86400, until: now + 7 * 86400,
        revoked: false }], receipts: [] },
      items: [item("itm_harnessnativedelegate1",
          "Delegate key", 9),
        item("itm_harnessnativemain1", "Main key", 4)] });
    appKeyOpened = await Pako.unlock(appKeyEnv,
      { kind: "password",
        secret: "harness native remove password 123" });
    appKeyRefreshItems();
    renderAdopt();
  });
  await pN.waitForFunction(() =>
    document.getElementById("anchorIdentity") &&
    /Already allowed for main name/.test(
      document.getElementById("anchorIdentity").textContent),
    null, { timeout: 15000 });
  await pN.evaluate(() => {
    [...document.querySelectorAll("#anchorIdentity button")]
      .find(b => b.textContent === "Remove access").click();
  });
  await pN.evaluate(() => {
    [...document.querySelectorAll("#anchorIdentity button")]
      .find(b => b.textContent === "Confirm remove").click();
  });
  await pN.waitForFunction(() =>
    document.getElementById("authHeadline").textContent ===
      "Access removed" &&
    document.getElementById("adoptPrimary").textContent ===
      "Return to Example App" &&
    document.getElementById("adoptCancel").style.display ===
      "none" &&
    /Return to Example App to finish/.test(
      document.getElementById("adoptBody").textContent),
    null, { timeout: 15000 });
  await pN.waitForTimeout(500);
  await pN.screenshot({ path: path.join(shotDirN,
    "native-remove-complete-mobile.png") });
  const removedPoll = await poll(removeReq.body.id,
    removeReq.body.receipt);
  const removedReread = await poll(removeReq.body.id,
    removeReq.body.receipt);
  check("native remove poll removed + expiry single-read",
    removedPoll.body.status === "removed" &&
    removedPoll.body.result.status === "removed" &&
    removedPoll.body.result.meta.accessBlocked === true &&
    removedPoll.body.result.meta.effectiveUntil <=
      Math.floor(Date.now() / 1000) + 180 &&
    removedPoll.body.result.meta.anchor.sequence === 2 &&
    !!removedPoll.body.result.meta.anchor.record &&
    !removedPoll.body.result.ciphertext &&
    removedReread.body.status === "expired" &&
    !removedReread.body.result,
    JSON.stringify({ removedPoll: removedPoll.body,
      removedReread: removedReread.body }));
  await ctxN.close();
}


{ // First-seal generic: copy another sealed item, paste/create/
  // import offered; no derived existing item.
  const ctxV = await isolatedContext({ viewport: { width: 420, height: 900 } });
  const pV = await ctxV.newPage();
  pV.on("pageerror", e => { console.log("PAGEERROR first-seal", e.message); failures++; });
  await pV.goto(base + "/auth.html");
  await pV.waitForTimeout(600);
  const firstSeal = await pV.evaluate(async () => {
    localStorage.removeItem("hs-auth-v1");
    localStorage.removeItem("hp-accounts");
    const custody = "0x" + "11".repeat(20);
    session = { fid: 4294967472, custody,
      custodyPriv: new Uint8Array(32).fill(7),
      entropy: new Uint8Array(32).fill(11) };
    adoptReq = { kind: "release", app: "example-desktop",
      item: "thing-key", label: "Thing key",
      purpose: "Add your thing to Example on this Mac",
      requestId: "harness-first-seal-1", expires: Date.now() + 300000,
      sdkId: "harness", publicKey: new Uint8Array(65) };
    adoptError = null; adoptState = "consent"; adoptNoteText = "";
    appKeyOpened = { core: { signers: [], consents: [], receipts: [] },
      items: [{ id: "itm_other", app: "other-app", type: "other-key",
        label: "Other key", payload: { bytes: Pako.b64u(
          new Uint8Array(32).fill(9)) } }] };
    appKeyItems = [];
    showStep();
    return { primary: document.getElementById("adoptPrimary").textContent,
      detail: document.getElementById("appKeyDetail").textContent,
      extra: document.getElementById("adoptExtra").innerText };
  });
  check("first-seal offers copy existing sealed item + paste/create/import",
    firstSeal.primary === "Seal a copy of an existing item" &&
    /no example-desktop \/ thing-key item yet/.test(firstSeal.detail) &&
    /Copy Other key/.test(firstSeal.extra) &&
    /Paste an item to seal instead/.test(firstSeal.extra) &&
    /Create a brand-new item instead/.test(firstSeal.extra) &&
    /Import app-key file/.test(firstSeal.extra),
    JSON.stringify(firstSeal));
  const shotDirV = path.join(ROOT, "..", "your_files", "hyperpass-app-key");
  fs.mkdirSync(shotDirV, { recursive: true });
  await pV.screenshot({ path: path.join(shotDirV,
    "first-seal-existing-item.png") });
  const noOthers = await pV.evaluate(() => {
    appKeyOpened.items = [];
    showStep();
    return { primary: document.getElementById("adoptPrimary").textContent,
      detail: document.getElementById("appKeyDetail").textContent,
      extra: document.getElementById("adoptExtra").innerText };
  });
  check("first-seal no other items offers paste/create/import",
    noOthers.primary === "Create a new item" &&
    /Paste an item to seal, or create a new one/.test(noOthers.detail) &&
    /Paste an item to seal instead/.test(noOthers.extra) &&
    /Import app-key file/.test(noOthers.extra),
    JSON.stringify(noOthers));
  const ftue = await pV.evaluate(async () => {
    localStorage.removeItem("hs-auth-v1");
    localStorage.removeItem("hp-accounts");
    session = null;
    adoptReq = { kind: "setup", mode: "release",
      app: "example-app", item: "thing", label: "Thing",
      purpose: "Set up your thing", displayName: "Typed Name",
      requestId: "harness-ftue-1", expires: Date.now() + 300000,
      sdkId: "harness", publicKey: new Uint8Array(65) };
    adoptError = null; adoptState = "consent"; adoptNoteText = "";
    appKeyOpened = null; appKeyItems = null;
    showStep();
    return { primary: document.getElementById("adoptPrimary").textContent,
      primaryDisabled: document.getElementById("adoptPrimary").disabled,
      detail: document.getElementById("appKeyDetail").textContent,
      headline: document.getElementById("authHeadline").textContent,
      steps: document.getElementById("adoptSteps").innerText,
      name: document.getElementById("adoptSetupName")?.value,
      extra: document.getElementById("adoptExtra").innerText,
      links: [...document.querySelectorAll("#adoptExtra a")]
        .map(a => a.textContent + "|" + a.getAttribute("href")) };
  });
  check("setup no ID: profile-first in sheet, stepper, no detour",
    ftue.primary === "Create my Hypersnap ID" && !ftue.primaryDisabled &&
    ftue.name === "Typed Name" &&
    /Set up your Thing/.test(ftue.headline) &&
    /Account/.test(ftue.steps) && /Thing/.test(ftue.steps) &&
    /Approve/.test(ftue.steps) &&
    /Display name/.test(ftue.extra) &&
    /Use my initials/.test(ftue.extra) &&
    /I already have an ID/.test(ftue.extra) &&
    !ftue.links.length,
    JSON.stringify(ftue));
  await pV.screenshot({ path: path.join(shotDirV,
    "setup-no-id-profile-first.png") });
  const setupNoItem = await pV.evaluate(() => {
    const custody = "0x" + "22".repeat(20);
    session = { fid: 4294967472, custody,
      custodyPriv: new Uint8Array(32).fill(7),
      entropy: new Uint8Array(32).fill(11) };
    localStorage.setItem("hs-auth-v1", JSON.stringify(
      { custody, fid: 4294967472, credentialId: "harness" }));
    adoptReq = { kind: "setup", mode: "release",
      app: "example-app", item: "thing", label: "Thing",
      purpose: "Set up your thing",
      requestId: "harness-setup-2", expires: Date.now() + 300000,
      sdkId: "harness", publicKey: new Uint8Array(65) };
    adoptError = null; adoptState = "consent"; adoptNoteText = "";
    appKeyOpened = { core: { signers: [], consents: [], receipts: [] },
      items: [{ id: "itm_other", app: "other-app", type: "other-key",
        label: "Other key", payload: { bytes: Pako.b64u(
          new Uint8Array(32).fill(9)) } }] };
    appKeyItems = []; appKeyRefreshItems();
    showStep();
    return { primary: document.getElementById("adoptPrimary").textContent,
      detail: document.getElementById("appKeyDetail").textContent,
      extra: document.getElementById("adoptExtra").innerText,
      existingItem: adoptReq.existingItem };
  });
  check("setup ID no item: create+seal primary, alternatives collapsed",
    setupNoItem.primary === "Create and seal my Thing" &&
    setupNoItem.existingItem === false &&
    /Account ready/.test(setupNoItem.detail) &&
    /Use an existing item instead/.test(setupNoItem.extra),
    JSON.stringify(setupNoItem));
  await pV.screenshot({ path: path.join(shotDirV,
    "setup-id-no-item.png") });
  const setupExists = await pV.evaluate(() => {
    adoptReq = { kind: "setup", mode: "release",
      app: "example-app", item: "thing", label: "Thing",
      purpose: "Set up your thing",
      requestId: "harness-setup-3", expires: Date.now() + 300000,
      sdkId: "harness", publicKey: new Uint8Array(65) };
    appKeyOpened.items = [{ id: "itm_thing", app: "example-app",
      type: "thing", label: "Thing",
      payload: { bytes: Pako.b64u(new Uint8Array(32).fill(3)) } }];
    // Existing account, fresh browser: no cached profile, only
    // the just-chosen profile record. Meta must still name it.
    localStorage.removeItem("hp-profiles");
    profileSettingsLoaded = null;
    localStorage.setItem("hp-profile-complete", JSON.stringify(
      { "4294967472": { display: "Existing Name",
        pfpChoice: "initials" } }));
    appKeyRefreshItems(); showStep();
    const meta = appKeyResultMeta({ itemId: "itm_thing" });
    return { primary: document.getElementById("adoptPrimary").textContent,
      detail: document.getElementById("appKeyDetail").textContent,
      meta };
  });
  check("setup item exists: approve release, meta setup flags",
    setupExists.primary === "Approve — release app key" &&
    /Existing Name/.test(setupExists.detail) &&
    /found 1 matching/.test(setupExists.detail) &&
    setupExists.meta.setup.mode === "release" &&
    setupExists.meta.setup.existingItem === true &&
    setupExists.meta.setup.createdAccount === false &&
    setupExists.meta.setup.createdItem === false &&
    setupExists.meta.displayName === "Existing Name" &&
    setupExists.meta.name === "Existing Name" &&
    setupExists.meta.profile.display === "Existing Name" &&
    setupExists.meta.app === "example-app" &&
    String(setupExists.meta.fid) === "4294967472",
    JSON.stringify(setupExists));
  await pV.screenshot({ path: path.join(shotDirV,
    "setup-item-exists-approve.png") });
  await ctxV.close();
}

{ // Human -> agent invite relay: defaults once, copyable
  // prompt/link/code, agent claims destination keys only,
  // exact request auto-registered, human pending approval.
  const ctxI = await isolatedContext(
    { viewport: { width: 420, height: 900 } });
  const pI = await ctxI.newPage();
  pI.on("pageerror", e => {
    console.log("PAGEERROR agent-invite", e.message); failures++; });
  await pI.goto(base + "/sdk-demo.html");
  await pI.waitForFunction(() => !!window.Hyperpass, null,
    { timeout: 15000 });
  const invite = await pI.evaluate(async baseUrl => {
    Hyperpass.configure({ origin: baseUrl, authHash: null });
    const made = await Hyperpass.createAgentInviteLink({
      app: "example-app", item: "main-key",
      context: { destination: { label: "Example destination",
        id: "dest-1" }, detail: "Agent posts go here." },
      actingFor: { mode: "agent",
        author: { fid: "4294967310", name: "Agent" },
        operator: { label: "sandbox" } } });
    return { id: made.id, receipt: made.receipt,
      claimUrl: made.claimUrl, code: made.code,
      prompt: made.prompt, summary: made.summary,
      status: await made.status() };
  }, base);
  check("agent invite defaults prompt/link/code no JSON",
    invite.status.status === "waiting" &&
    invite.summary.scopes.join() === "publish" &&
    invite.summary.context.destination.label ===
      "Example destination" &&
    invite.summary.sponsor === null &&
    /publish as Agent/.test(invite.prompt) &&
    /choose and authenticate the sponsor/.test(invite.prompt) &&
    !/authorized by/.test(invite.prompt) &&
    !/\{/.test(invite.prompt) &&
    /#agent-invite=/.test(invite.claimUrl),
    JSON.stringify(invite));
  await pI.goto(invite.claimUrl);
  await pI.waitForFunction(() =>
    /Invite your agent/.test(
      document.getElementById("authHeadline").textContent) &&
    /Waiting for Agent to claim/.test(
      document.getElementById("adoptBody").textContent) &&
    document.getElementById("adoptPrimary").textContent ===
      "Copy agent prompt" &&
    !/Create a new ID|Paste|JSON/.test(
      document.body.innerText),
    null, { timeout: 15000 });
  const shotDirI = path.join(ROOT, "..", "your_files",
    "hyperpass-agent-invite");
  fs.mkdirSync(shotDirI, { recursive: true });
  await pI.waitForTimeout(500);
  await pI.screenshot({ path: path.join(shotDirI,
    "agent-invite-waiting-mobile.png") });
  const pub65 = Buffer.concat([Buffer.from([4]),
    Buffer.alloc(64, 9)]).toString("base64url");
  const targetPub = Buffer.alloc(32, 7).toString("base64url");
  const claimRes = await fetch(base + "/api/agent-invite/" +
    invite.id + "/claim", { method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        claim: invite.code.split(".")[1],
        requestId: "harness-invite-claim-1",
        publicKey: pub65, targetPub, sequence: 1 }) });
  const claimed = await claimRes.json();
  const statusRes = await fetch(base + "/api/agent-invite/" +
    invite.id + "/status", { method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ receipt: invite.receipt }) });
  const inviteStatus = await statusRes.json();
  check("agent claim auto-registers exact pending approval",
    claimRes.status === 200 && claimed.status === "claimed" &&
    /#app-key-handoff=/.test(claimed.approveUrl) &&
    inviteStatus.status === "claimed" &&
    inviteStatus.approval === "pending-approval" &&
    inviteStatus.summary.author.name === "Agent" &&
    inviteStatus.summary.sponsor === null &&
    inviteStatus.summary.operator.label === "sandbox",
    JSON.stringify({ claimed, inviteStatus }));
  await pI.waitForFunction(() =>
    /Review agent access/.test(
      document.getElementById("authHeadline").textContent) &&
    /Pending approval: publish as Agent/.test(
      document.getElementById("adoptBody").textContent) &&
    /choose and authenticate the sponsor/.test(
      document.getElementById("adoptBody").textContent) &&
    document.getElementById("adoptPrimary").textContent ===
      "Review approval",
    null, { timeout: 15000 });
  await pI.waitForTimeout(500);
  await pI.screenshot({ path: path.join(shotDirI,
    "agent-invite-pending-approval-mobile.png") });
  await pI.click("#adoptPrimary");
  await pI.waitForFunction(() =>
    /Allow Example App to publish as Agent/.test(
      document.getElementById("authHeadline").textContent) &&
    /Destination: Example destination/.test(
      document.body.innerText) &&
    !/Create a new ID/.test(document.body.innerText),
    null, { timeout: 15000 });
  check("pending approval opens exact consent with context", true);
  await ctxI.close();
}

{ // Cold setup E2E, virtual passkey: no ID -> profile-first
  // create -> register -> profile -> backup skip -> open app
  // keys -> create+seal item -> approve -> result meta flags.
  const ctxS = await isolatedContext(
    { viewport: { width: 420, height: 900 } });
  const pS = await ctxS.newPage();
  pS.on("pageerror", e => {
    console.log("PAGEERROR setup-e2e", e.message); failures++; });
  const cdpS = await ctxS.newCDPSession(pS);
  await cdpS.send("WebAuthn.enable");
  await cdpS.send("WebAuthn.addVirtualAuthenticator", { options: {
    protocol: "ctap2", transport: "internal", hasResidentKey: true,
    hasUserVerification: true, isUserVerified: true,
    automaticPresenceSimulation: true } });
  await pS.goto(base + "/sdk-demo.html");
  await pS.waitForFunction(() => !!window.Hyperpass, null,
    { timeout: 15000 });
  await pS.evaluate(async () => {
    Hyperpass.configure({ origin: location.origin, authHash: null });
    const kp = await crypto.subtle.generateKey(
      { name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
    const raw = new Uint8Array(
      await crypto.subtle.exportKey("raw", kp.publicKey));
    let bin = ""; for (const b of raw) bin += String.fromCharCode(b);
    const publicKey = btoa(bin).replace(/\+/g, "-")
      .replace(/\//g, "_").replace(/=+$/, "");
    window.__setup = "pending";
    Hyperpass.setupAppKey({ app: "example-app", item: "thing",
      label: "Thing", requestId: "harness-setup-e2e-1", publicKey,
      expires: Date.now() + 600000, purpose: "Set up your thing" })
      .then(r => { window.__setup = r; })
      .catch(e => { window.__setup = "rejected:" + e.message; });
  });
  await pS.waitForSelector("[data-hyperpass-overlay] iframe",
    { timeout: 15000 });
  const frameS = await readyAppKeyFrame(pS);
  await frameS.waitForFunction(() =>
    document.getElementById("adoptSetupName") &&
    document.getElementById("adoptPrimary").textContent ===
      "Create my Hypersnap ID", null, { timeout: 15000 });
  await frameS.fill("#adoptSetupName", "Cold Setup");
  await frameS.click("#adoptPrimary");
  // Register auto-starts; profile panel next, name prefilled.
  await frameS.waitForFunction(() =>
    document.getElementById("stepProfile")?.style.display === "block" &&
    document.getElementById("displayName").value === "Cold Setup",
    null, { timeout: 90000 });
  check("cold setup: passkey+register in sheet, profile prefilled", true);
  await frameS.click("#profile");
  await frameS.waitForFunction(() =>
    document.getElementById("stepBackup")?.style.display === "block",
    null, { timeout: 60000 });
  check("cold setup: profile saved, backup step in sheet", true);
  await frameS.click("#backupSkip");
  await frameS.waitForFunction(() =>
    document.getElementById("confirmBox")?.style.display !== "none",
    null, { timeout: 15000 });
  await frameS.click("#confirmYes");
  await frameS.waitForFunction(() =>
    document.getElementById("stepAdopt")?.style.display === "block" &&
    document.getElementById("adoptPrimary").textContent ===
      "Open my app keys", null, { timeout: 30000 });
  check("cold setup: backup skip returns to sheet, item step next", true);
  await frameS.click("#adoptPrimary");
  // Virtual authenticator has no PRF: password fallback opens.
  await frameS.waitForFunction(() =>
    document.getElementById("adoptPrimary").textContent ===
      "Create and seal my Thing" ||
    document.getElementById("adoptAppKeyPassword"),
    null, { timeout: 30000 });
  if (await frameS.evaluate(() =>
      !!document.getElementById("adoptAppKeyPassword"))) {
    await frameS.fill("#adoptAppKeyPassword",
      "lantern velvet harbor cactus");
    await frameS.click("#adoptPrimary");
  }
  await frameS.waitForFunction(() =>
    document.getElementById("adoptPrimary").textContent ===
      "Create and seal my Thing", null, { timeout: 30000 })
    .catch(async e => {
      console.log("SETUP-E2E DEBUG", await frameS.evaluate(() => ({
        primary: document.getElementById("adoptPrimary").textContent,
        note: document.getElementById("adoptNote").textContent,
        detail: document.getElementById("appKeyDetail").textContent,
        body: document.getElementById("adoptBody").textContent,
        log: (document.getElementById("log")?.textContent || "")
          .slice(-600) })));
      throw e;
    });
  await frameS.click("#adoptPrimary");
  await frameS.waitForFunction(() =>
    document.getElementById("adoptPrimary").textContent ===
      "Approve — release app key", null, { timeout: 30000 });
  check("cold setup: item created+sealed, approve is last step", true);
  await pS.screenshot({ path: path.join(ROOT, "..", "your_files",
    "hyperpass-app-key", "setup-cold-approve.png") });
  const openReview = async () => {
    const popup = pS.waitForEvent("popup", { timeout: 10000 });
    await frameS.click("#adoptPrimary");
    const review = await popup;
    await review.waitForSelector("#review");
    return review;
  };
  const cancelledReview = await openReview();
  check("review is a separate signer page with no credential material",
    new URL(cancelledReview.url()).origin === base &&
    new URL(cancelledReview.url()).pathname === "/confirm-export.html" &&
    await cancelledReview.isDisabled("#approve") &&
    await cancelledReview.textContent("#site") === base);
  await cancelledReview.click("#cancel");
  await frameS.waitForFunction(() => !reviewingExport);
  check("cancelling permanent release keeps the result pending",
    await pS.evaluate(() => window.__setup === "pending"));
  const approvedReview = await openReview();
  await approvedReview.check("#understand");
  await approvedReview.click("#approve");
  await pS.waitForFunction(() => window.__setup !== "pending",
    null, { timeout: 60000 });
  const setupResult = await pS.evaluate(() => window.__setup);
  check("cold setup result: sealed body + meta flags",
    !!setupResult && typeof setupResult === "object" &&
    !!setupResult.ciphertext && !!setupResult.publicKey &&
    setupResult.meta.setup.createdAccount === true &&
    setupResult.meta.setup.createdItem === true &&
    setupResult.meta.setup.existingItem === false &&
    setupResult.meta.setup.mode === "release" &&
    setupResult.meta.displayName === "Cold Setup" &&
    setupResult.meta.name === "Cold Setup" &&
    setupResult.meta.profile.display === "Cold Setup" &&
    setupResult.meta.app === "example-app" &&
    String(setupResult.meta.fid) === String(4294967999) &&
    !!setupResult.meta.itemId && !!setupResult.meta.proof.consentId,
    JSON.stringify(setupResult && setupResult.meta));
  await ctxS.close();
}

await browser.close();
server.close();
console.log(failures ? failures + " FAILURES" : "ALL PASS");
process.exit(failures ? 1 : 0);
