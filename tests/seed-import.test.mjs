// Seed phrase import harness: public BIP39 test vectors only,
// virtual passkey, mocked node/relay. Run: cd tests && node seed-import.test.mjs
import http from "node:http";
import fs from "node:fs";
import path from "node:path";
import { chromium } from "playwright-core";

const ROOT = path.resolve(import.meta.dirname, "..");
const MIME = { ".html": "text/html", ".js": "text/javascript",
  ".svg": "image/svg+xml", ".jpg": "image/jpeg", ".png": "image/png" };
const state = { fid: "4294967999", fidByCustody: {},
  legacyByCustody: {}, bundles: [], submits: 0 };
let failures = 0;
const check = (name, ok, extra = "") => {
  console.log((ok ? "PASS " : "FAIL ") + name + (extra ? " " + extra : ""));
  if (!ok) failures++;
};
const server = http.createServer((req, res) => {
  const u = new URL(req.url, "http://x");
  const json = (o, status = 200) => { res.writeHead(status,
    { "content-type": "application/json", "access-control-allow-origin": "*" });
    res.end(JSON.stringify(o)); };
  if (u.pathname === "/v1/nativeAccount") {
    const byCustody = state.fidByCustody[
      (u.searchParams.get("custody") || "").toLowerCase()];
    if (byCustody) return json({ fid: byCustody });
    if (Object.keys(state.fidByCustody).length)
      return json({ error: "native account not found" }, 404);
    return state.fid ? json({ fid: state.fid })
      : json({ error: "native account not found" }, 404);
  }
  if (u.pathname === "/v2/farcaster/user/custody-address") {
    const addr = (u.searchParams.get("custody_address") || "").toLowerCase();
    const legacy = state.legacyByCustody[addr];
    if (legacy) return json({ user: { fid: legacy.fid,
      username: legacy.username, display_name: legacy.display,
      custody_address: addr } });
    return json({ message: "No user found for this custody address" }, 404);
  }
  if (u.pathname === "/v1/userDataByFid")
    return json({ messages: [{ data: { userDataBody:
      { type: "USER_DATA_TYPE_DISPLAY", value: "Imported Name" } } }] });
  if (u.pathname === "/v1/signersByFid") return json({ signers: [] });
  if (u.pathname === "/v1/nativeRegistration")
    return json({ active: true, anchorBlockHash: "11".repeat(32),
      anchorBlockHeight: 100, anchorWindow: 1024, minDifficultyBits: 4 });
  if (u.pathname === "/v1/submitMessage" || u.pathname === "/v1/validateMessage") {
    req.resume();
    return req.on("end", () => { state.submits++; json({ submitted: true }); });
  }
  if (u.pathname.startsWith("/api/bundle/")) {
    if (req.method === "PUT") {
      let b = ""; req.on("data", c => b += c);
      return req.on("end", () => { state.bundles.push(b); json({ ok: true }); });
    }
    return json({ error: "not found" }, 404);
  }
  if (u.pathname.startsWith("/api/site-record/"))
    return json({ published: false, sequence: 0 });
  if (u.pathname.startsWith("/api/host-keys/"))
    return json({ found: false, bound: false, sequence: 0 });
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

async function newPage() {
  const ctx = await browser.newContext({
    viewport: { width: 390, height: 844 } });
  const page = await ctx.newPage();
  page.on("pageerror", e => { console.log("PAGEERROR", e.message); failures++; });
  const cdp = await ctx.newCDPSession(page);
  await cdp.send("WebAuthn.enable");
  await cdp.send("WebAuthn.addVirtualAuthenticator", { options: {
    protocol: "ctap2", transport: "internal", hasResidentKey: true,
    hasUserVerification: true, isUserVerified: true,
    automaticPresenceSimulation: true } });
  await page.goto(base + "/auth");
  await page.waitForTimeout(600);
  // One tap from the chooser to the phrase field.
  await page.click("#seedPhraseDoor");
  await page.waitForTimeout(400);
  const door = await page.evaluate(() => ({
    otherWays: document.getElementById("otherWays").open,
    recover: document.getElementById("recoverAccount").open,
    seed: document.getElementById("seedImportAdvanced").open,
    visible: document.getElementById("seedPhrase").offsetParent !== null,
    focused: document.activeElement.id === "seedPhrase" }));
  check("seed phrase door: one tap to focused phrase field",
    !door.otherWays && !door.recover && door.seed && door.visible &&
    door.focused, JSON.stringify(door));
  return { ctx, page };
}

// A. Invalid checksum, then valid 12-word existing-FID import.
{
  const { ctx, page } = await newPage();
  const ui = await page.evaluate(() => ({
    origin: document.getElementById("seedImportOrigin").textContent,
    text: document.getElementById("seedImportBox").innerText }));
  check("import panel warns origin, copies elsewhere, separate site key",
    ui.origin.startsWith("localhost") &&
    /Paste it only here/.test(ui.text) &&
    /Copies of this phrase elsewhere keep working/.test(ui.text) &&
    /no new FID is created/.test(ui.text) &&
    /phrase alone will not restore your site/.test(ui.text),
    JSON.stringify(ui).slice(0, 200));
  await page.fill("#seedPhrase", Array(12).fill("abandon").join(" "));
  await page.click("#seedImportPreview");
  await page.waitForFunction(() =>
    /does not check out/.test(document.getElementById("seedImportNote").textContent),
    null, { timeout: 10000 }).catch(async () => {
      console.log("DEBUG bad checksum", await page.evaluate(() => ({
        note: document.getElementById("seedImportNote").textContent,
        input: document.getElementById("seedPhrase").value,
        disabled: document.getElementById("seedImportPreview").disabled,
        onclick: typeof document.getElementById("seedImportPreview").onclick,
        log: document.getElementById("log").textContent })));
      throw new Error("bad checksum wait");
    });
  check("bad checksum rejected, input cleared, nothing pending",
    await page.evaluate(() =>
      document.getElementById("seedPhrase").value === "" &&
      document.getElementById("seedImportConfirmBox").style.display === "none" &&
      !localStorage.getItem("hs-auth-v1")));

  const phrase12 = [...Array(11).fill("abandon"), "about"].join(" ");
  await page.fill("#seedPhrase", phrase12);
  await page.click("#seedImportPreview");
  await page.waitForFunction(() =>
    document.getElementById("seedImportConfirmBox").style.display !== "none");
  const preview = await page.evaluate(() => ({
    text: document.getElementById("seedImportPreviewText").textContent,
    confirm: document.getElementById("seedImportConfirm").textContent,
    input: document.getElementById("seedPhrase").value }));
  check("12-word preview: known custody, existing FID, adopt label",
    preview.text.includes("0x9858effd232b4033e47d90003d41ec34ecaeda94") &&
    preview.text.includes("FID 4294967999") &&
    preview.text.includes("Imported Name") &&
    preview.confirm === "Adopt FID 4294967999 and create encrypted backup" &&
    preview.input === "", JSON.stringify(preview));
  await page.screenshot({ path: process.env.HOME +
    "/workspace/your_files/croptop-extensions/hyperpass-seed-import-mobile.png" });
  await page.click("#seedImportConfirm");
  await page.waitForFunction(() => session && session.fid === "4294967999",
    null, { timeout: 30000 });
  await page.waitForTimeout(800);
  const imported = await page.evaluate(async () => {
    const rec = JSON.parse(localStorage.getItem("hs-auth-v1"));
    const storage = JSON.stringify(localStorage);
    return {
      custody: session.custody, source: session.custodySource,
      path: session.derivationPath, entropyLen: session.entropy.length,
      siteSeedLen: session.siteSeed.length,
      siteIsSeparate: A.hex(session.siteSeed) !== A.hex(session.entropy),
      siteMaterialIsSeed: siteMaterial().material === session.siteSeed,
      derivation: siteMaterial().derivation,
      phraseRoundTrip: await mnemonicFromEntropy(session.entropy),
      prfSealed: !!rec.prfSealed, recoverySealed: !!rec.recoverySealed,
      codeShown: document.getElementById("codeOut").textContent.trim().length >= 16,
      phraseInStorage: storage.includes("abandon abandon"),
      logHasPhrase: document.getElementById("log").textContent
        .includes("abandon abandon"),
      noPrf: document.getElementById("noPrf").style.display,
      log: document.getElementById("log").textContent.slice(-500) };
  });
  check("existing FID adopted, encrypted backup sealed, site seed separate",
    imported.custody === "0x9858effd232b4033e47d90003d41ec34ecaeda94" &&
    imported.source === "seed-import" &&
    imported.path === "m/44'/60'/0'/0/0" &&
    imported.entropyLen === 16 && imported.siteSeedLen === 32 &&
    imported.siteIsSeparate && imported.siteMaterialIsSeed &&
    imported.derivation === "site-seed-v1" &&
    imported.phraseRoundTrip === phrase12 &&
    (imported.prfSealed || imported.noPrf === "block") && imported.recoverySealed && imported.codeShown &&
    !imported.phraseInStorage && !imported.logHasPhrase,
    JSON.stringify({ ...imported, phraseRoundTrip: undefined }));
  check("relay bundle payload carries no phrase",
    state.bundles.length > 0 &&
    !state.bundles.join("").includes("abandon abandon"));

  // Recovery verification first, then one Save your backup.
  // Backup password is optional inside that step.
  await page.evaluate(() => { profileDone = true; openBackup(); });
  await page.waitForFunction(() =>
    document.getElementById("stepBackup").style.display !== "none" &&
    document.getElementById("backupCode").style.display !== "none",
    null, { timeout: 15000 });
  const code = await page.evaluate(() =>
    document.getElementById("backupCodeOut").textContent.trim());
  await page.fill("#backupCodeInput", code);
  await page.click("#backupCodeCheck");
  await page.waitForFunction(() =>
    document.getElementById("backupSave").style.display !== "none",
    null, { timeout: 30000 });
  await page.click("#backupPasswordOptional summary");
  await page.fill("#backupPassphrase", "lantern velvet harbor cactus");
  await page.fill("#backupPassphrase2", "lantern velvet harbor cactus");
  await page.click("#backupPassSet");
  await page.waitForFunction(() =>
    /Save your backup file now/.test(
      document.getElementById("backupPassNote").textContent),
    null, { timeout: 30000 });
  const dlPromise = page.waitForEvent("download", { timeout: 10000 });
  await page.click("#backupSaveFile");
  await dlPromise;
  await page.waitForFunction(() =>
    document.getElementById("backupDone").style.display !== "none",
    null, { timeout: 10000 });
  check("recovery verified, optional password, one backup file saved",
    await page.evaluate(() => {
      const rec = JSON.parse(localStorage.getItem("hs-auth-v1"));
      return !!rec.passphraseSealed && !!rec.recoveryVerifiedAt &&
        !!rec.backup?.fileSavedAt && !!rec.backup?.completedAt;
    }));

  // Duplicate import of the same phrase is refused plainly.
  await page.evaluate(phrase => {
    document.getElementById("seedPhrase").value = phrase;
    document.getElementById("seedImportPreview").click();
  }, phrase12);
  await page.waitForFunction(() =>
    /already in Hyperpass/.test(document.getElementById("seedImportNote").textContent));
  check("duplicate import refused, input cleared",
    await page.evaluate(() =>
      document.getElementById("seedPhrase").value === ""));
  await ctx.close();
}

// B. Valid 24-word phrase with no FID: register path.
{
  state.fid = null;
  const { ctx, page } = await newPage();
  const phrase24 = [...Array(23).fill("abandon"), "art"].join(" ");
  await page.fill("#seedPhrase", phrase24);
  await page.click("#seedImportPreview");
  await page.waitForFunction(() =>
    document.getElementById("seedImportConfirmBox").style.display !== "none");
  const preview = await page.evaluate(() => ({
    text: document.getElementById("seedImportPreviewText").textContent,
    confirm: document.getElementById("seedImportConfirm").textContent }));
  check("24-word preview: no existing FID, register label",
    /none of them controls an existing FID/.test(preview.text) &&
    /not a derivation mismatch/.test(preview.text) &&
    /register a new Hypersnap ID/.test(preview.text) &&
    preview.confirm === "Create encrypted backup and register new FID",
    JSON.stringify(preview));
  await page.click("#seedImportConfirm");
  await page.waitForFunction(() => session && !session.fid &&
    document.getElementById("stepRegister").style.display !== "none",
    null, { timeout: 30000 });
  const imported = await page.evaluate(async () => ({
    entropyLen: session.entropy.length,
    entropyZero: session.entropy.every(b => b === 0),
    phraseRoundTrip: await mnemonicFromEntropy(session.entropy),
    source: session.custodySource,
    registerEnabled: !document.getElementById("register").disabled,
    codeShown: document.getElementById("codeOut").textContent.trim().length >= 16,
    note: document.getElementById("registerNote").textContent }));
  check("24-word import reaches register with recovery code",
    imported.entropyLen === 32 && imported.entropyZero &&
    imported.phraseRoundTrip === phrase24 &&
    imported.source === "seed-import" && imported.registerEnabled &&
    imported.codeShown && /recovery code/.test(imported.note),
    JSON.stringify({ ...imported, phraseRoundTrip: undefined }));
  await ctx.close();
}

// C. Legacy direct-entropy phrase: entropy bytes are the custody
// key itself (privkey 1 vector). Standard BIP39 derivation of
// this phrase has no FID; the legacy address does.
{
  state.fid = null;
  state.fidByCustody = {
    "0x7e5f4552091a69125d5dfcb7b8c2659029395bdf": "4294967998" };
  const { ctx, page } = await newPage();
  const legacyPhrase = [...Array(23).fill("abandon"), "diesel"].join(" ");
  await page.fill("#seedPhrase", legacyPhrase);
  await page.click("#seedImportPreview");
  await page.waitForFunction(() =>
    document.getElementById("seedImportConfirmBox").style.display !== "none",
    null, { timeout: 15000 });
  const preview = await page.evaluate(() => ({
    text: document.getElementById("seedImportPreviewText").textContent,
    confirm: document.getElementById("seedImportConfirm").textContent,
    input: document.getElementById("seedPhrase").value }));
  check("legacy phrase preview: direct-key address, FID, label",
    preview.text.toLowerCase()
      .includes("0x7e5f4552091a69125d5dfcb7b8c2659029395bdf") &&
    preview.text.includes("FID 4294967998") &&
    /older Hyperpass format/.test(preview.text) &&
    preview.confirm === "Adopt FID 4294967998 and create encrypted backup" &&
    preview.input === "", JSON.stringify(preview));
  await page.click("#seedImportConfirm");
  await page.waitForFunction(() => session && session.fid === "4294967998",
    null, { timeout: 30000 });
  const imported = await page.evaluate(async () => ({
    custody: session.custody, path: session.derivationPath,
    phraseRoundTrip: await mnemonicFromEntropy(session.entropy),
    logHasPhrase: document.getElementById("log").textContent
      .includes("abandon abandon") }));
  check("legacy FID adopted, derivation recorded, phrase round-trips",
    imported.custody.toLowerCase() ===
      "0x7e5f4552091a69125d5dfcb7b8c2659029395bdf" &&
    imported.path === "legacy-direct" &&
    imported.phraseRoundTrip === legacyPhrase &&
    !imported.logHasPhrase, JSON.stringify(imported));
  await ctx.close();
}

// D. Older Farcaster FID (Optimism custody, no native record):
// native lookup misses, custody-address lookup finds FID 4163,
// import adopts it into the encrypted backup, creates nothing.
{
  state.fid = null;
  state.fidByCustody = { "0x0000000000000000000000000000000000000001":
    "4294967997" };
  state.legacyByCustody = {
    "0x9858effd232b4033e47d90003d41ec34ecaeda94":
      { fid: 4163, username: "kmacb.eth", display: "KMac" } };
  const submitsBefore = state.submits;
  const { ctx, page } = await newPage();
  const phrase12 = [...Array(11).fill("abandon"), "about"].join(" ");
  await page.fill("#seedPhrase", phrase12);
  await page.click("#seedImportPreview");
  await page.waitForFunction(() =>
    document.getElementById("seedImportConfirmBox").style.display !== "none",
    null, { timeout: 15000 });
  const preview = await page.evaluate(() => ({
    text: document.getElementById("seedImportPreviewText").textContent,
    confirm: document.getElementById("seedImportConfirm").textContent,
    input: document.getElementById("seedPhrase").value }));
  check("legacy FID preview: FID 4163 adopt, no new FID, not register",
    preview.text.includes("FID 4163") &&
    preview.text.includes("KMac") &&
    /older Farcaster FID registered on Optimism/.test(preview.text) &&
    /No new FID is created/.test(preview.text) &&
    preview.confirm === "Adopt FID 4163 and create encrypted backup" &&
    preview.input === "", JSON.stringify(preview));
  await page.click("#seedImportConfirm");
  await page.waitForFunction(() => session && session.fid === "4163",
    null, { timeout: 30000 });
  const imported = await page.evaluate(() => ({
    custody: session.custody, fid: session.fid,
    registerShown: document.getElementById("stepRegister").style.display !== "none",
    logHasPhrase: document.getElementById("log").textContent
      .includes("abandon abandon") }));
  check("legacy FID adopted into backup, device signer submitted, no register",
    imported.custody === "0x9858effd232b4033e47d90003d41ec34ecaeda94" &&
    imported.fid === "4163" && !imported.registerShown &&
    state.submits > submitsBefore && !imported.logHasPhrase,
    JSON.stringify(imported));
  await ctx.close();
}

await browser.close();
server.close();
console.log(failures ? failures + " FAILURES" : "ALL PASS");
process.exit(failures ? 1 : 0);
