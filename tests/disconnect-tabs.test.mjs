import { chromium } from "playwright-core";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
const sdk = readFileSync(new URL("../hyperpass.js", import.meta.url), "utf8");
const browser = await chromium.launch({ executablePath: process.env.CHROME_PATH });
try {
  const ctx = await browser.newContext();
  await ctx.route("**/*", route => route.fulfill({ contentType: "text/html", body: "<main></main>" }));
  const first = await ctx.newPage(), peer = await ctx.newPage();
  async function open(page) {
    await page.goto("https://test.invalid/");
    await page.addScriptTag({ content: sdk });
    await page.evaluate(() => Hyperpass.button({ el: document.querySelector("main"), app: "goodeye" }));
  }
  await open(first);
  await first.evaluate(() => localStorage.setItem("hyperpass-session", JSON.stringify({
    origin: "https://hyperpass.castrater.xyz", at: Date.now(),
    identity: { app: "goodeye", fid: "98765", displayName: "Test account" }
  })));
  await open(first);
  await open(peer);
  await peer.evaluate(() => {
    if (!Hyperpass.session()) throw Error("Missing test session");
    // Simulate the other tab handling the storage event a few ms later.
    const now = Date.now;
    Date.now = () => now() + 10;
  });
  await first.getByText("Test account", { exact: true }).click();
  await first.getByText("Disconnect", { exact: true }).click();
  await peer.getByText("Connect with Hypersnap", { exact: true }).waitFor({ timeout: 3000 });
  for (const page of [first, peer]) {
    await open(page);
    assert.equal(await page.evaluate(() => Hyperpass.session()), null);
    assert.equal(await page.evaluate(() => localStorage.getItem("hyperpass-session")), null);
  }
} finally { await browser.close(); }
