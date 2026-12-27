import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { validateHandoffRequest } from "../src/app-key-handoff.js";

// Hard invariant: pairing/app-key release is fully generic.
// Caller supplies app namespace, item, label, purpose, recipient
// key, requestId, expiry. No partner-specific branches,
// allowlists, copy, or endpoints in the pairing surface.
const SURFACE = ["../../app-key.js", "../src/app-key-handoff.js",
  "../src/app-key-write.js", "../../docs/native-headless-api.md"];
// k51 is generic IPNS anchor validation, allowed; partner
// names/formats/meaning stay banned.
const BANNED = /croptop|final.?whistle|\bpem\b|adopt|publish/i;

test("pairing surface carries no partner-specific terms", () => {
  for (const f of SURFACE) {
    const text = readFileSync(new URL(f, import.meta.url), "utf8");
    assert.equal(BANNED.test(text), false, f + " must stay generic");
  }
});

test("any caller namespace/item is accepted, copy sanitized", () => {
  const pub65 = Buffer.concat([Buffer.from([4]), Buffer.alloc(64, 9)])
    .toString("base64url");
  for (const app of ["example-app", "org.example.tool", "a1"]) {
    const { req, error } = validateHandoffRequest({ kind: "release",
      app, item: "thing", label: "<b>Thing</b>",
      purpose: "Use <script> thing", requestId: "req-12345678",
      publicKey: pub65, expires: Date.now() + 60000 });
    assert.equal(error, undefined, app);
    assert.equal(req.label.includes("<"), false);
    assert.equal(req.purpose.includes("<"), false);
  }
});
