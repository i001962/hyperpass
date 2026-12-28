// Generic app-key release: fragment validation, seal roundtrip
// decrypted recipient-side (ECDH P-256, HKDF salt=requestId
// info=hyperpass-release-app-key-v1, AES-GCM nonce prepended,
// AAD=requestId), Pako item create/seal/unlock opaque bytes.
// Run: node tests/app-key.test.mjs
import { parseAppKeyFragment, appKeyExpired, sealReleasePayload,
  b64urlEncode, b64urlDecode } from "../app-key.js";
import { createRequire } from "node:module";
const Pako = createRequire(import.meta.url)("../pako.js");

let failures = 0;
const check = (name, ok, extra = "") => {
  console.log((ok ? "PASS " : "FAIL ") + name + (extra ? " " + extra : ""));
  if (!ok) failures++;
};
const subtle = globalThis.crypto.subtle;
const enc = new TextEncoder();

const recipient = await subtle.generateKey(
  { name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
const recipientPub = new Uint8Array(
  await subtle.exportKey("raw", recipient.publicKey));
const requestId = "test-request-1234";
const frag = obj => "#app-key=" +
  b64urlEncode(enc.encode(JSON.stringify(obj)));
const release = { v: 1, kind: "release", app: "example-desktop",
  item: "thing-key", label: "Thing key",
  purpose: "Add your thing to Example on this Mac",
  requestId, publicKey: b64urlEncode(recipientPub),
  expires: Date.now() + 300000, sdkId: "hp-appkey-1" };

const parsed = parseAppKeyFragment(frag(release));
check("release fragment parses generic fields",
  !!parsed.req && parsed.req.app === "example-desktop" &&
  parsed.req.item === "thing-key" &&
  parsed.req.purpose === release.purpose && !appKeyExpired(parsed.req));
check("expired detected", appKeyExpired(parseAppKeyFragment(
  frag({ ...release, expires: Date.now() - 1 })).req));
check("bad app namespace refused", !!parseAppKeyFragment(
  frag({ ...release, app: "../evil" })).error);
check("bad recipient key refused", !!parseAppKeyFragment(
  frag({ ...release, publicKey: b64urlEncode(new Uint8Array(65)) })).error);
const sealParsed = parseAppKeyFragment(frag({ v: 1, kind: "seal",
  app: "example-desktop", item: "thing-key", requestId,
  payload: b64urlEncode(new Uint8Array([1, 2, 3])),
  expires: Date.now() + 300000, sdkId: "hp-appkey-2" }));
check("seal fragment parses payload bytes",
  !!sealParsed.req && sealParsed.req.payloadBytes.length === 3);
const delegate = parseAppKeyFragment(frag({ v: 1, kind: "delegate",
  app: "example-app", item: "thing", requestId,
  publicKey: b64urlEncode(recipientPub),
  scopes: ["thing/read"], until: Math.floor(Date.now() / 1000) + 3600,
  expires: Date.now() + 300000, sdkId: "hp-appkey-3" }));
check("delegate fragment parses scopes + until",
  !!delegate.req && delegate.req.scopes[0] === "thing/read" &&
  delegate.req.until > Math.floor(Date.now() / 1000));
const agentDelegate = parseAppKeyFragment(frag({ v: 1,
  kind: "delegate", app: "example-app", item: "thing", requestId,
  publicKey: b64urlEncode(recipientPub), scopes: ["publish"],
  until: Math.floor(Date.now() / 1000) + 3600,
  actingFor: { mode: "agent",
    author: { fid: 4294967310, name: "Agent" },
    sponsor: { fid: 4163, name: "Human" },
    operator: { label: "Runtime" } },
  expires: Date.now() + 300000, sdkId: "hp-appkey-agent" }));
check("delegate actingFor author/sponsor/operator parses",
  agentDelegate.req.actingFor.mode === "agent" &&
  agentDelegate.req.actingFor.author.fid === "4294967310" &&
  agentDelegate.req.actingFor.sponsor.name === "Human" &&
  agentDelegate.req.actingFor.operator.label === "Runtime");
const exactDelegate = parseAppKeyFragment(frag({ v: 1,
  kind: "delegate", app: "example-app", item: "thing", requestId,
  publicKey: b64urlEncode(recipientPub), scopes: ["publish"],
  until: Math.floor(Date.now() / 1000) + 3600,
  actingFor: { mode: "agent",
    author: { fid: 4294967310, name: "Agent" },
    sponsor: { fid: 4163, name: "Human" },
    operator: { label: "Runtime" } },
  initiation: { initiatedBy: "human", inviteId: "inv_test123456",
    inviteDigest: "a".repeat(64), requestDigest: "b".repeat(64) },
  expires: Date.now() + 300000, sdkId: "hp-appkey-exact" }));
check("exact initiation parses on agent delegate",
  exactDelegate.req.initiation.initiatedBy === "human" &&
  exactDelegate.req.initiation.inviteId === "inv_test123456");
check("actingFor on release refused", !!parseAppKeyFragment(
  frag({ ...release, actingFor: { mode: "self" } })).error);
check("agent actingFor without author refused",
  !!parseAppKeyFragment(frag({ v: 1, kind: "delegate",
    app: "example-app", item: "thing", requestId,
    publicKey: b64urlEncode(recipientPub), scopes: ["publish"],
    until: Math.floor(Date.now() / 1000) + 3600,
    actingFor: { mode: "agent", sponsor: { fid: 4163 } },
    expires: Date.now() + 300000,
    sdkId: "hp-appkey-agent-bad" })).error);
check("delegate without scopes refused", !!parseAppKeyFragment(
  frag({ v: 1, kind: "delegate", app: "example-app", item: "thing",
    requestId, publicKey: b64urlEncode(recipientPub),
    until: Math.floor(Date.now() / 1000) + 3600,
    expires: Date.now() + 300000, sdkId: "hp-appkey-4" })).error);
const setup = parseAppKeyFragment(frag({ v: 1, kind: "setup",
  app: "example-app", item: "thing", label: "Thing",
  purpose: "Set up your thing", displayName: "Typed Name",
  requestId, publicKey: b64urlEncode(recipientPub),
  expires: Date.now() + 300000, sdkId: "hp-appkey-5" }));
check("setup fragment defaults release mode, profile hint clean",
  !!setup.req && setup.req.mode === "release" &&
  setup.req.displayName === "Typed Name" && !setup.req.payloadBytes);
const setupPayload = parseAppKeyFragment(frag({ v: 1, kind: "setup",
  app: "example-app", item: "thing", requestId,
  publicKey: b64urlEncode(recipientPub),
  payload: b64urlEncode(new Uint8Array([9, 8, 7])),
  expires: Date.now() + 300000, sdkId: "hp-appkey-6" }));
check("setup fragment carries create payload bytes",
  !!setupPayload.req && setupPayload.req.payloadBytes.length === 3);
const setupDelegate = parseAppKeyFragment(frag({ v: 1, kind: "setup",
  mode: "delegate", app: "example-app", item: "thing", requestId,
  publicKey: b64urlEncode(recipientPub), scopes: ["thing/write"],
  until: Math.floor(Date.now() / 1000) + 3600,
  expires: Date.now() + 300000, sdkId: "hp-appkey-7" }));
check("setup delegate parses scopes + until",
  !!setupDelegate.req && setupDelegate.req.mode === "delegate" &&
  setupDelegate.req.scopes[0] === "thing/write");
check("setup bad mode refused", !!parseAppKeyFragment(
  frag({ v: 1, kind: "setup", mode: "takeover",
    app: "example-app", item: "thing", requestId,
    publicKey: b64urlEncode(recipientPub),
    expires: Date.now() + 300000, sdkId: "hp-appkey-8" })).error);
check("setup delegate without scopes refused", !!parseAppKeyFragment(
  frag({ v: 1, kind: "setup", mode: "delegate",
    app: "example-app", item: "thing", requestId,
    publicKey: b64urlEncode(recipientPub),
    until: Math.floor(Date.now() / 1000) + 3600,
    expires: Date.now() + 300000, sdkId: "hp-appkey-9" })).error);
check("damaged fragment refused, no throw",
  !!parseAppKeyFragment("#app-key=%%%").error);

// Opaque item through Pako: create envelope, add item, unlock.
const secret = new Uint8Array(32).fill(7);
const env = await Pako.create({
  bundle_id: Pako.newId("bnd"),
  owner: { type: "hypersnap-fid", fid: 4294967999,
    custody: "0x0000000000000000000000000000000000000001" },
  unlock: [{ kind: "password", secret: "test bundle password 123" }],
  core: { signers: [], consents: [] },
  items: [{ app: "example-desktop", type: "thing-key", version: 1,
    label: "Thing key", export_policy: "allow",
    payload: { bytes: Pako.b64u(secret) } }],
});
const opened = await Pako.unlock(env,
  { kind: "password", secret: "test bundle password 123" });
const item = opened.items.find(i => i.app === "example-desktop");
check("pako item opaque bytes roundtrip",
  !!item && Pako.unb64u(item.payload.bytes).every(b => b === 7));
check("envelope ciphertext carries no plaintext secret",
  !JSON.stringify(env).includes(Pako.b64u(secret)));

// Consent-gated release, then seal to recipient.
Pako.grantConsent(opened.core, { app: "example-desktop",
  item_id: item.id, action: "release",
  until: Math.floor(Date.now() / 1000) + 300 });
const released = Pako.releaseItem(opened, "example-desktop",
  item.id, "release");
const body = await sealReleasePayload(parsed.req,
  Pako.unb64u(released.payload.bytes));
const ephPub = b64urlDecode(body.publicKey);
check("ephemeral public key raw P-256",
  ephPub.length === 65 && ephPub[0] === 0x04);
const sealed = b64urlDecode(body.ciphertext);
const peer = await subtle.importKey("raw", ephPub,
  { name: "ECDH", namedCurve: "P-256" }, false, []);
const shared = await subtle.deriveBits(
  { name: "ECDH", public: peer }, recipient.privateKey, 256);
const hkdf = await subtle.importKey("raw", shared, "HKDF", false,
  ["deriveKey"]);
const key = await subtle.deriveKey(
  { name: "HKDF", hash: "SHA-256", salt: enc.encode(requestId),
    info: enc.encode("hyperpass-release-app-key-v1") },
  hkdf, { name: "AES-GCM", length: 256 }, false, ["decrypt"]);
const plain = new Uint8Array(await subtle.decrypt(
  { name: "AES-GCM", iv: sealed.slice(0, 12),
    additionalData: enc.encode(requestId) }, key, sealed.slice(12)));
check("recipient decrypts exact opaque bytes",
  plain.length === 32 && plain.every(b => b === 7));
let aadRejected = false;
try {
  await subtle.decrypt({ name: "AES-GCM", iv: sealed.slice(0, 12),
    additionalData: enc.encode("wrong-request") }, key, sealed.slice(12));
} catch (e) { aadRejected = true; }
check("wrong AAD rejected", aadRejected);

console.log(failures ? failures + " FAIL" : "ALL PASS");
process.exit(failures ? 1 : 0);
