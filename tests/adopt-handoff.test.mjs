// Adopt handoff: fragment validation + seal roundtrip decrypted
// the way Croptop will (ECDH P-256, HKDF salt=id info=
// croptop-adopt-v1, AES-256-GCM nonce prepended, AAD=id).
// Run: node tests/adopt-handoff.test.mjs
import { parseAdoptFragment, adoptExpired, sealAdoptPayload,
  b64urlEncode, b64urlDecode } from "../adopt-handoff.js";

let failures = 0;
const check = (name, ok, extra = "") => {
  console.log((ok ? "PASS " : "FAIL ") + name + (extra ? " " + extra : ""));
  if (!ok) failures++;
};
const subtle = globalThis.crypto.subtle;
const enc = new TextEncoder();

const croptop = await subtle.generateKey(
  { name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
const croptopPub = new Uint8Array(
  await subtle.exportKey("raw", croptop.publicKey));
const id = "test-handoff-1234";
const frag = obj => "#adopt=" + b64urlEncode(enc.encode(JSON.stringify(obj)));
const good = { v: 1, id, publicKey: b64urlEncode(croptopPub),
  callback: "http://127.0.0.1:8086/v0/croptop/adopt/handoff/" + id +
    "/complete",
  expires: Date.now() + 300000 };

const parsed = parseAdoptFragment(frag(good));
check("valid fragment parses", !!parsed.req && parsed.req.id === id);
check("not expired", !adoptExpired(parsed.req));
check("seconds expiry accepted",
  !!parseAdoptFragment(frag({ ...good,
    expires: Math.floor(Date.now() / 1000) + 300 })).req);
check("past expiry is expired",
  adoptExpired(parseAdoptFragment(frag({ ...good,
    expires: Date.now() - 1000 })).req));
check("non-loopback callback refused",
  !!parseAdoptFragment(frag({ ...good,
    callback: "https://evil.example/v0/croptop/adopt/handoff/" + id +
      "/complete" })).error);
check("callback id mismatch refused",
  !!parseAdoptFragment(frag({ ...good,
    callback: "http://127.0.0.1:8086/v0/croptop/adopt/handoff/" +
      "other-id-9999/complete" })).error);
check("bad version refused",
  !!parseAdoptFragment(frag({ ...good, v: 2 })).error);
check("bad public key refused",
  !!parseAdoptFragment(frag({ ...good,
    publicKey: b64urlEncode(new Uint8Array(65)) })).error);
check("damaged fragment refused, no throw",
  !!parseAdoptFragment("#adopt=%%%not-base64%%%").error);
check("no fragment is none",
  parseAdoptFragment("#sdk=x").error === "none");

const payload = { name: "k51qzi5uqu5dtesttesttesttesttesttesttesttesttesttesttesttest",
  pem: "-----BEGIN PRIVATE KEY-----\nTEST\n-----END PRIVATE KEY-----\n" };
const body = await sealAdoptPayload(parsed.req, payload);
const ephPub = b64urlDecode(body.publicKey);
check("ephemeral public key raw P-256",
  ephPub.length === 65 && ephPub[0] === 0x04);
const sealed = b64urlDecode(body.ciphertext);
check("ciphertext carries nonce, no plaintext pem",
  sealed.length > 12 + 16 &&
  !new TextDecoder().decode(sealed).includes("PRIVATE KEY"));

// Croptop side decrypt, exactly per protocol.
const peer = await subtle.importKey("raw", ephPub,
  { name: "ECDH", namedCurve: "P-256" }, false, []);
const shared = await subtle.deriveBits(
  { name: "ECDH", public: peer }, croptop.privateKey, 256);
const hkdf = await subtle.importKey("raw", shared, "HKDF", false,
  ["deriveKey"]);
const key = await subtle.deriveKey(
  { name: "HKDF", hash: "SHA-256", salt: enc.encode(id),
    info: enc.encode("croptop-adopt-v1") },
  hkdf, { name: "AES-GCM", length: 256 }, false, ["decrypt"]);
const plain = JSON.parse(new TextDecoder().decode(await subtle.decrypt(
  { name: "AES-GCM", iv: sealed.slice(0, 12),
    additionalData: enc.encode(id) }, key, sealed.slice(12))));
check("roundtrip name+pem exact",
  plain.name === payload.name && plain.pem === payload.pem);
let aadRejected = false;
try {
  await subtle.decrypt({ name: "AES-GCM", iv: sealed.slice(0, 12),
    additionalData: enc.encode("wrong-id") }, key, sealed.slice(12));
} catch (e) { aadRejected = true; }
check("wrong AAD rejected", aadRejected);

console.log(failures ? failures + " FAIL" : "ALL PASS");
process.exit(failures ? 1 : 0);
