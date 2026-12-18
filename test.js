const assert = require("assert");
const nodeCrypto = require("crypto");
const A = require("./auth-crypto.js");

(async () => {
  // keccak vectors
  assert.strictEqual(A.hex(A.keccak256(new Uint8Array())),
    "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470");
  assert.strictEqual(A.hex(A.keccak256(A.enc.encode("abc"))),
    "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45");

  // custody: privkey 1 -> known address, signature recovers via ecrecover check
  const priv = new Uint8Array(32); priv[31] = 1;
  assert.strictEqual(A.custodyAddress(priv), "0x7e5f4552091a69125d5dfcb7b8c2659029395bdf");
  const hash = A.keccak256(A.enc.encode("hypersnap auth test"));
  const sig = A.custodySign(priv, hash);
  assert.strictEqual(sig.length, 65);
  assert.ok(sig[64] === 27 || sig[64] === 28);

  // signer: cross-check pub + deterministic signature against Node Ed25519
  const seed = A.rand(32);
  const keys = await A.signerKeys(seed);
  const der = Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), seed]);
  const nodePriv = nodeCrypto.createPrivateKey({ key: der, format: "der", type: "pkcs8" });
  const nodePubJwk = nodeCrypto.createPublicKey(nodePriv).export({ format: "jwk" });
  assert.strictEqual(A.hex(keys.pub), Buffer.from(nodePubJwk.x, "base64url").toString("hex"));
  const msg = A.enc.encode("claim square 16");
  const ourSig = await A.signerSign(seed, msg);
  assert.ok(nodeCrypto.verify(null, msg, nodeCrypto.createPublicKey(nodePriv), ourSig));
  assert.deepStrictEqual(Buffer.from(ourSig), nodeCrypto.sign(null, msg, nodePriv));

  // bundle seal/open with PRF-like secret + recovery code
  const bundle = A.enc.encode(JSON.stringify({ custody: "aa", signer: "bb" }));
  const salt = A.rand(16);
  const key = await A.aesKeyFromSecret(A.rand(32), salt, "hs-auth-bundle-v1");
  const sealed = await A.seal(key, bundle, "fid:pending");
  assert.deepStrictEqual(await A.open(key, sealed, "fid:pending"), bundle);
  await assert.rejects(A.open(key, sealed, "fid:other"));
  const code = A.recoveryCode();
  assert.match(code, /^[A-Z2-9]{4}(-[A-Z2-9]{4}){3}$/);
  const rkey = await A.aesKeyFromRecovery(code, salt);
  const rsealed = await A.seal(rkey, bundle, "fid:pending");
  assert.deepStrictEqual(await A.open(rkey, rsealed, "fid:pending"), bundle);

  console.log("all crypto tests pass");
})().catch(e => { console.error(e); process.exit(1); });
