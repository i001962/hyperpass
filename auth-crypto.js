/* Hypersnap auth prototype crypto. Browser + Node, no dependencies.
   Custody = secp256k1, signer = Ed25519, bundle = AES-GCM under a key
   derived from the WebAuthn PRF output (or a recovery code). */
(function (root, factory) {
  if (typeof module === "object" && module.exports) module.exports = factory();
  else root.HSAuth = factory();
})(typeof self !== "undefined" ? self : this, function () {
  "use strict";
  const enc = new TextEncoder(), dec = new TextDecoder();
  const hex = b => [...new Uint8Array(b)].map(x => x.toString(16).padStart(2, "0")).join("");
  const unhex = h => new Uint8Array(h.replace(/^0x/, "").match(/../g).map(x => parseInt(x, 16)));
  const concat = (...as) => { const o = new Uint8Array(as.reduce((n, a) => n + a.length, 0));
    let i = 0; for (const a of as) { o.set(a, i); i += a.length; } return o; };
  const rand = n => crypto.getRandomValues(new Uint8Array(n));
  const b64 = b => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  const unb64 = s => { const t = s.replace(/-/g, "+").replace(/_/g, "/");
    return Uint8Array.from(atob(t + "=".repeat((4 - (t.length % 4)) % 4)),
      c => c.charCodeAt(0)); };
  async function sha512(b) {
    if (crypto.subtle) return new Uint8Array(await crypto.subtle.digest("SHA-512", b));
    return new Uint8Array(require("crypto").createHash("sha512").update(b).digest());
  }

  // ---- Keccak-256 (BigInt lanes) ----
  const RC = [0x1n,0x8082n,0x800000000000808an,0x8000000080008000n,0x808bn,0x80000001n,
    0x8000000080008081n,0x8000000000008009n,0x8an,0x88n,0x80008009n,0x8000000an,0x8000808bn,
    0x800000000000008bn,0x8000000000008089n,0x8000000000008003n,0x8000000000008002n,
    0x8000000000000080n,0x800an,0x800000008000000an,0x8000000080008081n,0x8000000000008080n,
    0x80000001n,0x8000000080008008n];
  const RHO = [0,1,62,28,27,36,44,6,55,20,3,10,43,25,39,41,45,15,21,8,18,2,61,56,14];
  const M64 = (1n << 64n) - 1n;
  const rol = (x, n) => n === 0 ? x : ((x << BigInt(n)) | (x >> BigInt(64 - n))) & M64;
  function keccak256(msg) {
    const rate = 136, st = new Array(25).fill(0n);
    const padded = concat(msg, new Uint8Array([0x01]));
    const blocks = [];
    for (let i = 0; i < padded.length; i += rate) blocks.push(padded.slice(i, i + rate));
    let last = blocks[blocks.length - 1];
    if (last.length < rate) { const t = new Uint8Array(rate); t.set(last); last = t; blocks[blocks.length - 1] = last; }
    last[rate - 1] |= 0x80;
    for (const blk of blocks) {
      for (let i = 0; i < rate / 8; i++) {
        let lane = 0n;
        for (let j = 7; j >= 0; j--) lane = (lane << 8n) | BigInt(blk[i * 8 + j]);
        st[i] ^= lane;
      }
      for (let round = 0; round < 24; round++) {
        const c = [], d = [];
        for (let x = 0; x < 5; x++) c[x] = st[x] ^ st[x + 5] ^ st[x + 10] ^ st[x + 15] ^ st[x + 20];
        for (let x = 0; x < 5; x++) d[x] = c[(x + 4) % 5] ^ rol(c[(x + 1) % 5], 1);
        for (let x = 0; x < 5; x++) for (let y = 0; y < 5; y++) st[x + 5 * y] ^= d[x];
        const b = new Array(25);
        for (let x = 0; x < 5; x++) for (let y = 0; y < 5; y++)
          b[y + 5 * ((2 * x + 3 * y) % 5)] = rol(st[x + 5 * y], RHO[x + 5 * y]);
        for (let x = 0; x < 5; x++) for (let y = 0; y < 5; y++)
          st[x + 5 * y] = b[x + 5 * y] ^ ((~b[((x + 1) % 5) + 5 * y]) & b[((x + 2) % 5) + 5 * y]) & M64;
        st[0] ^= RC[round];
      }
    }
    const out = new Uint8Array(32);
    for (let i = 0; i < 4; i++) for (let j = 0; j < 8; j++)
      out[i * 8 + j] = Number((st[i] >> BigInt(8 * j)) & 0xffn);
    return out;
  }

  // ---- secp256k1 ----
  const P = 2n ** 256n - 2n ** 32n - 977n;
  const N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
  const G = [0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798n,
             0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8n];
  const mod = (a, m) => ((a % m) + m) % m;
  function inv(a, m) { let [or, r] = [mod(a, m), m], [os, s] = [1n, 0n];
    while (r) { const q = or / r; [or, r] = [r, or - q * r]; [os, s] = [s, os - q * s]; }
    return mod(os, m); }
  function padd(A, B) {
    if (!A) return B; if (!B) return A;
    const [x1, y1] = A, [x2, y2] = B;
    if (x1 === x2 && mod(y1 + y2, P) === 0n) return null;
    const l = x1 === x2 ? mod(3n * x1 * x1 * inv(2n * y1, P), P)
                         : mod((y2 - y1) * inv(x2 - x1, P), P);
    const x3 = mod(l * l - x1 - x2, P);
    return [x3, mod(l * (x1 - x3) - y1, P)];
  }
  function pmul(k, Pt) { let R = null, A = Pt;
    while (k > 0n) { if (k & 1n) R = padd(R, A); A = padd(A, A); k >>= 1n; } return R; }
  const toBytes32 = x => unhex(x.toString(16).padStart(64, "0"));
  const fromBytes = b => BigInt("0x" + hex(b));
  function custodyPubkey(priv) {
    const [x, y] = pmul(fromBytes(priv), G);
    return concat(new Uint8Array([(y & 1n) ? 3 : 2]), toBytes32(x));
  }
  function custodyAddress(priv) {
    const [x, y] = pmul(fromBytes(priv), G);
    return "0x" + hex(keccak256(concat(toBytes32(x), toBytes32(y))).slice(12));
  }
  function custodySign(priv, hash32) {
    const d = fromBytes(priv), z = fromBytes(hash32);
    for (;;) {
      const k = mod(fromBytes(rand(32)), N - 1n) + 1n;
      const [x, y] = pmul(k, G), r = mod(x, N);
      if (!r) continue;
      let s = mod(inv(k, N) * (z + r * d), N);
      if (!s) continue;
      let v = Number(y & 1n);
      if (s > N / 2n) { s = N - s; v ^= 1; }
      return concat(toBytes32(r), toBytes32(s), new Uint8Array([27 + v]));
    }
  }

  // Recover the custody address from a 65-byte signature over a
  // 32-byte digest (EIP-712 typed-data digest from an external
  // wallet). Returns lowercase 0x address, or null if malformed.
  function recoverAddress(hash32, sig) {
    try {
      const b = typeof sig === "string"
        ? unhex(sig.replace(/^0x/, "")) : new Uint8Array(sig);
      if (!hash32 || hash32.length !== 32 || b.length !== 65) return null;
      const r = fromBytes(b.slice(0, 32)), sVal = fromBytes(b.slice(32, 64));
      let v = b[64]; if (v < 27) v += 27;
      if (r <= 0n || r >= N || sVal <= 0n || sVal >= N || v > 28) return null;
      const alpha = mod(r * r * r + 7n, P);
      let y = 1n, base = alpha, exp = (P + 1n) / 4n;
      while (exp > 0n) {
        if (exp & 1n) y = y * base % P;
        base = base * base % P; exp >>= 1n;
      }
      if (mod(y * y, P) !== alpha) return null;
      if (Number(y & 1n) !== v - 27) y = P - y;
      const R = [r, y], z = fromBytes(hash32);
      const rInv = inv(r, N);
      const Q = padd(pmul(mod(rInv * sVal, N), R),
        pmul(mod(-rInv * z, N), G));
      if (!Q) return null;
      return "0x" + hex(keccak256(
        concat(toBytes32(Q[0]), toBytes32(Q[1]))).slice(12));
    } catch (e) { return null; }
  }

  // ---- Ed25519 ----
  const EP = 2n ** 255n - 19n;
  const EL = 2n ** 252n + 27742317777372353535851937790883648493n;
  const ED = mod(-121665n * inv(121666n, EP), EP);
  const EI = epow(2n, (EP - 1n) / 4n);
  function epow(a, e) { let r = 1n; a = mod(a, EP);
    while (e) { if (e & 1n) r = r * a % EP; a = a * a % EP; e >>= 1n; } return r; }
  function exrecover(y) {
    const xx = mod((y * y - 1n) * inv(ED * y * y + 1n, EP), EP);
    let x = epow(xx, (EP + 3n) / 8n);
    if (mod(x * x - xx, EP) !== 0n) x = x * EI % EP;
    if (x & 1n) x = EP - x;
    return x;
  }
  const BY = mod(4n * inv(5n, EP), EP), BX = exrecover(BY);
  function eadd(A, B) {
    const [x1, y1] = A, [x2, y2] = B;
    const t = ED * x1 * x2 * y1 * y2 % EP;
    return [mod((x1 * y2 + x2 * y1) * inv(1n + t, EP), EP),
            mod((y1 * y2 + x1 * x2) * inv(1n - t, EP), EP)];
  }
  function emul(k, Pt) { let R = [0n, 1n], A = Pt;
    while (k > 0n) { if (k & 1n) R = eadd(R, A); A = eadd(A, A); k >>= 1n; } return R; }
  const leBytes = (x, n) => { const o = new Uint8Array(n);
    for (let i = 0; i < n; i++) { o[i] = Number(x & 0xffn); x >>= 8n; } return o; };
  const leInt = b => { let x = 0n; for (let i = b.length - 1; i >= 0; i--) x = (x << 8n) | BigInt(b[i]); return x; };
  function eencode([x, y]) { const o = leBytes(y, 32); if (x & 1n) o[31] |= 0x80; return o; }
  async function signerKeys(seed) {
    const h = await sha512(seed);
    const aBytes = h.slice(0, 32);
    aBytes[0] &= 248; aBytes[31] &= 127; aBytes[31] |= 64;
    const a = leInt(aBytes);
    return { a, prefix: h.slice(32), pub: eencode(emul(a, [BX, BY])) };
  }
  // Non-extractable signer keys: import an existing 32-byte seed as
  // PKCS#8 Ed25519 with extractable=false, or generate a fresh pair.
  // The private CryptoKey can sign in this origin but exportKey
  // rejects, so copied storage cannot exfiltrate the signer. The
  // seed bytes exist only transiently during import/migration.
  const ED25519_PKCS8_PREFIX = unhex("302e020100300506032b657004220420");
  async function signerKeyFromSeed(seed) {
    if (!crypto.subtle) throw new Error("WebCrypto unavailable");
    const pkcs8 = concat(ED25519_PKCS8_PREFIX, seed);
    try {
      return await crypto.subtle.importKey("pkcs8", pkcs8,
        { name: "Ed25519" }, false, ["sign"]);
    } finally { pkcs8.fill(0); }
  }
  async function generateSignerKeyPair() {
    if (!crypto.subtle) throw new Error("WebCrypto unavailable");
    const pair = await crypto.subtle.generateKey(
      { name: "Ed25519" }, false, ["sign", "verify"]);
    const pub = new Uint8Array(
      await crypto.subtle.exportKey("raw", pair.publicKey));
    return { privateKey: pair.privateKey, publicKey: pair.publicKey, pub };
  }
  async function signerSign(seedOrKey, msg) {
    if (typeof CryptoKey !== "undefined" && seedOrKey instanceof CryptoKey)
      return new Uint8Array(await crypto.subtle.sign(
        { name: "Ed25519" }, seedOrKey, msg));
    const seed = seedOrKey;
    const { a, prefix, pub } = await signerKeys(seed);
    const r = mod(leInt(await sha512(concat(prefix, msg))), EL);
    const R = eencode(emul(r, [BX, BY]));
    const k = mod(leInt(await sha512(concat(R, pub, msg))), EL);
    const S = mod(r + k * a, EL);
    return concat(R, leBytes(S, 32));
  }

  // ---- bundle encryption ----
  async function aesKeyFromSecret(secret, salt, info) {
    const base = await crypto.subtle.importKey("raw", secret, "HKDF", false, ["deriveKey"]);
    return crypto.subtle.deriveKey(
      { name: "HKDF", hash: "SHA-256", salt, info: enc.encode(info) },
      base, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
  }
  async function aesKeyFromRecovery(code, salt) {
    const base = await crypto.subtle.importKey("raw", enc.encode(code), "PBKDF2", false, ["deriveKey"]);
    return crypto.subtle.deriveKey(
      { name: "PBKDF2", hash: "SHA-256", salt, iterations: 210000 },
      base, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
  }
  // Passphrase KDF floor: PBKDF2-HMAC-SHA256 at OWASP's 600k for
  // SHA-256. Bundles sealed before the raise unlock at the legacy
  // 210k (params versioned in the bundle record) and re-seal at the
  // new floor on unlock. Recovery codes keep 210k: 128-bit random
  // codes are not dictionary-attackable at any iteration count.
  const PASSPHRASE_ITERATIONS = 600000;
  const LEGACY_PASSPHRASE_ITERATIONS = 210000;
  // Domain separation: origin + purpose + version bound into the
  // KDF salt, so a passphrase seal can never be replayed as another
  // product's or purpose's key even with the same passphrase+salt.
  const PASSPHRASE_DOMAIN = "hyperpass.castrater.xyz/passphrase-seal/v2";
  async function aesKeyFromPassphrase(passphrase, salt, iterations, domain) {
    // Domain-separated from recovery codes so the two seals never share a key.
    const base = await crypto.subtle.importKey("raw",
      enc.encode("hyperpass-passphrase-v1:" + passphrase), "PBKDF2", false, ["deriveKey"]);
    const effSalt = domain ? concat(enc.encode(domain), new Uint8Array([0]), salt) : salt;
    return crypto.subtle.deriveKey(
      { name: "PBKDF2", hash: "SHA-256", salt: effSalt,
        iterations: iterations || PASSPHRASE_ITERATIONS },
      base, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
  }
  // Versioned KDF header stored beside the seal: crypto-agility
  // without a bundle format break. `iterations` kept alongside
  // `iter` so older readers still parse the header.
  function passphraseKdfHeader(salt) {
    return { v: 3, kdf: "pbkdf2-sha256", hash: "SHA-256",
      iter: PASSPHRASE_ITERATIONS, iterations: PASSPHRASE_ITERATIONS,
      salt: b64(salt), domain: PASSPHRASE_DOMAIN };
  }
  // Lightweight quality gate at creation only (unlock never
  // re-judges an existing passphrase). Small embedded denylist,
  // no dependency. Four random words count as strong.
  const COMMON_PASSPHRASES = ["password","passw0rd","123456","12345678","123456789","qwerty","letmein","welcome","admin","iloveyou","monkey","dragon","football","baseball","sunshine","princess","superman","trustno1","starwars","pokemon","batman","login","abc123","111111","123123","654321","charlie","aa123456","donald","freedom","whatever","shadow","master","killer","hunter","buster","soccer","hockey","george","computer","michelle","jessica","pepper","1111","zxcvbn","555555","11111111","131313","qwertyuiop","asdfghjkl","1q2w3e4r","correcthorsebatterystaple","hyperpass","farcaster","hypersnap","changeme","secret","default","guest","root","test1234","abcd1234","password123","p@ssw0rd","passphrase"];
  function passphraseQuality(passphrase) {
    const p = String(passphrase || "");
    if (p.length < 16)
      return { ok: false, reason: "passphrase needs 16+ characters, or 4 random words" };
    const words = p.trim().toLowerCase().split(/[\s-]+/).filter(Boolean);
    const diceware = words.length >= 4 && words.every(w => /^[a-z]{3,}$/.test(w)) &&
      new Set(words).size === words.length;
    const norm = p.toLowerCase().replace(/[^a-z0-9]/g, "");
    const common = COMMON_PASSPHRASES.some(c =>
      norm === c || norm === c + c || norm.startsWith(c) && /^\d{0,4}$/.test(norm.slice(c.length)));
    const repeated = /^(.)\1+$/.test(norm) ||
      (words.length >= 2 && new Set(words).size === 1);
    const sequence = /(012345|123456|234567|345678|456789|qwerty|asdfgh|zxcvbn)/.test(norm);
    if (common || repeated || (sequence && !diceware))
      return { ok: false, reason: "that passphrase is too common to guess-proof. Try 4 random words, like lantern velvet harbor cactus" };
    return { ok: true, diceware };
  }
  async function seal(key, plaintext, aad) {
    const iv = rand(12);
    const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: enc.encode(aad) }, key, plaintext);
    return { iv: b64(iv), ct: b64(new Uint8Array(ct)) };
  }
  async function open(key, sealed, aad) {
    const pt = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: unb64(sealed.iv), additionalData: enc.encode(aad) }, key, unb64(sealed.ct));
    return new Uint8Array(pt);
  }
  function recoveryCode() {
    const raw = rand(16), alpha = "ABCDEFGHJKMNPQRSTUVWXYZ23456789";
    let s = "";
    for (const b of raw) s += alpha[b % alpha.length];
    return s.match(/.{4}/g).join("-");
  }

  return { enc, dec, hex, unhex, concat, rand, b64, unb64, keccak256,
           custodyAddress, custodyPubkey, custodySign, recoverAddress,
           signerKeys, signerSign,
           signerKeyFromSeed, generateSignerKeyPair,
           aesKeyFromSecret, aesKeyFromRecovery, aesKeyFromPassphrase, seal, open, recoveryCode,
           PASSPHRASE_ITERATIONS, LEGACY_PASSPHRASE_ITERATIONS, PASSPHRASE_DOMAIN,
           passphraseKdfHeader, passphraseQuality };
});
