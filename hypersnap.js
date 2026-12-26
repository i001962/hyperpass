/* Hypersnap message building in the browser: BLAKE3, SHA-256 PoW,
   protobuf encoding, EIP-712 signing. No dependencies.
   Formats verified against snap_onboard_throwaway.py / hypersnap main. */
(function (root, factory) {
  if (typeof module === "object" && module.exports) module.exports = factory(require("./auth-crypto.js"));
  else root.HSHypersnap = factory(root.HSAuth);
})(typeof self !== "undefined" ? self : this, function (A) {
  "use strict";
  const { enc, hex, unhex, concat, keccak256, custodyAddress, custodySign, signerSign } = A;
  const FARCASTER_EPOCH = 1609459200;
  const nowFc = () => Math.floor(Date.now() / 1000) - FARCASTER_EPOCH;

  // ---- SHA-256 (sync, for PoW mining) ----
  const K256 = new Uint32Array([
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2]);
  function sha256(msg) {
    const H = new Uint32Array([0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,
                               0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19]);
    const len = msg.length, total = ((len + 9 + 63) >> 6) << 6;
    const buf = new Uint8Array(total); buf.set(msg); buf[len] = 0x80;
    const dv = new DataView(buf.buffer);
    dv.setUint32(total - 4, len * 8);
    const w = new Uint32Array(64);
    const rotr = (x, n) => (x >>> n) | (x << (32 - n));
    for (let off = 0; off < total; off += 64) {
      for (let i = 0; i < 16; i++) w[i] = dv.getUint32(off + i * 4);
      for (let i = 16; i < 64; i++) {
        const s0 = rotr(w[i-15],7) ^ rotr(w[i-15],18) ^ (w[i-15] >>> 3);
        const s1 = rotr(w[i-2],17) ^ rotr(w[i-2],19) ^ (w[i-2] >>> 10);
        w[i] = (w[i-16] + s0 + w[i-7] + s1) | 0;
      }
      let [a,b,c,d,e,f,g,h] = H;
      for (let i = 0; i < 64; i++) {
        const S1 = rotr(e,6) ^ rotr(e,11) ^ rotr(e,25);
        const ch = (e & f) ^ (~e & g);
        const t1 = (h + S1 + ch + K256[i] + w[i]) | 0;
        const S0 = rotr(a,2) ^ rotr(a,13) ^ rotr(a,22);
        const maj = (a & b) ^ (a & c) ^ (b & c);
        const t2 = (S0 + maj) | 0;
        h=g; g=f; f=e; e=(d+t1)|0; d=c; c=b; b=a; a=(t1+t2)|0;
      }
      H[0]=(H[0]+a)|0; H[1]=(H[1]+b)|0; H[2]=(H[2]+c)|0; H[3]=(H[3]+d)|0;
      H[4]=(H[4]+e)|0; H[5]=(H[5]+f)|0; H[6]=(H[6]+g)|0; H[7]=(H[7]+h)|0;
    }
    const out = new Uint8Array(32), odv = new DataView(out.buffer);
    H.forEach((x, i) => odv.setUint32(i * 4, x));
    return out;
  }

  // ---- BLAKE3 ----
  const BIV = new Uint32Array([0x6A09E667,0xBB67AE85,0x3C6EF372,0xA54FF53A,
                               0x510E527F,0x9B05688C,0x1F83D9AB,0x5BE0CD19]);
  const PERM = [2,6,3,10,7,0,4,13,1,11,12,5,9,14,15,8];
  function bcompress(cv, block, counter, blockLen, flags) {
    const m = new Uint32Array(16), dv = new DataView(block.buffer, block.byteOffset, 64);
    for (let i = 0; i < 16; i++) m[i] = dv.getUint32(i * 4, true);
    const s = new Uint32Array(16);
    s.set(cv); s.set(BIV, 8);
    s[12] = counter >>> 0; s[13] = Math.floor(counter / 4294967296);
    s[14] = blockLen; s[15] = flags;
    const rotr = (x, n) => (x >>> n) | (x << (32 - n));
    const g = (a,b,c,d,x,y) => {
      s[a] = (s[a] + s[b] + x) | 0; s[d] = rotr(s[d] ^ s[a], 16);
      s[c] = (s[c] + s[d]) | 0;     s[b] = rotr(s[b] ^ s[c], 12);
      s[a] = (s[a] + s[b] + y) | 0; s[d] = rotr(s[d] ^ s[a], 8);
      s[c] = (s[c] + s[d]) | 0;     s[b] = rotr(s[b] ^ s[c], 7);
    };
    let msg = m;
    for (let round = 0; round < 7; round++) {
      g(0,4,8,12,msg[0],msg[1]);   g(1,5,9,13,msg[2],msg[3]);
      g(2,6,10,14,msg[4],msg[5]);  g(3,7,11,15,msg[6],msg[7]);
      g(0,5,10,15,msg[8],msg[9]);  g(1,6,11,12,msg[10],msg[11]);
      g(2,7,8,13,msg[12],msg[13]); g(3,4,9,14,msg[14],msg[15]);
      if (round < 6) { const p = new Uint32Array(16);
        PERM.forEach((src, i) => p[i] = msg[src]); msg = p; }
    }
    const out = new Uint32Array(16);
    for (let i = 0; i < 8; i++) { out[i] = s[i] ^ s[i + 8]; out[i + 8] = s[i + 8] ^ cv[i]; }
    return out;
  }
  function chunkOutput(chunk, counter, flags) {
    let cv = BIV, blocks = Math.max(1, Math.ceil(chunk.length / 64));
    for (let i = 0; i < blocks; i++) {
      const slice = chunk.slice(i * 64, (i + 1) * 64);
      const block = new Uint8Array(64); block.set(slice);
      const f = flags | (i === 0 ? 1 : 0) | (i === blocks - 1 ? 2 : 0);
      if (i === blocks - 1)
        return { cv, block, counter, blockLen: slice.length, flags: f };
      cv = bcompress(cv, block, counter, 64, f).slice(0, 8);
    }
  }
  const outCv = o => bcompress(o.cv, o.block, o.counter, o.blockLen, o.flags).slice(0, 8);
  function parentOutput(leftCv, rightCv, flags) {
    const block = new Uint8Array(64);
    const dv = new DataView(block.buffer);
    leftCv.forEach((x, i) => dv.setUint32(i * 4, x, true));
    rightCv.forEach((x, i) => dv.setUint32(32 + i * 4, x, true));
    return { cv: BIV, block, counter: 0, blockLen: 64, flags: flags | 4 };
  }
  function blake3(input, outLen = 32) {
    const chunks = Math.max(1, Math.ceil(input.length / 1024));
    let output = null; const stack = [];
    for (let c = 0; c < chunks; c++) {
      const chunk = input.slice(c * 1024, (c + 1) * 1024);
      if (c === chunks - 1) { output = chunkOutput(chunk, c, 0); break; }
      let cv = outCv(chunkOutput(chunk, c, 0));
      let total = c + 1;
      while ((total & 1) === 0) { cv = outCv(parentOutput(stack.pop(), cv, 0)); total >>= 1; }
      stack.push(cv);
    }
    while (stack.length) output = parentOutput(stack.pop(), outCv(output), 0);
    const out = new Uint8Array(outLen);
    for (let i = 0, done = 0; done < outLen; i++) {
      const words = bcompress(output.cv, output.block, i, output.blockLen, output.flags | 8);
      const bytes = new Uint8Array(64), dv = new DataView(bytes.buffer);
      words.forEach((x, j) => dv.setUint32(j * 4, x, true));
      const take = Math.min(64, outLen - done);
      out.set(bytes.slice(0, take), done); done += take;
    }
    return out;
  }
  const blake3_20 = b => blake3(b, 20);

  // ---- protobuf encoding ----
  function varint(x) {
    let v = BigInt(x); const out = [];
    do { let b = Number(v & 0x7fn); v >>= 7n; if (v) b |= 0x80; out.push(b); } while (v);
    return new Uint8Array(out);
  }
  const tag = (field, wire) => varint(field * 8 + wire);
  const pVar = (field, x) => concat(tag(field, 0), varint(x));
  const pBytes = (field, b) => concat(tag(field, 2), varint(b.length), b);
  const pStr = (field, s) => pBytes(field, enc.encode(s));
  const pPacked = (field, xs) => pBytes(field, concat(...xs.map(varint)));

  function envelope(dataBytes, signature, signerPub) {
    const hash = blake3_20(dataBytes);
    const parts = [pBytes(1, dataBytes), pBytes(2, hash), pVar(3, 1)];
    if (signature) parts.push(pBytes(4, signature), pVar(5, 1), pBytes(6, signerPub));
    parts.push(pBytes(7, dataBytes));
    return { message: concat(...parts), hash };
  }

  // ---- EIP-712 ----
  const word = x => { const o = new Uint8Array(32); let v = BigInt(x);
    for (let i = 31; i >= 0; i--) { o[i] = Number(v & 0xffn); v >>= 8n; } return o; };
  const addrWord = a => concat(new Uint8Array(12), unhex(a));
  function domainSep(name, version, chainId) {
    return keccak256(concat(
      keccak256(enc.encode("EIP712Domain(string name,string version,uint256 chainId)")),
      keccak256(enc.encode(name)), keccak256(enc.encode(version)), word(chainId)));
  }
  const eip712Digest = (domain, structHash) =>
    keccak256(concat(new Uint8Array([0x19, 0x01]), domain, structHash));

  // ---- PoW ----
  function powHash(custody20, anchor32, nonce) {
    const n = new Uint8Array(8); new DataView(n.buffer).setBigUint64(0, BigInt(nonce));
    return sha256(concat(enc.encode("hyper.onboard.pow:"), custody20, anchor32, n));
  }
  function targetMet(h, bits) {
    const full = Math.floor(bits / 8), rest = bits % 8;
    for (let i = 0; i < full; i++) if (h[i] !== 0) return false;
    return rest === 0 || h[full] < (1 << (8 - rest));
  }
  function minePow(custody20, anchor32, bits, onProgress) {
    for (let nonce = 0; ; nonce++) {
      if (targetMet(powHash(custody20, anchor32, nonce), bits)) return nonce;
      if (onProgress && nonce % 200000 === 0 && nonce > 0) onProgress(nonce);
    }
  }
  function gateCommitment(nonce, bits) {
    const n = new Uint8Array(8); new DataView(n.buffer).setBigUint64(0, BigInt(nonce));
    const d = new Uint8Array(4); new DataView(d.buffer).setUint32(0, bits);
    return sha256(concat(enc.encode("hyper.onboard.pow.commitment:"), n, d));
  }

  // ---- messages ----
  function buildNativeOnboard({ custodyPriv, anchorHeight, anchorHash, bits, nonce, timestamp, network }) {
    const custody = custodyAddress(custodyPriv), custody20 = unhex(custody);
    const commitment = gateCommitment(nonce, bits);
    const typeHash = keccak256(enc.encode(
      "HyperNativeOnboard(address custody,uint64 anchor_block_height,bytes32 anchor_block_hash,bytes32 gate_commitment)"));
    const structHash = keccak256(concat(typeHash, addrWord(custody),
      word(anchorHeight), anchorHash, commitment));
    const sig = custodySign(custodyPriv,
      eip712Digest(domainSep("HypersnapNativeOnboard", "1", 10), structHash));
    const nonceBytes = new Uint8Array(8);
    new DataView(nonceBytes.buffer).setBigUint64(0, BigInt(nonce));
    const pow = concat(pBytes(1, nonceBytes), pVar(2, bits));
    const body = concat(pBytes(1, custody20), pBytes(2, sig),
      pVar(3, anchorHeight), pBytes(4, anchorHash), pBytes(5, pow));
    const data = concat(pVar(1, 160), pVar(3, timestamp || nowFc()),
      pVar(4, network || 1), pBytes(1160, body));
    return envelope(data, null, null);
  }

  // ---- external (BYO) custody: typed data only ----
  // An external wallet never sees a generic signing request from
  // Hyperpass. It signs exactly two EIP-712 structs, KeyAdd and
  // SignedKeyRequest, both naming the FID, the app-local signer
  // public key, scopes, ttl, nonce and deadline. The structs below
  // are the consent; there is no personal_sign / eth_sign path.
  const KEYADD_DOMAIN = { name: "Farcaster KeyAdd", version: "1", chainId: 1 };
  // EIP712Domain must be spelled out in the types sent to a wallet:
  // MetaMask's sanitizeData defaults a missing EIP712Domain to an
  // empty field list, so it signs an empty-domain digest the node
  // rejects as SignedKeyRequest metadata signature verify failure.
  // viem (Quilcast) adds these fields automatically; raw
  // eth_signTypedData_v4 does not.
  const EIP712_DOMAIN_TYPE = [
    { name: "name", type: "string" },
    { name: "version", type: "string" },
    { name: "chainId", type: "uint256" }];
  const KEYADD_TYPES = {
    KeyAdd: [
      { name: "fid", type: "uint256" }, { name: "key", type: "bytes" },
      { name: "keyType", type: "uint32" },
      { name: "scopes", type: "uint32[]" }, { name: "ttl", type: "uint32" },
      { name: "nonce", type: "uint32" },
      { name: "deadline", type: "uint256" }],
    SignedKeyRequest: [
      { name: "requestFid", type: "uint256" },
      { name: "key", type: "bytes" },
      { name: "deadline", type: "uint256" }],
    KeyRemove: [
      { name: "fid", type: "uint256" }, { name: "key", type: "bytes" },
      { name: "nonce", type: "uint32" },
      { name: "deadline", type: "uint256" }],
  };
  function keyAddTypedData({ fid, signerPub, scopes, ttl, nonce, deadline }) {
    const key = "0x" + hex(signerPub);
    return {
      keyAdd: { domain: KEYADD_DOMAIN,
        types: { EIP712Domain: EIP712_DOMAIN_TYPE,
          KeyAdd: KEYADD_TYPES.KeyAdd },
        primaryType: "KeyAdd",
        message: { fid: String(fid), key, keyType: 1,
          scopes: scopes.map(Number), ttl: Number(ttl),
          nonce: Number(nonce), deadline: String(deadline) } },
      signedKeyRequest: { domain: KEYADD_DOMAIN,
        types: { EIP712Domain: EIP712_DOMAIN_TYPE,
          SignedKeyRequest: KEYADD_TYPES.SignedKeyRequest },
        primaryType: "SignedKeyRequest",
        message: { requestFid: String(fid), key,
          deadline: String(deadline) } },
    };
  }
  function keyRemoveTypedData({ fid, key, nonce, deadline }) {
    return { domain: KEYADD_DOMAIN,
      types: { EIP712Domain: EIP712_DOMAIN_TYPE,
        KeyRemove: KEYADD_TYPES.KeyRemove },
      primaryType: "KeyRemove",
      message: { fid: String(fid), key: "0x" + hex(key),
        nonce: Number(nonce), deadline: String(deadline) } };
  }
  // EIP-712 digest for the three structs above. Wallets compute this
  // themselves from the typed data; this exists so tests (and any
  // local verifier) can prove the JSON a wallet signs hashes to the
  // exact struct the node checks. Supports only the field types in
  // KEYADD_TYPES; anything else throws instead of guessing.
  function typedDataDigest(td) {
    const dom = td.types && td.types.EIP712Domain;
    if (!dom || dom.map(f => f.type + " " + f.name).join(",") !==
        "string name,string version,uint256 chainId")
      throw new Error("typed data missing EIP712Domain fields: " +
        "wallets would sign an empty-domain digest");
    const fields = td.types[td.primaryType];
    const typeStr = td.primaryType + "(" +
      fields.map(f => f.type + " " + f.name).join(",") + ")";
    const encVal = (type, v) => {
      if (type === "bytes") return keccak256(unhex(String(v).replace(/^0x/, "")));
      if (type === "string") return keccak256(enc.encode(String(v)));
      if (type === "bool") return word(v ? 1 : 0);
      if (type === "address") return addrWord(v);
      if (type.endsWith("[]"))
        return keccak256(concat(...v.map(x => encVal(type.slice(0, -2), x))));
      if (/^u?int\d*$/.test(type)) return word(BigInt(v));
      throw new Error("typedDataDigest: unsupported type " + type);
    };
    const structHash = keccak256(concat(keccak256(enc.encode(typeStr)),
      ...fields.map(f => encVal(f.type, td.message[f.name]))));
    return eip712Digest(
      domainSep(td.domain.name, td.domain.version, td.domain.chainId),
      structHash);
  }
  const normSig = sig => {
    const b = typeof sig === "string" ? unhex(sig.replace(/^0x/, "")) : sig;
    if (!b || b.length !== 65) throw new Error("wallet returned a bad signature");
    const out = new Uint8Array(b);
    if (out[64] < 27) out[64] += 27; // some wallets return v as 0/1
    return out;
  };
  async function keyAddEnvelope({ custody, signerPub, kaSig, skrSig, fid,
      timestamp, scopes, ttl, nonce, deadline, envelopeKey, envelopePub, network }) {
    const metadata = concat(word(0x20), word(fid), addrWord(custody), word(0x80),
      word(deadline), word(skrSig.length), skrSig, new Uint8Array(31));
    const body = concat(pBytes(1, signerPub), pVar(2, 1), pBytes(3, kaSig),
      pVar(4, deadline), pVar(5, nonce), pBytes(6, metadata), pVar(7, 1),
      pPacked(9, scopes), pVar(10, ttl));
    const data = concat(pVar(1, 16), pVar(2, fid), pVar(3, timestamp || nowFc()),
      pVar(4, network || 1), pBytes(19, body));
    const hash = blake3_20(data);
    const sig = await signerSign(envelopeKey, hash);
    return envelope(data, sig, envelopePub || signerPub);
  }
  async function buildKeyAdd({ custodyPriv, signerSeed, signerPub, fid, timestamp, scopes: scopeArg, ttl: ttlArg, nonce: nonceArg, envelopeSeed, envelopePub, network }) {
    const custody = custodyAddress(custodyPriv);
    const ts = timestamp || nowFc();
    const deadline = ts + 86400;
    const scopes = scopeArg || [1, 2, 3, 4, 5, 6, 11, 12], ttl = ttlArg || 30 * 86400, nonce = nonceArg || 1;
    const td = keyAddTypedData({ fid, signerPub, scopes, ttl, nonce, deadline });
    const kaSig = custodySign(custodyPriv, typedDataDigest(td.keyAdd));
    const skrSig = custodySign(custodyPriv, typedDataDigest(td.signedKeyRequest));
    return keyAddEnvelope({ custody, signerPub, kaSig, skrSig, fid,
      timestamp: ts, scopes, ttl, nonce, deadline,
      envelopeKey: envelopeSeed || signerSeed, envelopePub, network });
  }
  // BYO custody: custody signatures come from the user's external
  // wallet (eth_signTypedData_v4 over keyAddTypedData), the envelope
  // is signed by the app-local non-extractable signer CryptoKey.
  async function buildKeyAddExternal({ custody, signerKey, signerPub, fid,
      timestamp, scopes, ttl, nonce, deadline, kaSig, skrSig, network }) {
    return keyAddEnvelope({ custody, signerPub,
      kaSig: normSig(kaSig), skrSig: normSig(skrSig), fid,
      timestamp, scopes, ttl, nonce, deadline,
      envelopeKey: signerKey, network });
  }

  async function signed({ signerSeed, signerPub, fid, type, bodyField, body, timestamp, network }) {
    const data = concat(pVar(1, type), pVar(2, fid), pVar(3, timestamp || nowFc()),
      pVar(4, network || 1), pBytes(bodyField, body));
    const hash = blake3_20(data);
    const sig = await signerSign(signerSeed, hash);
    return envelope(data, sig, signerPub);
  }
  const castId = (fid, hash) => concat(pVar(1, fid), pBytes(2, unhex(hash)));

  async function buildCast({ signerSeed, signerPub, fid, text, parentFid, parentHash, parentUrl, embedUrl, quoteFid, quoteHash, timestamp, network }) {
    const parts = [];
    if (parentFid && parentHash) parts.push(pBytes(3, castId(parentFid, parentHash)));
    else if (parentUrl) parts.push(pStr(7, parentUrl));
    parts.push(pStr(4, text));
    if (embedUrl) parts.push(pBytes(6, pStr(1, embedUrl)));
    if (quoteFid && quoteHash) parts.push(pBytes(6, pBytes(2, castId(quoteFid, quoteHash))));
    const body = concat(...parts);
    const data = concat(pVar(1, 1), pVar(2, fid), pVar(3, timestamp || nowFc()),
      pVar(4, network || 1), pBytes(5, body));
    const hash = blake3_20(data);
    const sig = await signerSign(signerSeed, hash);
    return envelope(data, sig, signerPub);
  }

  async function buildUserData({ signerSeed, signerPub, fid, userDataType, value, timestamp, network }) {
    const body = concat(pVar(1, userDataType), pStr(2, value));
    const data = concat(pVar(1, 11), pVar(2, fid), pVar(3, timestamp || nowFc()),
      pVar(4, network || 1), pBytes(12, body));
    const hash = blake3_20(data);
    const sig = await signerSign(signerSeed, hash);
    return envelope(data, sig, signerPub);
  }

  // Reaction type 1=like 2=recast. Message type 3=add 4=remove.
  async function buildReaction({ signerSeed, signerPub, fid, reactionType, targetFid, targetHash, remove, timestamp, network }) {
    const body = concat(pVar(1, reactionType), pBytes(2, castId(targetFid, targetHash)));
    return signed({ signerSeed, signerPub, fid, type: remove ? 4 : 3, bodyField: 7, body, timestamp, network });
  }
  // Link type "follow". Message type 5=add 6=remove.
  async function buildLink({ signerSeed, signerPub, fid, targetFid, remove, timestamp, network }) {
    const body = concat(pStr(1, "follow"), pVar(3, targetFid));
    return signed({ signerSeed, signerPub, fid, type: remove ? 6 : 5, bodyField: 14, body, timestamp, network });
  }
  async function buildCastRemove({ signerSeed, signerPub, fid, targetHash, timestamp, network }) {
    const body = pBytes(1, unhex(targetHash));
    return signed({ signerSeed, signerPub, fid, type: 2, bodyField: 6, body, timestamp, network });
  }

  async function buildKeyRemove({ custodyPriv, signerSeed, signerPub, fid, key, timestamp, network, nonce: nonceArg }) {
    const deadline = (timestamp || nowFc()) + 86400;
    // Caller allocates from the node's currentUserNonce (strictly
    // greater per op); clock seconds are only a fallback.
    const nonce = nonceArg || Math.floor(Date.now() / 1000);
    const sig = custodySign(custodyPriv, typedDataDigest(
      keyRemoveTypedData({ fid, key, nonce, deadline })));
    const body = concat(pBytes(1, key), pBytes(2, sig), pVar(3, 1), pVar(4, deadline), pVar(5, nonce));
    return signed({ signerSeed, signerPub, fid, type: 17, bodyField: 20, body, timestamp, network });
  }
  // BYO custody revoke: wallet signs KeyRemove typed data, envelope
  // signed by the app-local signer being removed.
  async function buildKeyRemoveExternal({ signerKey, signerPub, fid, key,
      timestamp, nonce, deadline, sig, network }) {
    const body = concat(pBytes(1, key), pBytes(2, normSig(sig)),
      pVar(3, 1), pVar(4, deadline), pVar(5, nonce));
    const data = concat(pVar(1, 17), pVar(2, fid),
      pVar(3, timestamp || nowFc()), pVar(4, network || 1),
      pBytes(20, body));
    const hash = blake3_20(data);
    const envSig = await signerSign(signerKey, hash);
    return envelope(data, envSig, signerPub);
  }
  return { sha256, blake3, blake3_20, minePow, gateCommitment, nowFc, buildKeyRemove,
           keyAddTypedData, keyRemoveTypedData, typedDataDigest,
           buildKeyAddExternal, buildKeyRemoveExternal,
           buildNativeOnboard, buildKeyAdd, buildCast, buildUserData,
           buildReaction, buildLink, buildCastRemove };
});
