// Custody (secp256k1) signature recovery for native clients.
import { fromHex } from "./proto.js";

// Custody (secp256k1) signature recovery for native clients: a
// native app that unlocked the encrypted bundle holds custodyPriv
// briefly in-process and authorizes ciphertext writes by signing
// the same statement a browser device signer signs. Signature is
// 65-byte r||s||v (v 27/28) over SHA-256(statement), exactly
// auth-crypto custodySign output. PRF output and custody never
// reach this server; only the signature does.
const KECCAK_RC = [0x1n,0x8082n,0x800000000000808an,0x8000000080008000n,0x808bn,0x80000001n,
  0x8000000080008081n,0x8000000000008009n,0x8an,0x88n,0x80008009n,0x8000000an,0x8000808bn,
  0x800000000000008bn,0x8000000000008089n,0x8000000000008003n,0x8000000000008002n,
  0x8000000000000080n,0x800an,0x800000008000000an,0x8000000080008081n,0x8000000000008080n,
  0x80000001n,0x8000000080008008n];
const KECCAK_RHO = [0,1,62,28,27,36,44,6,55,20,3,10,43,25,39,41,45,15,21,8,18,2,61,56,14];
const M64 = (1n << 64n) - 1n;
function keccak256(msg) {
  const rate = 136, st = new Array(25).fill(0n);
  const rol = (x, n) => n === 0 ? x : ((x << BigInt(n)) | (x >> BigInt(64 - n))) & M64;
  const padded = new Uint8Array(msg.length + 1);
  padded.set(msg); padded[msg.length] = 0x01;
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
        b[y + 5 * ((2 * x + 3 * y) % 5)] = rol(st[x + 5 * y], KECCAK_RHO[x + 5 * y]);
      for (let x = 0; x < 5; x++) for (let y = 0; y < 5; y++)
        st[x + 5 * y] = b[x + 5 * y] ^ ((~b[((x + 1) % 5) + 5 * y]) & b[((x + 2) % 5) + 5 * y]) & M64;
      st[0] ^= KECCAK_RC[round];
    }
  }
  const out = new Uint8Array(32);
  for (let i = 0; i < 4; i++) for (let j = 0; j < 8; j++)
    out[i * 8 + j] = Number((st[i] >> BigInt(8 * j)) & 0xffn);
  return out;
}
const SECP_P = 2n ** 256n - 2n ** 32n - 977n;
const SECP_N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const modP = (a, m) => ((a % m) + m) % m;
function invMod(a, m) { let [or, r] = [modP(a, m), m], [os, s] = [1n, 0n];
  while (r) { const q = or / r; [or, r] = [r, or - q * r]; [os, s] = [s, os - q * s]; }
  return modP(os, m); }
function ecAdd(A, B) {
  if (!A) return B; if (!B) return A;
  const [x1, y1] = A, [x2, y2] = B;
  if (x1 === x2 && modP(y1 + y2, SECP_P) === 0n) return null;
  const l = x1 === x2 ? modP(3n * x1 * x1 * invMod(2n * y1, SECP_P), SECP_P)
                       : modP((y2 - y1) * invMod(x2 - x1, SECP_P), SECP_P);
  const x3 = modP(l * l - x1 - x2, SECP_P);
  return [x3, modP(l * (x1 - x3) - y1, SECP_P)];
}
function ecMul(k, Pt) { let R = null, A = Pt;
  while (k > 0n) { if (k & 1n) R = ecAdd(R, A); A = ecAdd(A, A); k >>= 1n; } return R; }
const bytesToBig = b => BigInt("0x" + [...b].map(x => x.toString(16).padStart(2, "0")).join(""));
const bigTo32 = x => fromHex(x.toString(16).padStart(64, "0"));
async function recoverCustody(statement, sigHex) {
  try {
    if (!/^[0-9a-fA-F]{130}$/.test(String(sigHex || ""))) return null;
    const sig = fromHex(sigHex);
    const r = bytesToBig(sig.slice(0, 32)), s = bytesToBig(sig.slice(32, 64));
    const v = sig[64];
    if (r <= 0n || r >= SECP_N || s <= 0n || s > SECP_N / 2n || (v !== 27 && v !== 28))
      return null;
    const digest = new Uint8Array(await crypto.subtle.digest(
      "SHA-256", new TextEncoder().encode(statement)));
    const z = bytesToBig(digest);
    // R = (r, y) with y parity v-27; Q = r^-1 (sR - zG)
    const ySq = modP(r * r * r + 7n, SECP_P);
    let y = 1n, base = ySq, exp = (SECP_P + 1n) / 4n;
    while (exp > 0n) { if (exp & 1n) y = y * base % SECP_P; base = base * base % SECP_P; exp >>= 1n; }
    if (y * y % SECP_P !== ySq) return null;
    if (Number(y & 1n) !== v - 27) y = SECP_P - y;
    const G = [0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798n,
               0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8n];
    const sR = ecMul(s, [r, y]);
    const zG = ecMul(modP(z, SECP_N), G);
    const diff = ecAdd(sR, [zG[0], SECP_P - zG[1]]);
    const Q = ecMul(invMod(r, SECP_N), diff);
    if (!Q) return null;
    const pub = new Uint8Array(64);
    pub.set(bigTo32(Q[0]), 0); pub.set(bigTo32(Q[1]), 32);
    return "0x" + [...keccak256(pub).slice(12)]
      .map(x => x.toString(16).padStart(2, "0")).join("");
  } catch { return null; }
}
async function custodySigOk(custody, statement, sigHex) {
  if (!/^0x[0-9a-fA-F]{40}$/.test(String(custody || ""))) return false;
  const recovered = await recoverCustody(statement, sigHex);
  return !!recovered && recovered.toLowerCase() === String(custody).toLowerCase();
}


export { keccak256, recoverCustody, custodySigOk };
