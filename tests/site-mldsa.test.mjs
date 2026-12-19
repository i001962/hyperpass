// Run: cd tests && npm install && node site-mldsa.test.mjs
import assert from 'node:assert';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { deriveSiteKey, bytesToHex } from '../site-key.js';
import {
  deriveMlDsaSeed, deriveSiteMlDsaKey, createSiteBinding, verifySiteBinding,
} from '../site-mldsa.js';

const vectors = JSON.parse(readFileSync(new URL('../docs/site-key-vectors.json', import.meta.url)));
const entropy = new TextEncoder().encode(vectors.entropy_utf8);
const sha256 = b => createHash('sha256').update(b).digest('hex');
const v = vectors.mldsa65;

const seed = await deriveMlDsaSeed(entropy, 0);
assert.equal(sha256(seed), v.seed_sha256, 'mldsa seed');

const mlDsaKey = await deriveSiteMlDsaKey(entropy, 0, ml_dsa65);
assert.equal(mlDsaKey.publicKey.length, v.public_key_bytes, 'mldsa public key size');
assert.equal(sha256(mlDsaKey.publicKey), v.public_key_sha256, 'mldsa public key');

const other = await deriveSiteMlDsaKey(entropy, 1, ml_dsa65);
assert.notEqual(sha256(other.publicKey), v.public_key_sha256, 'index changes mldsa key');

// The whole binding regenerates from entropy alone, byte for byte.
const siteKey = await deriveSiteKey(entropy, 0);
const binding = await createSiteBinding({
  siteKey, mlDsaKey, mlDsa65: ml_dsa65,
  created: v.binding.created, sequence: v.binding.sequence,
});
assert.equal(sha256(binding.payload), v.binding.payload_sha256, 'binding payload');
assert.equal(binding.cbor.length, v.binding.cbor_bytes, 'binding size');
assert.equal(sha256(binding.cbor), v.binding.cbor_sha256, 'binding cbor');
assert.equal(bytesToHex(binding.edSignature), v.binding.ed_signature_hex, 'binding ed signature');
assert.equal(sha256(binding.mlDsaSignature), v.binding.mldsa_signature_sha256,
  'binding mldsa signature');
assert.equal(await verifySiteBinding(binding.cbor, ml_dsa65), true, 'binding verifies');

const againKey = await deriveSiteMlDsaKey(entropy, 0, ml_dsa65);
const again = await createSiteBinding({
  siteKey: await deriveSiteKey(entropy, 0), mlDsaKey: againKey, mlDsa65: ml_dsa65,
  created: v.binding.created, sequence: v.binding.sequence,
});
assert.deepEqual(again.cbor, binding.cbor, 'binding reproducible from entropy alone');

// Rotation: sequence 2 carries the previous key's co-signature.
const rotated = await createSiteBinding({
  siteKey, mlDsaKey, mlDsa65: ml_dsa65,
  created: v.binding.created + 60, sequence: 2, previousMlDsaKey: other,
});
assert.equal(await verifySiteBinding(rotated.cbor, ml_dsa65, other.publicKey), true,
  'rotated binding verifies with previous key');
assert.equal(await verifySiteBinding(rotated.cbor, ml_dsa65, mlDsaKey.publicKey), false,
  'rotated binding rejects wrong previous key');
await assert.rejects(createSiteBinding({
  siteKey, mlDsaKey, mlDsa65: ml_dsa65,
  created: v.binding.created, sequence: 2,
}), /previous ML-DSA key/, 'sequence 2 without previous key rejected');

const tampered = new Uint8Array(binding.cbor);
tampered[tampered.length - 1] ^= 1;
assert.equal(await verifySiteBinding(tampered, ml_dsa65), false, 'tampered binding rejected');

console.log('site-mldsa vectors: all pass');
console.log('mldsa public key sha256:', v.public_key_sha256);
console.log('binding cbor sha256:', v.binding.cbor_sha256);
