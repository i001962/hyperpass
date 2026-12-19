// Run: node tests/site-key.test.mjs
import assert from 'node:assert';
import { readFileSync } from 'node:fs';
import { deriveSiteKey, deriveSiteName, signIpnsRecord, verifyIpnsRecord, bytesToHex } from '../site-key.js';

const vectors = JSON.parse(readFileSync(new URL('../docs/site-key-vectors.json', import.meta.url)));
const entropy = new TextEncoder().encode(vectors.entropy_utf8);

const siteKey = await deriveSiteKey(entropy, 0);
assert.equal(bytesToHex(siteKey.publicKey), vectors.public_key_hex, 'public key');
assert.equal(siteKey.ipnsName, vectors.ipns_name, 'ipns name');

const again = await deriveSiteKey(entropy, 0);
assert.equal(again.ipnsName, siteKey.ipnsName, 'deterministic');

const display = await deriveSiteName(entropy, 0);
assert.equal(display.ipnsName, vectors.ipns_name, 'display name');
assert.equal('privateKey' in display, false, 'display path returns no signing key');

const other = await deriveSiteKey(entropy, 1);
assert.notEqual(other.ipnsName, siteKey.ipnsName, 'index changes site');

const record = await signIpnsRecord(siteKey, {
  value: vectors.record.value,
  validity: vectors.record.validity,
  sequence: vectors.record.sequence,
  ttlNs: vectors.record.ttl_ns,
});
assert.equal(bytesToHex(record.data), vectors.record.data_cbor_hex, 'record data');
assert.equal(bytesToHex(record.signature), vectors.record.signature_hex, 'signature');
assert.equal(await verifyIpnsRecord(siteKey.publicKey, record), true, 'verify');

console.log('site-key vectors: all pass');
console.log('ipns name:', siteKey.ipnsName);
