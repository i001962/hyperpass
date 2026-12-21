// Run: node tests/site-delegation.test.mjs
import assert from 'node:assert';
import { readFileSync } from 'node:fs';
import { deriveSiteKey, deriveSiteKeySeed, siteKeyFromSeed,
  signIpnsRecord, ipnsRecordEnvelope, verifyIpnsRecord } from '../site-key.js';
import * as D from '../site-delegation.js';
import { verifySiteRecord } from '../cloudflare/src/site-record.js';

// Mock entropy only, never a real account.
const entropy = new TextEncoder().encode(
  'hyperpass-prototype-test-entropy-not-a-real-account');
const siteKey = await deriveSiteKey(entropy, 0);
const otherKey = await deriveSiteKey(entropy, 1);

// Seed roundtrip: the sealed-leaf path must land on the same site.
const seed = await deriveSiteKeySeed(entropy, 0);
assert.equal((await siteKeyFromSeed(seed)).ipnsName, siteKey.ipnsName,
  'seed derives same site');
seed.fill(0);

// Incrementor keypair, as the composer generates it.
const inc = await crypto.subtle.generateKey({ name: 'Ed25519' }, true,
  ['sign', 'verify']);
const incrementorPub = D.b64url(new Uint8Array(
  await crypto.subtle.exportKey('raw', inc.publicKey)));

const now = Date.now();
const cert = { v: 1, id: 'test-delegation-1', scope: 'site.publish',
  ipns: siteKey.ipnsName, app: 'composer', origin: 'https://composer.example',
  incrementorPub, issuedAt: now, expiresAt: now + 7 * 86400e3 };
const sig = await D.signCert(siteKey.privateKey, cert);
assert.equal(await D.verifyCert(cert, sig), null, 'cert verifies');
assert.equal(D.publicKeyFromIpnsName(cert.ipns).length, 32, 'k51 pubkey');
assert.deepEqual(D.publicKeyFromIpnsName(cert.ipns), siteKey.publicKey);

// Expired cert rejects.
const expired = { ...cert, id: 'test-expired',
  issuedAt: now - 8 * 86400e3, expiresAt: now - 86400e3 };
assert.match(await D.verifyCert(expired,
  await D.signCert(siteKey.privateKey, expired)), /expired/);

// Wrong k51: cert naming another site but signed by this site key.
const wrongSite = { ...cert, id: 'test-wrong', ipns: otherKey.ipnsName };
assert.match(await D.verifyCert(wrongSite, sig), /does not match/);
// Tampered app after signing rejects.
assert.match(await D.verifyCert({ ...cert, app: 'evil' }, sig),
  /does not match/);

const intent = { certId: cert.id, ipns: cert.ipns,
  cid: 'bafybeidpyzttahiuysz6ne7int4tof3smhugmsqhwirmgjuf2tlguwl2ze',
  sequence: 3, time: Math.floor(now / 1000) };
const intentSig = await D.signIntent(inc.privateKey, intent);
assert.equal(await D.authorizeIntent({ cert, sig, intent, intentSig,
  app: 'composer', origin: 'https://composer.example' }), null,
  'intent authorizes');
assert.match(await D.authorizeIntent({ cert, sig, intent, intentSig,
  app: 'other', origin: 'https://composer.example' }), /different app/);
assert.match(await D.authorizeIntent({ cert, sig, intent, intentSig,
  app: 'composer', origin: 'https://evil.example' }), /different site origin/);
// Bad intent signature: signed by the site key, not the incrementor.
assert.match(await D.authorizeIntent({ cert, sig, intent,
  intentSig: await D.signIntent(siteKey.privateKey, intent) }),
  /intent signature/);
// Stale intent rejects.
assert.match(await D.verifyIntent(cert,
  { ...intent, time: intent.time - 3600 }, intentSig), /stale/);

// Worker state decisions: register, reserve, replay, revoke.
const state = D.emptyDelegationState();
assert.equal(D.applyRegister(state, cert, sig).status, 200);
assert.equal(D.applyPublishIntent(state, cert, sig, intent).status, 200);
assert.equal(D.applyPublishIntent(state, cert, sig, intent).status, 409,
  'sequence replay rejects');
assert.equal(D.applyPublishIntent(state, cert, sig,
  { ...intent, sequence: 2 }).status, 409, 'non-monotonic rejects');
assert.equal(D.applyPublishIntent(state, cert, sig,
  { ...intent, sequence: 4 }).status, 200);
assert.equal(D.applyRevoke(state, cert.id).status, 200);
assert.equal(D.applyPublishIntent(state, cert, sig,
  { ...intent, sequence: 5 }).status, 403, 'revoked rejects');
assert.equal(D.applyRegister(state, cert, sig).status, 409,
  'revoked cannot re-register');
// Revoke tombstone for a never-registered cert still blocks intent.
const state2 = D.emptyDelegationState();
D.applyRevoke(state2, cert.id);
assert.equal(D.applyPublishIntent(state2, cert, sig, intent).status, 403);

// Revoke signature verifies against the site, not the incrementor.
const revoke = { certId: cert.id, ipns: cert.ipns,
  time: Math.floor(now / 1000) };
assert.equal(await D.verifyRevoke(revoke,
  await D.signRevoke(siteKey.privateKey, revoke)), null);
assert.match(await D.verifyRevoke(revoke,
  await D.signRevoke(inc.privateKey, revoke)), /does not match/);

// Oracle signing: record signed with the site key verifies against
// the k51 name through the Worker's own record verifier, and the
// croptop-push signature verifies against the same key.
const validity = new Date(now + 30 * 86400e3).toISOString()
  .replace(/\.\d{3}Z$/, '.000000000Z');
const record = await signIpnsRecord(siteKey, {
  value: '/ipfs/' + intent.cid, validity, sequence: intent.sequence,
  ttlNs: 300_000_000_000 });
assert.equal(await verifyIpnsRecord(siteKey.publicKey, record), true);
const verified = await verifySiteRecord(cert.ipns, ipnsRecordEnvelope(record));
assert.equal(verified.error, undefined, 'worker verifies oracle record');
assert.equal(verified.sequence, intent.sequence);
const pushSig = new Uint8Array(await crypto.subtle.sign(
  { name: 'Ed25519' }, siteKey.privateKey,
  D.croptopPushMessage(cert.ipns, intent.cid, intent.sequence, intent.time)));
const pushKey = await crypto.subtle.importKey('raw',
  D.publicKeyFromIpnsName(cert.ipns), { name: 'Ed25519' }, false, ['verify']);
assert.equal(await crypto.subtle.verify({ name: 'Ed25519' }, pushKey, pushSig,
  D.croptopPushMessage(cert.ipns, intent.cid, intent.sequence, intent.time)),
  true, 'push sig verifies against k51');
assert.equal(D.unb64(D.b64std(pushSig)).length, 64, 'std b64 roundtrip');

// Root module and Worker copy must not drift; build syncs them, and
// the consent copy names the site in plain words.
assert.equal(readFileSync(new URL('../site-delegation.js', import.meta.url), 'utf8'),
  readFileSync(new URL('../cloudflare/src/site-delegation.js', import.meta.url), 'utf8'),
  'worker copy identical');
const auth = readFileSync(new URL('../auth.html', import.meta.url), 'utf8');
assert.ok(auth.includes('"Publish your site"'), 'consent plain words');
assert.ok(auth.includes('truncSiteName(siteName)'), 'consent names short k51');
assert.ok(!auth.includes('"site.publish": 1'), 'site.publish not a KEY_ADD type');

console.log('site-delegation: all pass');
console.log('ipns name:', cert.ipns);
