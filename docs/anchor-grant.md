# Anchor grant contract

Generic: Hyperpass knows no app, site, or publish semantics.
The app owns its namespace, item, scope strings (e.g.
`publish`), its delegate key, and what following the pointer
means. Hyperpass signs one bounded intent with a sealed item
and records the scoped consent.

## Model

The user has a **main key** sealed as an app item in their
app-key bundle (app/item chosen by the app). The app holds a
**delegate key** that never leaves the app. On approval,
Hyperpass signs ONE long-lived IPNS anchor record with the
main key:

```
value = /ipns/<delegate name>     (delegate name from its key)
validity = the expiry the user chose (90-day record cap)
sequence = caller-supplied, bumped past any stored record
```

Resolvers following the main name reach the delegate name;
the delegate updates content under its own name without the
main key. The main key is never released, no seed is created
or handed over, and Hyperpass never signs caller-supplied
bytes: it constructs the record from validated fields only.

Expiry binds at the pointer layer: when validity passes,
resolution of the main name dies even if the delegate keeps
publishing. Renewal and revocation are superseding records
(sequence + 1) signed the same way (below).

## Main key item formats

The sealed item bytes must be one of:

- 32 bytes: raw Ed25519 seed
- 64 bytes: seed || public key (public half verified)
- 48 bytes: PKCS8 DER Ed25519 private key
- PEM text: `BEGIN PRIVATE KEY` wrapping that DER

First-seal in the approve sheet covers paste / copy another
sealed item / create new / import app-key file, so a cold
account can seal the main key and approve in one sheet.

## Request

Web:

```js
await Hyperpass.anchorAppKey({
  app: "example-app", item: "main-key", label: "Main key",
  scopes: ["publish"], until: epochSeconds,
  sourceLabel: "Laptop", // optional device/source name
  targetPub: "<base64url 32-byte delegate public key>",
  // or targetName: "k51…", or both (must agree)
  sequence: nextSequence,          // > last published
  requestId, publicKey,            // ephemeral P-256 recipient
  expires, purpose: "Publish for you" });
```

`Hyperpass.setupAppKey({mode: "anchor", …same fields})` runs
account first (create ID profile-first or unlock), then the
main item, then approve, in one sheet.

Native: handoff relay `kind: "anchor"` or
`kind: "setup", mode: "anchor"` with the same fields
(`docs/native-headless-api.md`). No delegate seed transits
the relay; only its public key/name.

The user may grant a subset of scopes and a shorter duration
(1/7/30 days or as requested, never more than asked). Read
granted scopes/until from result meta / the grant, never from
your request. Anchor approval is passkey-bundle only: an
external wallet cannot sign with the sealed main item.

## Result

`{publicKey, ciphertext, meta}` sealed exactly like a
delegate grant (open with `Hyperpass.openDelegateResult`).
Meta carries the delegate fields (`signerId`, `signerDid`,
`signerPub`, `scopes`, `until`, `resource`, `grantedBy`,
`proof`) plus public `anchor`:

```json
{ "name": "k51…", "targetName": "k51…",
  "value": "/ipns/k51…", "sequence": 7,
  "validity": "2027-01-26T00:00:00Z", "validityUntil": 1798…,
  "record": "<base64url signed IPNS record>" }
```

The sealed grant document is the delegate grant of
`docs/delegate-grant.md` with **no `seed`** and the same
`anchor` object inside. `signerPub` is the delegate key.

**The caller publishes the record** (delegated routing, its
own host, or `POST /api/ipns-record {name, record}`). Read
the actual `sequence` from meta: if a stored record already
used the requested sequence, Hyperpass signed stored + 1.

## Verify before honoring

```js
const grant = await Hyperpass.openDelegateResult(result,
  { privateKey, requestId });
const checked = await Hyperpass.verifyAnchorDelegate(grant, {
  can: "publish", app, item, action, digest,
  requireAnchorRecord: true, revokedSignerIds });
// grant scope/expiry + signed pointer + delegate action
const status = await Hyperpass.delegateGrantStatus(grant,
  { can: "publish" }); // active/expiring/expired/revoked
```

Open verifier, contributor aggregation, multi-device and
gateway replacement: `docs/verifier.md`.

`verifyDelegateGrant` also binds `anchor.targetName` to
`signerPub` and refuses an expired anchor inside the UCAN
term. After a Settings renewal the grant's anchor is stale:
pass the fresher record fields as `opts.anchor`, or read the
current pointer from `GET /api/ipns-record/<name>`.

A host honoring delegate updates checks all three: anchor
record live and pointing at the delegate name, grant live
for the scope, delegate record/action signed by `signerPub`.
The anchor alone is not authorization.

## Expiry, renew, revoke

- **Expiry**: record validity = granted `until`, capped at
  90 days per record. If `until` is further out, the pointer
  ends at the cap; renew before then. `anchor.validityUntil`
  is the pointer end; `until` is the grant end.
- **Renew**: user renews in Settings → Permissions → Review
  scoped app access (7/30 more days, extending from the
  current end; renewal never shortens a longer grant).
  Hyperpass re-issues the
  UCAN and signs + posts a superseding anchor record
  (sequence + 1, validity extended) to `/api/ipns-record`.
  The app can also re-request an anchor grant.
- **Revoke**: same Settings surface, two taps. Hyperpass
  marks signer + consents revoked and signs + posts a
  superseding record with two-minute validity, so resolution
  stops within minutes (resolver cache TTL is 1 hour; the
  record itself expires in two minutes). If the sealed main
  item is not in the opened bundle, revoke is core-only and
  the sheet says plainly the name still points until the
  validity date.
- Already-published delegate content cannot be recalled;
  expiry/revoke stop the pointer, not copies.

## Library

`anchor.js` (browser + Node, WebCrypto, no dependencies):
`nameFromPub`, `pubFromName`, `seedFromItemBytes`,
`signAnchorRecord`, `verifyAnchorRecord`. Vectors:
`tests/anchor.test.mjs`, including verification by the
record adapter (`cloudflare/src/ipns-record.js`).
