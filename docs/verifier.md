# Open verifier and contributor sources

Generic only. Hyperpass does not know what an app, item, scope,
digest, contributor, or gateway means. The app supplies those
meanings; any host or gateway can verify the same portable JSON
without asking Hyperpass and without holding a root/main key.

## The model in plain words

- **Master/main name stays stable.** Its key stays sealed in
  Hyperpass and signs only bounded anchor pointer records.
- **Delegate key is replaceable.** Each device or contributor
  gets its own scoped, expiring grant. Replace or revoke one
  without touching the others or copying the main key.
- **Gateway/host is replaceable.** Grants, signed actions, and
  anchor records are portable. A new gateway verifies them with
  `consent.js` + `anchor.js`; it does not need Hyperpass online
  and never receives the main key.
- **Expiry is the hard stop.** Grant UCAN expiry and anchor
  record validity both bind. Renewal extends; it never silently
  shortens a longer grant.
- **Revocation is explicit.** Settings revoke marks the core
  signer/consent revoked and, for anchor grants, posts a
  superseding two-minute pointer record. Offline verifiers that
  need early revocation must check core state, a revoked-id
  list, or the current anchor record; an old grant alone cannot
  prove it was not revoked.

## Library boundaries

| Piece | Owns | Does not own |
| --- | --- | --- |
| `consent.js` | Grant shape, UCAN capability/expiry, signer binding, signed actions, status, contributor aggregation, revocation inputs | Content meaning, routing, replay sequence, acceptance policy |
| `anchor.js` | Main-name pointer record signing/verification, delegate-name binding, record validity | Whether following the pointer authorizes an update |
| SDK `Hyperpass.*` | Loads both libraries and composes one-call checks | App policy or storage |
| App/gateway | Digest/content, sequence and replay seen-set, contributor display, quorum policy, publishing/routing records | Main key, custody, passkey |

Node/gateway use: require/import `consent.js` and `anchor.js`
directly (WebCrypto, no dependencies). Browser use: the SDK
wrappers below load the same modules from the Hyperpass origin.

## Status without throwing

```js
const status = await Hyperpass.delegateGrantStatus(grant, {
  can: "publish", revokedSignerIds });
// {state:"active"|"expiring"|"expired"|"revoked"|"invalid",
//  scopes, until, anchorValidityUntil, renewBy, secondsLeft,
//  sourceLabel, signerId, signerDid, code, message}
```

`renewBy` is the earlier of grant expiry and anchor validity:
the date by which a human should renew to avoid a gap.

## One-call anchor verification

```js
const checked = await Hyperpass.verifyAnchorDelegate(grant, {
  can: "publish",
  action,                 // optional signed delegate action
  digest,                 // app-owned content/request digest
  anchorRecord,           // optional fresher signed record
  requireAnchorRecord: true,
  revokedSignerIds });
// checked.grant / checked.anchor / checked.record /
// checked.action / checked.status
```

This checks all three layers: grant scope + expiry, signed
anchor record pointing the stable main name at this delegate,
and the delegate action signature when supplied. The anchor
alone is never authorization.

In Node, pass the record verifier explicitly so `consent.js`
stays dependency-free:

```js
await Consent.verifyAnchorDelegate(grant, {
  can: "publish", action, digest,
  verifyAnchorRecord: Anchor.verifyAnchorRecord,
  requireAnchorRecord: true });
```

## Contributor aggregation

A contributor source is portable public JSON. Building it
strips any grant seed; verification rejects a source that
carries one.

```js
const source = await Hyperpass.buildContributorSource({
  grant, action, anchorRecord,
  source: { id: "device-1", label: "Laptop", device: "Laptop" } });

const result = await Hyperpass.verifyContributorSources(
  [sourceA, sourceB], {
    can: "publish", app: "example-app", item: "main-key",
    digest,                    // common signed digest, optional
    requireAction: true,
    requireAnchorRecord: true, // for anchor sources
    revokedSignerIds,
    minDistinctFids: 2,        // people
    minSigners: 2 });          // devices/keys
// result.ok, result.accepted[], result.rejected[{index,code}],
// result.counts, result.distinctFids, result.distinctSigners
```

Rules:

- Every source verifies independently; one bad source does not
  poison the rest, and rejections carry stable codes
  (`expired`, `revoked`, `bad_proof`, `duplicate`, ...).
- Duplicate signer + digest + nonce counts once.
- Multi-device grants for one FID count toward `minSigners`,
  not toward `minDistinctFids`. Devices are not extra people.
- `sourceLabel` on the original delegate/anchor request names
  the device/source in Settings, result meta, and the grant.
  It is display data only, never authority.
- The aggregator/gateway owns quorum policy, content order,
  sequence, and replay protection beyond action freshness.

## Multi-device and replacement

Request one grant per device/contributor, each with its own
delegate key and `sourceLabel` (for example `Laptop`, `Phone`,
or a contributor name the app supplies). Settings →
Permissions groups them by app, shows Active / Ends soon /
Expired / Revoked plus pointer expiry, and renews/revokes each
separately.

Replacing a delegate: request a fresh anchor grant for the new
delegate key with the next sequence, publish the superseding
record, then revoke the old grant. The main name does not
change and the main key is never copied. Replacing a gateway:
hand it the public grants/sources/records and this verifier
contract; no re-approval is needed for unexpired grants.
