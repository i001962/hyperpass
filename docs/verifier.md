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
- **Expiry is the hard stop.** Default approval is 7 days;
  grants and renewals end within 30 days. Grant UCAN expiry
  and anchor record validity both bind. Renewal extends; it
  never silently shortens a longer grant.
- **Revocation is explicit and online by default.** Anchor
  revoke fetches the current pointer and posts max(local,
  current) + 1 with two-minute validity, then marks core
  revoked. No guessed sequence jumps. Offline, UI says
  **Connect to revoke now**; queued intent in core executes
  on reconnect after fetching current. Offline verifiers that
  need early revocation must check core state, a revoked-id
  list, or the current anchor record; an old grant alone cannot
  prove it was not revoked.

## Library boundaries

| Piece | Owns | Does not own |
| --- | --- | --- |
| `consent.js` | Grant shape, 30-day expiry, UCAN capability, signer binding, strict digest/nonce actions, replay guard, status, contributor aggregation, revocation inputs | Content meaning, routing, app sequence, quorum policy |
| `anchor.js` | Main-name pointer record signing/verification, delegate-name binding, record validity | Whether following the pointer authorizes an update |
| SDK `Hyperpass.*` | Loads both libraries and composes one-call checks | App policy or storage |
| App/gateway | Digest/content meaning, durable replay store, app sequence, contributor display, quorum policy, publishing/routing records | Main key, custody, passkey |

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
const replayGuard = await Hyperpass.createDelegateReplayGuard();
const checked = await Hyperpass.verifyAnchorDelegate(grant, {
  can: "publish",
  action,                 // optional signed delegate action
  digest,                 // required with action: expected digest
  replayGuard,            // or durable replayStore {has, add}
  anchorRecord,           // optional fresher signed record
  requireAnchorRecord: true,
  revokedSignerIds });
// checked.grant / checked.anchor / checked.record /
// checked.action / checked.status
```

This checks all three layers: grant scope + expiry, signed
anchor record pointing the stable main name at this delegate,
and the delegate action when supplied. Action verification
requires the expected digest, strict digest/nonce shape, and
freshness (default 600s, cap 3600s). With a replay guard/store,
second use fails `replay`; key = signer + capability +
resource + digest + nonce. Back the store with the app
database for durable replay protection. The anchor alone is
never authorization. Quorum and routing policy are later,
not MVP verifier behavior.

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
    digest,                    // common expected digest; required with actions
    replayGuard,               // optional shared replay guard/store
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
- Duplicate signer + digest + nonce counts once; replay guard
  refusal is `replay`.
- Multi-device grants for one FID count toward `minSigners`,
  not toward `minDistinctFids`. Devices are not extra people.
- `sourceLabel` on the original delegate/anchor request names
  the device/source in Settings, result meta, and the grant.
  It is display data only, never authority.
- The aggregator/gateway owns quorum policy, content order,
  app sequence, and durable replay storage. Quorum/routing
  are later policy, not MVP.

## Multi-device and replacement

Request one grant per device/contributor, each with its own
delegate key and `sourceLabel` (for example `Laptop`, `Phone`,
or a contributor name the app supplies). For anchor grants
the pointer names one delegate per main name, so a new grant
for the same main name supersedes the earlier live grant into
History; Settings → Connected apps & devices groups by main
name + app, shows the OG main name, FID, delegate, Active /
Ends soon / Expired / Revoke queued / Revoked / Superseded
plus pointer expiry, and renews/revokes the current grant.
Renew existing access with `anchor-renew` (kind or setup
mode): the sheet shows the existing grant first.

Replacing a delegate: fetch the current pointer, request a
fresh anchor grant for the new delegate key at current + 1,
publish the superseding record, then revoke the old grant.
Never jump sequence by a guessed offset. The main name does not
change and the main key is never copied. Replacing a gateway:
hand it the public grants/sources/records and this verifier
contract; no re-approval is needed for unexpired grants.

Human invite relay / agent exact-request initiation: see [agent-invite.md](agent-invite.md). Claim link/code/prompt, agent claims destination keys only, exact request auto-registers for pending human approval; digests bind destination context, scopes, expiry, author identity, operator, and optional sponsor context; sponsor display is derived from human authentication.
