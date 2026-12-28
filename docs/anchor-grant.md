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
validity = the expiry the user chose (30-day maximum)
sequence = caller next, checked against current stored record
```

Resolvers following the main name reach the delegate name;
the delegate updates content under its own name without the
main key. The main key is never released, no seed is created
or handed over, and Hyperpass never signs caller-supplied
bytes: it constructs the record from validated fields only.

Expiry binds at the pointer layer: when validity passes,
resolution of the main name dies even if the delegate keeps
publishing. Delegate access is short by policy: default
7 days, maximum 30 days from approval or renewal. Renewal
and revocation fetch the current pointer first and sign
max(local, current) + 1. No guessed sequence jumps.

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

Renewing existing access: `Hyperpass.anchorRenewAppKey({…same
fields})`, `setupAppKey({mode: "anchor-renew", …})`, relay
`kind: "anchor-renew"` or `kind: "setup", mode:
"anchor-renew"`. The sheet opens on the identity chain: OG
account + main name first, then the grant that name already
made, with Renew/Revoke for that existing grant in the sheet.
The primary action is **Renew access** when a live grant
exists; it returns a fresh grant + record for the app to
publish, superseding the old grant. With no existing grant it
says so and Allow creates access for the same main name.

Native: handoff relay `kind: "anchor"` / `"anchor-renew"` or
`kind: "setup", mode: "anchor"` / `"anchor-renew"` with the
same fields (`docs/native-headless-api.md`). No delegate seed
transits the relay; only its public key/name.

Identity chain guard: candidate sealed items are identified
by their public name in the sheet. A delegate key sealed
under the same app/item is labeled **Delegate key**, the OG
main key is auto-selected, and granting from a delegate is
refused in the sheet and in `createAnchorDelegation` — a
delegate-on-delegate grant could never move the main name on
revoke. One live delegate per main name: a new grant
supersedes earlier live grants for that name into History;
superseded grants do not verify against core and cannot
renew.

The user may grant a subset of scopes and a shorter duration
(1/7/30 days or a shorter as-requested date; default 7,
never more than asked and never over 30 days). Read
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
  "record": "<signed IPNS record, standard base64 or base64url>" }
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

- **Expiry**: record validity = granted `until`. Grants and
  renewals end within 30 days of approval; requests beyond
  that are refused or capped by user choice in the sheet.
  `anchor.validityUntil` is the pointer end; `until` is the
  grant end.
- **Renew**: user renews in Settings → Connected apps &
  devices, in the consent sheet's existing-grant panel, or by
  the app re-requesting `anchor-renew` (7/30 more days,
  extending from the current end; renewal never shortens a
  longer grant).
  Hyperpass fetches the current pointer, signs + posts a
  superseding record at max(local, current) + 1 (standard
  base64 POST body; adapter also accepts base64url), then
  re-issues the UCAN. Grant expiry and pointer validity
  move together or not at all. Offline renew changes nothing and says
  connect to renew now.
  The app can also re-request an anchor grant.
- **Revoke online (default)**: same Settings surface, two
  taps. Hyperpass fetches the current pointer, signs + posts
  max(local, current) + 1 with two-minute validity, then
  marks signer + consents revoked, so resolution stops
  within minutes (resolver cache TTL is 1 hour; the record
  itself expires in two minutes). If the current pointer
  already names a different delegate, revoke does not kill
  that other delegate.
- **Revoke offline**: UI says **Connect to revoke now** and
  offers **Queue revoke**. Intent is stored in core
  (`revoke_queued_at`, receipt `revoke-queued`) and survives
  reseal/reopen. It is not revocation yet. On reconnect with
  app keys open, Hyperpass fetches the current anchor and
  executes at current + 1. If the sealed main
  item is not in the opened bundle, revoke is core-only and
  the sheet says plainly the name still points until the
  validity date.
- Already-published delegate content cannot be recalled;
  expiry/revoke stop the pointer, not copies.
- **Remove/Renew inside a request is terminal.** The existing
  grant panel does not fall back to Cancel after the user acts.
  Web resolves `{status:"removed"|"removal-queued"|"renewed",
  meta}` (no ciphertext); native poll returns the same status
  with `result:{status,meta}`, single-read. Meta carries
  `signerId`, `scopes`, `effectiveUntil`, `grantUntil`,
  `pointerUntil`, `accessBlocked`, `removedAt`/`queuedAt`, the
  superseding `anchor` record when signed, and consent/receipt
  proof. The sheet then says **Access removed** (or queued /
  renewed) with primary **Return to <app>** and no Cancel.
  On `removed` or `removal-queued`, the app must immediately
  stop honoring/publishing with that delegate and store the
  status/expiry; `accessBlocked:true` plus the two-minute
  anchor record means the public pointer no longer authorizes
  it beyond minutes. If the main item is missing or removal is
  queued offline, `accessBlocked:false` and
  `effectiveUntil`/`pointerUntil` state the latest moment the
  old pointer can still resolve.

## Library

`anchor.js` (browser + Node, WebCrypto, no dependencies):
`nameFromPub`, `pubFromName`, `seedFromItemBytes`,
`signAnchorRecord`, `verifyAnchorRecord`. Vectors:
`tests/anchor.test.mjs`, including verification by the
record adapter (`cloudflare/src/ipns-record.js`).

Author/sponsor/operator roles: see [acting-for.md](acting-for.md). Scoped requests may carry `actingFor:{mode:"self"|"agent",author,sponsor,operator}`; resolved roles return in meta and the grant.

Human invite relay / agent exact-request initiation: see [agent-invite.md](agent-invite.md). Claim link/code/prompt, agent claims destination keys only, exact request auto-registers for pending human approval; digests bind destination context, scopes, expiry, author identity, operator, and optional sponsor context; sponsor display is derived from human authentication.
