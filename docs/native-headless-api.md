# Hyperpass native app-key handoff v1

Kinds: `release`, `setup`, `delegate`, `anchor`,
`anchor-renew` (below).

For native apps (macOS/iOS Swift) that need
one sealed app key from the user's Hyperpass bundle. The app
never holds custody, never sees a passkey, and needs **no
TeamID, no AASA, no Associated Domains entitlement**. Approval
happens on the trusted Hyperpass web surface in the system
browser; the item bytes travel back sealed to an ephemeral key
the app generated for this one request.

Hyperpass knows only: account, app namespace, opaque item
type/label, purpose text the app supplies, recipient key,
expiry. It never learns what the item means: the caller owns
app namespace, item type, label, and purpose. If the item is a
scoped signer seed, the app gets a revocable signer, never
custody.

## Flow

```
app: ephemeral P-256 keypair + requestId (8-128 chars)
app -> POST /api/app-key-handoff/request
       {kind:"setup", mode:"release"|"delegate", app, item,
        label, purpose, displayName?, scopes?, until?,
        requestId, publicKey, expires}
     <- {id, receipt, kind, mode, expires, approveUrl, poll}
app: show 6-digit check code (below), open approveUrl
     in system browser
web: Hyperpass sheet, same states as web setupAppKey:
     account first (create Hypersnap ID profile-first, or
     unlock existing; account rows before passkey prompt) ->
     app item (create+seal opaque bytes when none exists,
     choose existing otherwise) -> explicit Approve ->
     release seals item bytes, delegate seals a fresh scoped
     signer + capability, to the recipient key ->
     POST /api/app-key-handoff/<id>/result {result}
app -> POST /api/app-key-handoff/<id>/status {receipt}  (poll)
     <- {status:"pending"} | {status:"done", result}
        | {status:"removed"|"removal-queued"|"renewed", result}
        | {status:"cancelled"} | {status:"expired"}
app: read result.meta, decrypt result locally, wipe
     ephemeral private key
```

- `publicKey`: raw uncompressed P-256 point, 65 bytes,
  base64url. CryptoKit: `P256.KeyAgreement.PrivateKey`,
  `publicKey.x963Representation`.
- Kinds: `release` (existing item copy), `delegate`
  (`scopes` + `until`, scoped signer, full item never moves),
  `anchor` (`scopes` + `until` + `targetPub`/`targetName` +
  `sequence`; sealed main item signs one pointer record to
  the caller-held delegate key, grant sealed back, no seed;
  `docs/anchor-grant.md`),
  `anchor-renew` (same fields as `anchor`; sheet shows OG
  main name + existing grant with renew/revoke, primary
  renews and returns a fresh grant + record),
  `setup` (FTUE sequence above; `mode` picks release,
  delegate, anchor, or anchor-renew; optional `displayName`
  is a typed-name prefill,
  never app branding). One generic pairing request covers
  create-ID, profile, item seal, and approve.
- `expires`: epoch millis (seconds accepted), capped server-side
  at 10 minutes, 30 for `setup` (ID + profile + backup take
  longer). Expiry is checked at request, at consent, and
  again before release.
- `receipt`: secret returned only to the app; polling without
  it is `403`. Terminal result is single-read, then the relay
  record is deleted. Poll every ~2s until expiry.
- Check code: first 3 bytes of
  `SHA-256(publicKeyBytes || utf8(requestId))` as a big-endian
  integer mod 1,000,000, zero-padded to 6 digits. The app shows
  it before opening the browser; the approve surface shows the
  same code. Mismatch = swapped request, cancel. This binds the
  recipient key to the session the user started, since app and
  purpose text are self-asserted by the requesting app.
- Result: `{publicKey, ciphertext, meta}`. `meta` is the
  contract in `docs/ftue-pairing-states.md`: `fid`, `displayName`
  and `name` (same value, both spellings), `profile`
  (display/displayName/name/pfp/url or null), `app`, `item`,
  `label`, setup
  flags `{mode, createdAccount, createdItem, existingItem}`
  on setup results, `itemId`, delegate `signerId`/`signerDid`/`signerPub`/
  `scopes`/`until`/`resource`/`grantedBy`, and consent `proof`
  ids. Sealed delegate body is the grant document in
  `docs/delegate-grant.md`. The relay bounds
  meta and binds it to the registered request (app/item, mode;
  delegate scopes must be a non-empty subset of the request and
  `until` no later than requested, because the user chooses what
  to allow and for how long: default 7 days, 1/7/30 or shorter
  as requested, never more than asked and never over 30 days); unknown fields are dropped. Read granted
  scopes/until from meta, not from your request.
  Setup/delegate results without meta are refused. Meta is
  routing/setup data, not authorization: verify the sealed
  body and capability binding for anything security-critical.
  Terminal poll is single-read: `done`/`removed`/
  `removal-queued`/`renewed`/`cancelled`/`expired` deletes the
  record, a second poll returns `expired` with no ciphertext.
  Existing-grant Remove/Renew in the sheet finishes with
  `removed`/`removal-queued`/`renewed` and
  `result:{status,meta}` (no ciphertext), never a later
  `cancelled`. Meta carries signer/scopes, `effectiveUntil`,
  `grantUntil`, `pointerUntil`, `accessBlocked`, anchor record
  when signed, and proof ids. On removed/queued, stop honoring
  that delegate immediately and store status/expiry.
- Result sealing, exact: ephemeral P-256 ECDH;
  `key = HKDF-SHA256(shared, salt: requestId UTF-8,
  info: "hyperpass-release-app-key-v1", 32)`;
  `ciphertext = nonce(12) || AES-256-GCM(key, itemBytes,
  aad: requestId UTF-8)`; result `{publicKey, ciphertext}`
  base64url. The app reverses with its ephemeral private key.
  A forged or replayed result fails AEAD; a captured result is
  useless to anyone without the ephemeral private key and
  cannot be replayed into a later request (different key and
  requestId).

## Security boundary

- Custody never enters the app. The account bundle is decrypted
  only inside Hyperpass web during approval. The app receives
  one item's bytes, sealed in transit, after explicit consent
  naming account, app, item, purpose, code, and expiry.
- Relay sees ciphertext + metadata (app/item/purpose/expiry,
  timing, IP, result FID/profile/flags) only. Seal requests
  and setup payloads are refused here because item bytes
  would transit the relay in plaintext; sealing an app-chosen
  payload stays in the web SDK overlay, setup creates random
  opaque item bytes inside Hyperpass.
- The `hyperpass` namespace is forbidden in handoffs: custody
  and backup items can never be released this way. Relay
  envelopes also reject `hyperpass/custody-seed` and
  `hyperpass/encrypted-backup-record` items, and browser
  Hyperpass strips them from legacy envelopes before syncing.
- The approve URL id is a 192-bit capability in the fragment.
  Anyone holding it could post a fake result or cancel: that is
  denial of service only (decrypt fails / request dies), never
  forgery of item bytes. Do not log or share the approve URL.
- App/purpose are claims, not verified identity. The check code
  plus user-initiated flow is the binding; a malicious app can
  still ask, and the user can still say no. Consent copy says
  Hyperpass does not know what the key is for.
- Revocation: scoped app access is reviewed in Hyperpass web
  Settings → Connected apps & devices, with plain
  Optional `sourceLabel` on delegate/anchor requests names the
  device/source in Settings, result meta, and the grant
  (display only, never authority).
  scope words, expiry date, Renew 7/30 days within the 30-day
  cap, online two-tap Revoke, and offline Connect to revoke
  now + queued revoke execution on reconnect.
  Network signers revoke there too (KEY_REMOVE), or let TTL lapse.
  Already-released bytes are not recalled; rotate the item in
  the bundle to cut off future releases.
- Release is a copy, not a grant. Request expiry and the consent
  record bound the handoff, never the released bytes: the app
  keeps whatever it decrypted, with no re-approval on later use
  and no expiry Hyperpass can enforce. Consent copy says so
  plainly ("permanent copy, not a temporary permission"). If an
  item is a full-strength key, releasing it makes the receiving
  app a permanent holder of that key; the only remedies are
  rotating/replacing the key at its own layer or never releasing
  it. Apps that need scoped, expiring, revocable access should
  seal a delegation item instead (a scoped signer, a bounded
  capability certificate, an incrementor-style leaf) and release
  that, or keep the full key in Hyperpass and ask it to sign
  bounded intents. Generic release deliberately does not invent
  scope/expiry semantics for opaque bytes it cannot interpret.
- Rate limits: 10 requests / 5 min / IP, 3 / 5 min / requestId.

Errors are `{"error": "<plain message>"}` with HTTP status.
Poll statuses are plain: `pending`, `done`, `removed`,
`removal-queued`, `renewed`, `cancelled`, `expired`. Cancel in
the browser posts `cancelled` and releases nothing; an
existing-grant action the user actually took posts its own
status instead.

## Why relay/poll, not localhost callback

A localhost listener needs the browser to reach the app:
mixed-content and private-network-access rules block or prompt
on that from an https page, the port can be squatted by another
local process, and it cannot work cross-device (approve on
phone, app on desktop). Relay/poll works everywhere the app can
make an https request, at the cost of relay metadata above.
Universal links / custom URL schemes can still bring the user
back to the app after approval; they carry no payload.

## Direct envelope unlock (paused)

An earlier design had the native app unlock the app-key
envelope itself with passkey PRF and sign writes with a scoped
Ed25519 device signer (KEY_ADD-authorized, relay-anchored;
implemented server-side and still enforced for envelope
writes). That needs the app's `TEAMID.bundleId` in the AASA
webcredentials list. **Paused**: no team is registered, and
decrypting the full envelope in a third-party process exposes
every app item, not just the caller's. The handoff above is
the native contract. Revisit direct unlock only with per-app
envelope partitioning and a registered team the user controls.

`GET /api/native/v1/config` returns the handoff contract,
paths, and error codes. `GET
/.well-known/apple-app-site-association` currently lists no
apps.

Author/sponsor/operator roles: see [acting-for.md](acting-for.md). Scoped requests may carry `actingFor:{mode:"self"|"agent",author,sponsor,operator}`; resolved roles return in meta and the grant.

Human invite relay / agent exact-request initiation: see [agent-invite.md](agent-invite.md). Claim link/code/prompt, agent claims destination keys only, exact request auto-registers for pending human approval; digests bind destination context, scopes, expiry, author identity, operator, and optional sponsor context; sponsor display is derived from human authentication.
