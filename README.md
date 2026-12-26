# Hyperpass

> [!WARNING]
> **Experimental. Unaudited. Not production.**
> Hyperpass is a working prototype. It has not had an external security
> review. Do not put funds on these accounts, and do not ship it to
> production users yet. Security, post-quantum, passkey, and handoff
> comments and PRs are welcome:
> https://github.com/i001962/hyperpass/issues/1

Sign into Hypersnap, powered by Hyperpass.

Hyperpass mints a brand new Hypersnap-native FID from anywhere HTML and
JavaScript run: a webpage, an X post, a game, a comment section. One
script tag adds Sign into Hypersnap to any app. Your passkey unlocks your encrypted backup. Users approve scoped, expiring permission once, then the app signs silently with a revocable signer. Open source. Your encrypted backup is portable. Hyperpass cannot open it or act as you. Export your seed phrase, private key, or site key file and leave anytime.

The first wedge is player identity for games: mint once, get on the
community leaderboard under an identity that is provably yours. Snap
Compute will eventually hold leaderboard state; Hyperpass is the identity
layer that signs score submissions into it. X Player Cards are one
surface where that matters, not the boundary of the thing.

Live demo: https://hyperpass.castrater.xyz

SDK demo: https://hyperpass.castrater.xyz/sdk-demo.html

## What it does

1. **Mint** — the app opens a signer-origin popup. The popup
   creates a passkey, generates custody + device signer keys locally,
   mines the 22-bit hashcash, registers a native FID (4294967296+), and
   adds the device signer via gasless KEY_ADD. The FID belongs to the
   custody key, independent of any app. Each device-browser mints its
   own device signer on passkey unlock, so revoking one device actually
   cuts that device off.
2. **Seal** — the custody key is encrypted into a bundle under a WebAuthn PRF
   derived key, plus a recovery-code sealed copy. Passkeys without
   WebAuthn PRF support get a visible warning at setup and can seal
   the bundle with a passphrase instead (PBKDF2, domain-separated from
   recovery codes; neither passphrase nor recovery code ever reaches
   the server). The server stores
   ciphertext only. Plaintext custody never leaves the popup.
   Device/app signer private keys are non-extractable CryptoKeys in
   IndexedDB on the Hyperpass origin; the 7-day session cache in
   localStorage holds only a signer reference and public metadata.
   Custody actions need a fresh passkey after the custody TTL.
3. **Cast** — the card itself is the composer once signed in. Post cast
   opens the popup, which signs, submits, read-back verifies, reports
   hash/text/FID to the card, and closes.
4. **Verify X** — trustless external-account verification. The signer
   signs `hypersnap-x-link-v1 fid=<fid> handle=<handle>` locally, the
   user posts it from X, anyone can verify author + signature against
   the FID's registered signers. The relay check is stateless; durable
   record is UserData TWITTER (lowercase handle) plus a cast of the
   proof post URL. No server is trusted. The profile field alone is a
   saved handle claim, not proof: Settings and the SDK `verified`
   flag say verified only when this device holds the proof-check
   record for that FID + handle. Settings keeps X as a collapsed
   optional row and Backup collapsed by default, with any stale
   backup warning visible in the Backup summary.
5. **Recover / move** — recovery code + encrypted bundle, QR bundle
   transfer to another device, create a passkey on the new device,
   seed phrase export, and 12/24-word seed phrase import from the visible Use a seed phrase door beside Use my Hypersnap ID (hidden on explicit Create intent) (standard BIP39/BIP32 m/44'/60'/0'/0/0, same custody address as MetaMask and Quilcast; preview shows address and existing FID (Hypersnap native or older Farcaster registered on Optimism; both adopt into the encrypted backup, no new FID is minted when one exists) before anything is saved, then a passkey and recovery code protect a new encrypted backup, with an optional backup password. Imported accounts get a separate random site seed sealed in that backup, so the phrase alone does not restore the site, and importing does not revoke phrase copies held elsewhere; pre-standard accounts are labeled legacy in the UI)
   and custody private key export for other Hypersnap clients.

## SDK: drop-in script for any app

Any static page, game, cast wrapper, or X Player Card can use
Hypersnap identity with one script tag. No backend. Hosted version:

```html
<script src="https://hyperpass.castrater.xyz/hyperpass.js" integrity="sha384-SlmrSevT1ctEe7lMWtWKPpiD1Js0keU4pvx5ZaSTxoX76SRkiHmkHCN8NFOpkJzF" crossorigin="anonymous"></script>
```

Self-hosting is one line, everything else identical:

```js
Hyperpass.configure({ origin: "https://pass.example.com",
  hypersnapNodes: ["https://haatz.quilibrium.com",
    "https://hypersnap.castrater.xyz"] });
// Apps choose their Hypersnap nodes. Reads and signed-message submit
// go direct to the node list (network/5xx falls to the next node,
// 400 validation and rate_limit do not). Singular node: still read.
// Testnet preset, same code path: configure({ network: 2 }) defaults
// nodes to https://hst0.schmidtiest.xyz and stamps network 2 in
// every signed message. Relay submit remains only as a flagged
// fallback (relayFallback: false turns it off) until direct submit
// is proven by a real mainnet tap and a testnet mint.
```

Demo exercising every call: https://hyperpass.castrater.xyz/sdk-demo.html

### Standard bar: Connect / Disconnect + Settings

Most apps should not hand-roll connect state. `Hyperpass.bar` is the
standard flow, and the demo page uses it exactly as any app would:

```js
Hyperpass.button({
  el: document.getElementById("hpbar"),
  app: "my-game",
  scopes: ["cast.publish", "reaction.like", "link.follow"],
  sections: ["account", "security", "move"], // optional, default all
});
```

Disconnected it renders Connect alone. Connected it renders
Disconnect + Settings, nothing else. Settings opens the account
panel at the profile section (`Hyperpass.settings({ app, placement })`,
display name and profile picture URL, saved on the Hyperpass origin;
the cached session identity updates and `onChange` fires), host-themed via the CSS
variables below, with a Close affordance and no cast composer.
Section names are `account`, `security`, and `move`; omit one to
hide it. Disconnect is immediate, no confirmation modal.

### Connect and delegated app signers

```js
const id = await Hyperpass.connect({
  app: "my-game",          // stable id; grants are keyed by it
  appName: "My Game",      // optional display name for "Continue to My Game"
  icon: "https://my-game.example/icon.png", // optional, shown beside it
  scopes: ["cast.publish", "reaction.like", "link.follow", "profile.update"],
});
// id = { fid, custody, displayName, handle, verified, appSigner }
```

Connect opens the Hyperpass popup once, one step at a time: first
consent, then passkey. The copy is Google-connect style: the caller
site is prominent ("Continue to My Game"), and the account is the
user's Hypersnap ID, powered by Hyperpass, never an ID for your
app. `appName`/`icon` are display only; without `appName`, the app
slug is humanized (`split-bankr-bot` shows as Split Bankr Bot). The semantics are **silent signing**, not
trusting an app with your identity: you still start each action in
the app, Hyperpass just stops asking for your passkey for the actions
you allow, from that app on that device and browser, until the time
you choose ends. The app requests a ceiling; you can turn any scope
off and dial the duration down to 1 or 7 days instead of 30. (Handing
a key to an agent that acts while you are absent is a different grant,
with stronger trust language; same signer mechanism underneath.)

On approval the popup unlocks custody with your passkey and issues a
**delegated app signer**: an Ed25519 keypair generated on the
Hyperpass origin, authorized by the custody key via gasless KEY_ADD with only
the approved message-type scopes and the chosen expiry. The app signer
is cached per app + scopes and reused until near expiry, so
reconnecting does not issue another KEY_ADD (Hypersnap rate-limits
KEY_ADD to 1/min/FID); only a first grant, a scope change, or an
expired signer needs a new one. A cached grant is only reused while
its signer is still live onchain: revoke the signer in Settings and
the next connect shows consent again instead of silently reissuing.
The signer private key is never returned to the app. It is a
non-extractable CryptoKey in IndexedDB on the Hyperpass origin. The
SDK stores only public identity metadata and a sealed leaf v3 in the
app origin's localStorage; that leaf carries a signer reference, not
a raw seed, and is bound to the app and proven origin. After connect,
granted actions sign silently in a hidden Hyperpass-origin vault
iframe, with a popup fallback when partitioned storage cannot see the
signer record. The app receives results, not key material. The
Hyperpass server never sees the signer private key.

`Hyperpass.session()` returns the cached identity synchronously (or
null) for rendering connected state. `Hyperpass.disconnect()` ends
the active session only, immediately on every surface; remembered
accounts (passkey identities + sealed leaves, wallet guest passes)
stay on that device for one-tap reconnect, and disconnect sticks:
auto-connect or a stale session jar cannot silently resurrect the
identity, the next sign-in is an explicit chooser pick. Switching
to any remembered account with a live covering signer is silent
(no consent, wallet, or passkey prompt, no duplicate KEY_ADD),
including after the app id is renamed on the same origin; only a
genuinely new scope consents, covered scopes Already allowed.
Forget deletes the remembered wallet row + local signer;
revocation onchain is KEY_REMOVE by custody; expiry also ends it.

Scope names map to Hypersnap message types: `cast.publish` 1,
`cast.remove` 2, `reaction.like`/`cast.recast` 3, `reaction.remove` 4,
`link.follow` 5, `link.unfollow` 6, `profile.update` 11.
`site.publish` is the exception: a scoped delegation to publish the
user's IPNS site, not a Hypersnap message type and never a KEY_ADD
scope. See Site publishing below.

### Bring your own wallet (BYO custody)

Users who already hold their Hypersnap ID in an external wallet do
not need a passkey or an encrypted backup to use your app. The
standard sign-in chooser includes **Use my wallet** beside Create,
passkey/guest-pass and Use a seed phrase; **Approve with my
wallet instead** also appears inside Can't use your passkey here?
and on the Bring my ID waiting panel, as the second approver of
the same guest pass. No separate wallet UI is needed. It is a guest pass for that app/browser. The resulting
identity is the normal `Hyperpass.session()`, the button shows it
with Settings/Renew/Revoke/Switch/Disconnect, and `Hyperpass.request()`
signs silently with the app-local signer:

```js
const id = await Hyperpass.connect({
  app: "my-game",
  appName: "My Game",
  scopes: ["cast.publish", "reaction.like"],
  durationDays: 30,
  walletConnect: { projectId: "your-walletconnect-project-id" },
  prompt: "select_account",
});
// id = { fid, custody, signerPub, scopes, expiresAt, wallet,
//        byo: true, guestPass: true, displayName, pfp }
await Hyperpass.request({ type: "cast.publish", app: "my-game",
  text: "hello" });
// Direct wallet APIs remain for wallet-only apps:
await Hyperpass.connectWallet({ app: "my-game", scopes: [...] });
await Hyperpass.walletRequest({ type: "cast.publish", app: "my-game",
  text: "hello" });
await Hyperpass.revokeWalletSigner({ app: "my-game" });
await Hyperpass.renewWalletSigner({ app: "my-game", scopes: [...] });
await Hyperpass.connectWallet({ app: "my-game", forceSwitch: true });
```

The app generates a non-extractable Ed25519 signer in its own
origin's IndexedDB. The wallet (injected EIP-6963, or WalletConnect
v2) signs exactly two EIP-712 structs, `KeyAdd` and
`SignedKeyRequest`, naming the FID, signer key, scopes, ttl, nonce
and deadline; revoke signs `KeyRemove`. There is no generic custody
signing path and no seed phrase is ever asked for. The SDK submits
the KEY_ADD directly to a Hypersnap node and polls `signersByFid`
until the signer is visible with the granted scopes before it
reports success. Pending intent survives a mobile wallet round-trip
in sessionStorage, so returning to the tab resumes instead of
minting a second signer; a nonce/replay rejection re-signs once
with a fresh nonce, and the 1-per-minute KEY_ADD rate limit waits
with a countdown. Renewal mints a fresh signer (a claimed key can
never be re-added) and revokes the old one.

Consent shows the account/FID/wallet, scopes (Already allowed on a
wider re-grant) and a user-chosen 1/7/30-day duration. Permission
memory is only a cache: a live KEY_ADD signer covering the requested
scopes is reused silently across passkey, guest-pass and wallet
flows, even if local grant/session rows were cleared and even near
expiry. A wider request marks covered scopes Already allowed and
asks only for the new scope; revoked or expired signers re-ask. If the wallet
shares several accounts, Hyperpass looks up each FID and asks which
ID to use before any signing prompt; verified/auth/linked addresses
are explained and cannot approve. WalletConnect shows a QR code,
open-wallet link and copy link on mobile. Disconnect keeps the remembered wallet account in the chooser as
**Continue as <name> via wallet** (Wallet guest pass); tapping
it reconnects silently while its KEY_ADD signer is live, with no
wallet prompt and no passkey creation before or after. Wallet
re-approval happens only when that signer was deleted, expired, or
revoked. Switching wallet/account bypasses silent reuse for the
new choice and makes it the one active identity; the previous
guest pass stays remembered inactive for explicit switch-back, and
signing in with a passkey likewise ends the active wallet session
without deleting its remembered row. `Hyperpass.forgetWallet(app)`
is the explicit local delete. There is one active identity per app origin:
session, button, comments, onChange and Settings all read it, a
wallet guest pass supersedes a stale passkey/guest app session, and
Settings for a wallet identity shows that wallet guest pass (never
whichever passkey account the auth origin remembers) and separates
Disconnect / Forget / Revoke. Disconnect clears every active
surface. Revoke confirms first, then signs KeyRemove and
verifies removal on the node. WalletConnect needs your own projectId. By default the SDK loads
the WalletConnect Ethereum provider from a pinned CDN ESM build;
apps with a strict CSP should bundle it and pass
`walletConnect: { createProvider }` returning an EIP-1193 provider,
or include `auth-crypto.js`, `hypersnap.js` and `byo-wallet.js`
with their own script tags. BYO custody adopts an existing FID
(native or older Farcaster); it does not mint a new one. Lookup
checks native custody, legacy custody, and address association on
every configured node. A verified or auth address is named as such
and rejected because only the custody wallet can approve `KeyAdd`;
node or endpoint failures report Hypersnap as unavailable rather
than claiming the wallet has no ID.

### Calls

All calls are `await Hyperpass.request({ type, app, ... })` and return
promises. Granted scopes execute silently; ungranted scopes fall back
to a consent popup. Errors reject with an Error.

| Type | Params | Returns |
|---|---|---|
| `identity.read` | `scopes?` | identity object, via connect |
| `profile.read` | `fid` | `{ fid, profile }`, no popup, public read |
| `profile.update` | `displayName? bio? pfp? url? location? banner?` | `{ fid, hash }` |
| `cast.publish` | `text`, `parentFid? parentHash?` for replies, `quoteFid? quoteHash?` for quotes | `{ hash, fid, text }` |
| `cast.recast` | `targetFid targetHash` | `{ hash, fid }` |
| `cast.remove` | `targetHash` | `{ hash, fid }` |
| `site.publish` | `cid sequence intent intentSig` | `{ ipns, cid, sequence, time, recordB64, pushSigB64, delegationId }` |
| `site.publish.revoke` | | `{ revoked, delegationId, delegationIds, ipns, app }` |
| `reaction.like` | `targetFid targetHash` | `{ hash, fid }` |
| `reaction.remove` | `targetFid targetHash` | `{ hash, fid }` |
| `link.follow` | `targetFid` | `{ hash, fid }` |
| `link.unfollow` | `targetFid` | `{ hash, fid }` |

### Site publishing

An app that composes the user's site (a mobile composer, say) never
sees the site key or PEM. It generates an Ed25519 incrementor
keypair, keeps the private half, and connects with the public half:

```js
const id = await Hyperpass.connect({
  app: "composer",
  scopes: ["site.publish"],
  sitePublish: { incrementorPub }, // base64url Ed25519 public key
});
// id.sitePublish = { ipns, delegation: { cert, sig }, expiresAt, sealedLeaf }
```

Consent says "Publish your site (k51…)" with the usual 1/7/30 day
duration. On grant, Hyperpass derives the site key from the bundle,
signs a delegation cert `{ v, id, scope, ipns, app, origin,
incrementorPub, issuedAt, expiresAt }` (times in ms), seals a
site-key leaf to the vault keypair, and registers the cert with the
Worker. `sealedLeaf` is ciphertext the SDK stores and hands back;
the composer ignores it.

To publish, the app signs an intent `{ certId, ipns, cid, sequence,
time }` (time in seconds, fresh within 10 minutes) with the
incrementor key and asks the oracle:

```js
const out = await Hyperpass.request({ type: "site.publish", app: "composer",
  cid, sequence, intent, intentSig }); // intentSig base64url
```

The auth origin verifies cert, app, origin, expiry, and intent,
reserves the sequence with the Worker (revocation check plus a
monotonic guard: sequence must beat the last reserved one, gaps are
fine), then signs the IPNS record (30 day validity) and the
host-push message for the site host. `recordB64` and `pushSigB64`
are standard base64, ready for the `X-Site-Record` and
`X-Site-Sig` headers; `time` is the push time in seconds. Do not
also post the same intent to `/api/site-publish-intent`: the oracle
already reserved that sequence, and a second post reads as a replay.
Wrong site, expired, revoked, or a bad intent signature reject with
a plain error.

Revoke with `Hyperpass.request({ type: "site.publish.revoke", app })`
(interactive confirm) or from Settings, Permissions, Site
publishing. Revocation is recorded by the Worker, so the oracle
refuses the next publish even if the app still holds the sealed
leaf. Worker endpoints: `POST /api/site-delegation { cert, sig }`,
`POST /api/site-delegation/revoke { certId, ipns, time, revokeSig }`,
`POST /api/site-publish-intent { cert, sig, intent, intentSig }`.
Cert, intent, and revoke signatures are base64url. Canonical
messages live in `site-delegation.js`.

Theming: SDK elements inherit host font and colors via CSS variables
`--hyperpass-bg`, `--hyperpass-on-bg` (text on `--hyperpass-bg` buttons),
`--hyperpass-fg` (text on `--hyperpass-surface`), `--hyperpass-surface`,
`--hyperpass-border`, `--hyperpass-radius`, `--hyperpass-font`.
Set them on `:root` or the mount element. The popup reads the same variables from the host page and themes itself.
Headless: skip bar(), render your own UI from
`Hyperpass.session()`, `Hyperpass.connect()`, `Hyperpass.disconnect()`,
and `Hyperpass.onChange(session => ...)` for state updates.
The popup is consent only;
composing happens in the host page.

Reads are not Hyperpass infrastructure. Public Hypersnap data is served
by node REST APIs, no auth, CORS open. The SDK is only a helper:
`Hyperpass.node("/v1/castsByFid?fid=...")` fetches any node endpoint,
`Hyperpass.casts({ parentUrl })` or `Hyperpass.casts({ parentFid, parentHash })`
returns reply casts `[{ fid, hash, text, timestamp, parentFid, parentHash, parentUrl }]`
newest first, and `profile.read` reads UserData, all direct from the
configured node (default `https://hypersnap.castrater.xyz`), never
through the Hyperpass relay. Presentation, refresh, and polling choices
belong to the app.

Commenting is an example use of the SDK, not an SDK feature. There is
no comments widget. `examples/comments.js` shows the pattern: read the thread with
`Hyperpass.casts`, render it however the site wants, post with `Hyperpass.request({ type: "cast.publish" })`.

Notes for agents integrating this:

- Username, twitter, and github are claim fields owned by verification
  flows, not profile edits. `profile.update` rejects them by omission.
- `pfp` and `banner` are image URLs.
- Cast text max 320 chars. Hashes are 20-byte hex, no `0x` prefix.
- Request only the scopes the app needs at connect. Asking later for a
  new scope triggers a consent popup, and popups outside a user
  gesture may be blocked.
- The app signer is a non-extractable CryptoKey in IndexedDB on the
  Hyperpass origin; the app holds only a sealed reference leaf. App
  origin XSS can still invoke silent signing within granted scopes
  while the page is open, until expiry or revocation, but cannot
  read the signer key out. Custody is never exposed to the app.
  Compute leaderboards.

### Example

```js
const id = await Hyperpass.connect({ app: "banny-pac",
  scopes: ["cast.publish", "reaction.like"] });
const cast = await Hyperpass.request({ type: "cast.publish",
  app: "banny-pac", text: "new high score on Banny Pac" });
await Hyperpass.request({ type: "reaction.like", app: "banny-pac",
  targetFid: cast.fid, targetHash: cast.hash });
```

## Architecture

```
X post (Player Card iframe, sandboxed, no identity from X)
  index.html        card: composer when signed in, Enter when locked
    |  window.open + postMessage (origin-checked)
    v
auth.html           signer popup: passkey, keys, signing, settings
  auth-crypto.js    secp256k1, Ed25519, Keccak, HKDF/PBKDF2, AES-GCM
  hypersnap.js      SHA-256, BLAKE3, protobuf, EIP-712, PoW, messages
  bip39.js          seed phrase wordlist
  qrcode.min.js     QR rendering (vendored)
    |  HTTPS, signed messages only
    v
relay.py            static server + API + gRPC forwarding
  proto_gen/        Hypersnap protobuf/gRPC stubs
  bundles.json      encrypted bundles, the only server state
    |
    v
Hypersnap node      grpc.castrater.xyz:3383 (SubmitMessage),
                    https://hypersnap.castrater.xyz (reads)
```

Trust model: self-custodial with a trusted web application delivery
layer. The relay cannot decrypt bundles and bundle writes must be
signer-signed (relay verifies Ed25519 over the bundle hash, rejects
signer changes and stale versions, writes atomically), but users do
depend on the integrity of the delivered JavaScript. X verification
needs no trusted middle party; the proof post plus signer keys are
sufficient forever. Auto-posting a cast from the card only happens
when the popup was opened by the card; casts arriving from a bare
link require explicit confirmation.

## Files

| File | Purpose |
|---|---|
| `index.html` | Player Card page, composer, Enter/Settings |
| `auth.html` | Signer popup, all account flows |
| `auth-crypto.js` | Dependency-free crypto, browser + Node |
| `hypersnap.js` | Message building, PoW, EIP-712, browser + Node |
| `byo-wallet.js` | BYO custody: external wallet typed KEY_ADD, app-local signer |
| `relay.py` | Relay server, stdlib HTTP + gRPC client |
| `proto_gen/` | Generated Hypersnap protobuf stubs |
| `bip39.js`, `qrcode.min.js` | Vendored wordlist / QR renderer |
| `player.png`, `og.png` | Card posters (480x480 player, wide OG) |
| `SPEC.md` | Design spec: key custody, flows, phases |
| `test.js` | Crypto cross-checks, `node test.js` |
| `cloudflare/` | Cloudflare Worker + Durable Objects deploy option |

## Pako app-key bundle

Settings → Backup → App-key bundle (Pako) seals a portable
`.pako.json`: identity anchor (Hypersnap FID + custody proof),
signer/consent core, and app extension items other apps can add
under their own namespace. Passkey PRF opens it; an optional bundle
password is a second unlock. Unknown app items are preserved
encrypted through import/export; an app only ever gets its own
item, after consent. Library `pako.js`, spec `docs/pako.md`,
vectors `tests/pako.test.mjs`. Native handoff
(`docs/native-headless-api.md`) verified end to end 2026-12-26
with a desktop app: first-seal of an existing vault item,
passkey approve with check code, sealed release through the
relay, app used the item locally with no further approval.
Release is a permanent copy of the item bytes, not a scoped or
expiring grant; see the security boundary in that doc.

## Run locally

```sh
python3 relay.py            # serves http://localhost:8765
```

Passkeys require HTTPS or exactly `localhost`. Open
`http://localhost:8765/index.html`. Needs `grpcio` and `protobuf`.

## Deploy

One frontend, one SDK, two interchangeable relay backends behind the
same origin and API. Apps only choose an origin; they cannot tell which
backend serves it. Our live system runs the Cloudflare option at
https://hyperpass.castrater.xyz.

### Option A: Cloudflare (what we run)

One Worker serves the static pages and SDK, Durable Objects hold
encrypted backups and pairing-signer state, and a small HTTP/2 client
forwards signed messages to a Hypersnap node over gRPC. No VPS, no
Docker, no Caddy, no TLS cert management.

```sh
cd cloudflare
npm install
npx wrangler login
npm run deploy
```

Set your own custom domain in `cloudflare/wrangler.jsonc` before
deploying. It currently contains our `hyperpass.castrater.xyz`.
Passkeys are bound to the hostname that created them, so pick the
domain you intend to keep: moving to a different subdomain means users
create a new passkey there.

### Option B: your own server (Docker)

`relay.py` plus the static files in one container, behind your own
HTTPS reverse proxy:

```sh
docker compose up -d --build   # 127.0.0.1:4471
```

Point your proxy at it, keep the bundle volume backed up, and set
`HS_GRPC` to your Hypersnap node gRPC endpoint. `install.sh` and
`Caddyfile.snippet` show one first-time setup. Same passkey hostname
warning as above.

## Relay API

Identity and write plumbing only. Public reads (casts, profiles, feeds)
are node REST, see above; the relay has no read endpoints for app data.
Registration info, native account, and signer scopes stay here because
they are native-registration state the public REST API does not expose
in this shape.

- `GET /api/registration-info` — anchor, difficulty, window
- `GET /api/native-account?custody=0x...` — FID for custody address
- Native apps (Swift, no webview): headless account discovery,
  passkey PRF unlock, directory, and generic app-key
  list/create/seal/release — see
  [docs/native-headless-api.md](docs/native-headless-api.md).
  Discovery: `GET /api/native/v1/config`; AASA at
  `/.well-known/apple-app-site-association`.
- `GET /api/signers?fid=` — registered signers, scopes, expiry
- `GET|PUT /api/bundle/<credentialId>` — encrypted bundle store
- `GET|PUT /api/directory/<random-id>` — private encrypted FID directory ciphertext (see docs/private-fid-directory.md)
- `POST /api/submit {message: hex}` — forward signed message via gRPC
- `POST /api/x-check {fid, url}` — stateless X proof verification

## Agent notes

- UX is state-driven: one primary action per state, completed setup
  disappears, errors surface where the user is looking. Do not add
  disclosures that mix one-time setup with repeat actions.
- Copy must say this creates a **new** Hypersnap account; it does not
  connect an existing one. Existing-FID flow is not built yet.
- X iframe sandbox blocks `confirm()` and downloads: use inline
  confirmations and copy-box export. Card localStorage is partitioned
  from the popup's inside X posts.
- UserData TWITTER values must match `^[a-z0-9_]{0,15}$`: lowercase
  handles before writing.
- Session restore and QR import run at top-level init in `auth.html`,
  not inside profile refresh. Card cast handoff is `#cast=<text>`;
  popup auto-posts and closes, card clears composer on `hs-cast-done`.
- Bump `APP_VERSION` in both HTML files on every build.
- Never commit bundle stores, keys, or recovery codes. Bundle
  ciphertext is safe to move; recovery codes and seed phrases are not.

## Status

Working prototype, proven live Dec 2026: FIDs minted in-post, passkey
unlock, casting from the card, trustless X verification, recovery and
seed export. Next: signed score submission for game leaderboards,
existing-FID flow, signer-origin separation, code pinning + CSP.


### Standard sign-in affordance

`Hyperpass.button({ el, app, scopes })` renders the standard
"Connect with Hypersnap" pill: label signed out, pfp and
name signed in, with Switch account, Settings, and Disconnect in its
menu. `Hyperpass.bar(...)` is the same affordance inline, kept for
compatibility. Theme it with `--hyperpass-surface`, `--hyperpass-fg`,
`--hyperpass-border`, `--hyperpass-radius`, and `--hyperpass-font`;
pass `label` to override the signed-out text.

`Hyperpass.identityChip(el, { prefix: "Posting as" })` renders pfp,
name, and FID for the connected account and updates on change. Put it
at the point of action, such as above a comment composer, so the user
knows who is about to speak. Apps own layout and presentation around
these affordances; the SDK owns the sign-in identity surface.

## Give this to your agent

Copy this prompt into a coding agent to wire Hyperpass into an app:

```text
Add Hyperpass sign-in to this app. Hyperpass gives users a real Hypersnap FID with a passkey, no backend, no seed phrase on day one.

1. Load the SDK: <script src="https://hyperpass.castrater.xyz/hyperpass.js"></script>
2. Add the standard sign-in button where sign-in belongs:
   <span id="hyperpass"></span>
   <script>
     Hyperpass.button({ el: document.getElementById("hyperpass"),
       app: "my-app-name", scopes: ["cast.publish"] });
   </script>
   Signed out it renders "Connect with Hypersnap". Signed in it renders pfp and name only, no Hyperpass word in the chip. It renders the user's pfp and name with a menu for Switch account, Settings, and Disconnect. Do not build your own connect/disconnect buttons.
3. Pick a stable app name and only the scopes the app needs: cast.publish, cast.remove, reaction.like, reaction.recast, reaction.remove, link.follow, link.unfollow, profile.update, site.publish (with sitePublish.incrementorPub). The user approves once; actions then sign silently with a scoped, expiring, revocable signer. No popup per action.
4. React to identity: Hyperpass.session() returns { fid, custody, displayName, pfp, handle } or null. Hyperpass.onChange(fn) fires on connect, disconnect, and account switch. Gate write actions on session().
5. Show who is acting at the point of action: Hyperpass.identityChip(el, { prefix: "Posting as" }).
6. Act: await Hyperpass.request({ type: "cast.publish", app: "my-app-name", text: "..." }). Also reaction.like, link.follow, profile.update, identity.read.
7. Read publicly straight from a Hypersnap node, no auth: Hyperpass.casts({ parentUrl }) or Hyperpass.casts({ parentFid, parentHash }), and Hyperpass.request({ type: "profile.read", fid }). Presentation, refresh, and polling are the app's job, not the SDK's.
8. The sign-in mark is inline SVG, dark tile by default. Pass
mark: "light" for the transparent inverse mark on light surfaces, or
mark: "auto" to follow prefers-color-scheme. Theme the button with CSS variables on a parent: --hyperpass-surface, --hyperpass-fg, --hyperpass-border, --hyperpass-radius, --hyperpass-font.

Docs and live demo: https://hyperpass.castrater.xyz/sdk-demo.html
Source, MIT, self-hostable: https://github.com/i001962/hyperpass
Proof of concept, unaudited. Custody keys stay with the user, export as a standard seed phrase, and existing 12/24-word phrases can be imported to adopt their FID or register a new one.
```


## Subresource Integrity

Pin the SDK script with SRI so a compromised host cannot slip tampered
code into your page. Current hash (regenerate on every SDK release,
see INTEGRITY.txt):

    <script src="https://hyperpass.castrater.xyz/hyperpass.js"
            integrity="sha384-SlmrSevT1ctEe7lMWtWKPpiD1Js0keU4pvx5ZaSTxoX76SRkiHmkHCN8NFOpkJzF" crossorigin="anonymous"></script>

Return redirect: append `&return=<https-url>` to the approve URL
(`/auth?request=<id>&return=<url>`). After approval the browser
redirects to that URL with `?hyperpass=approved&fid=<fid>` appended;
denial appends `?hyperpass=denied`. Return URL must be https, no
userinfo, no private or local hosts. Marker is a UX signal only;
verify signer state through the poll endpoint, never trust marker.

## Pairing signer and device pass

Experimental. Unaudited. Not production.

Hierarchy: synced Apple/Google passkey plus encrypted backup is the
default happy path (tap an account, or "Use my passkey" when no account is listed: full access to manage ID and recovery). "Use a guest pass instead" is the quiet secondary choice for borrowed/shared/passing-through devices; apps always receive scoped, expiring permission and never the encrypted backup either way. A receiver-first device pass is the guest escape
for cross-ecosystem, webview, or shared devices. Recovery code or
encrypted backup file is the disaster path.

Device pass: the receiving device generates a non-extractable signer
and an ephemeral ECDH key, then POSTs only public keys:

    POST /api/pairing-signer/request
    { kind:"device", pubkey, pairingPub, scopes, durationDays }
    -> { id, receipt, approveUrl, expires }

The approving device claims with its own ephemeral ECDH public key.
Both sides derive a 6-digit SAS; the approver must type the code
shown on the receiver, choose scopes and 1/7/30-day duration, and
approve with passkey. Custody signs KEY_ADD only. No custody key,
entropy, signer seed, or sealed account payload is sent to or stored
by the relay. The receiver lands as a guest: the success screen
names the guest pass, its expiry and permissions, and what did not
move (encrypted backup, passkey, site key). Continue goes to the
account home, which keeps the guest state across reload and switch.
Full access is a separate guided upgrade on that device: unlock the
same ID's encrypted backup with a synced passkey first, or recovery
code, backup password, or backup file, then create a passkey for
that device. A backup or passkey for a different ID is refused and
the guest pass is unchanged. Receiver polls decision single-read
with its receipt:

    POST /api/pairing-signer/<id>/status { receipt }

Popup-less apps use the same endpoint without `kind:"device"`: app
mints its signer locally, POSTs `{ pubkey, app, context, scopes }`,
visitor approves, app polls `GET /api/pairing-signer/<id>`. Approved
is reported only after the signer is live onchain with the scopes.
Requests expire in 5 minutes and creation is rate limited
(10/5min per IP, 3/5min per signer pubkey). Revoke in Settings.

Encrypted backup files are portable JSON with a SHA-256 checksum
wrapper. FTUE, Settings, and full-access setup expose one Save your backup action (native share sheet when available, otherwise download); the one encrypted file contains account and site recovery, including sealed bound-site material when present. Can't use your passkey here?
in can choose/import it, then passkey, recovery code, or backup
password opens it. Hyperpass cannot open the file.

## Client styling config

App devs control presentation, provider keeps consent copy, trust
checks, and passkey flow. Configure once:

```js
Hyperpass.configure({ ui: {
  theme: { bg: "#0b0f1a", fg: "#eef1ff", surface: "#141a30",
           border: "#2a3460", radius: "12px", font: "Inter, system-ui" },
  placement: "modal",        // popup | popup-centered | modal | drawer
  size: { width: 480, height: 760 },
  label: "Continue with Hyperpass",
  mark: "auto",              // dark | light | auto
  chipFormat: "name",        // name | fid | name-fid | handle
  sections: ["account", "security"],
  onConnect: id => {}, onDisconnect: () => {}, onError: e => {},
}});
Hyperpass.button({ el, app: "my-app", scopes: ["cast.publish"],
  label: "Sign in", className: "my-btn", style: "padding:12px 20px" });
Hyperpass.identityChip(el, { prefix: "Posting as", format: "name" });
Hyperpass.account({ sections: ["security"], placement: "popup-centered" });
Hyperpass.settings({ app: "my-app", placement: "modal" }); // profile: display name + picture URL
```

Theme also reads CSS variables `--hyperpass-bg`, `--hyperpass-fg`,
`--hyperpass-surface`, `--hyperpass-border`, `--hyperpass-radius`,
`--hyperpass-font`. Config theme wins over variables. Modal and
drawer render provider page in an overlay iframe with passkey
permissions; popup placements open a window, centered on request.

With no theme passed, the consent page is downstyled and branded:
white background, dark mode following system preference, small
Hyperpass mark, and your app prominent as "Continue to <app>" with
plain-word scope checkboxes, an allow-for duration, and an Allow
button. Pass `icon: "https://your-app.example/logo.png"` to
`Hyperpass.connect` to show your logo there; without it, your
site favicon is used when it loads. Foreground colors you omit are
computed for readable contrast against your background colors, so
a light theme never renders invisible button text.
