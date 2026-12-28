# Connect a browser app

Use the [pinned script from the same release](../README.md#connect-a-page) and a stable application identifier. Start with an empty list of permissions. Add each write permission only when the app offers that action.

## TypeScript

The optional [ConnectClient interface](../sdk/connect.d.ts) covers the standard browser integration. It is a type-only import. It does not register globals or load another script.

```ts
import type { ConnectClient } from "./sdk/connect.js";

const client = (window as Window & { Hyperpass: ConnectClient }).Hyperpass;
const app = "example";
const unsubscribe = client.onChange(identity => {
  document.querySelector("#display")!.textContent = identity?.displayName ?? "";
});
// Call unsubscribe() when unmounting this view.
```

## Hosting and public data

Configure an independently operated signer before creating the button. Keep SDK and signer versions together.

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

### Let people edit their public profile

Use the same app ID as the sign-in button. The standard account menu includes
**Edit profile**. The app can also offer a dismissible shortcut near a post.
Keep the draft and let people publish without adding a name or picture.

```js
const app = "croptop";
const edit = document.querySelector("#complete-profile");
edit.onclick = () => Hyperpass.editProfile({ app });
async function refresh(identity) {
  edit.hidden = true;
  if (!identity) return;
  try {
    const profile = await Hyperpass.profile({ fid: identity.fid });
    if (String(Hyperpass.session()?.fid) === String(profile.fid))
      edit.hidden = profile.complete;
  } catch { /* A failed read says nothing about completeness. */ }
}
Hyperpass.onChange(refresh);
refresh(Hyperpass.session());
```

`profile()` reads the active public FID. Pass `{ fid }` to read another public
profile. The result contains `fid`, `displayName`, `pfp`, `bio`, `url`, `missing`
and `complete`. The last two describe just the display name and picture URL.
Initials are a valid preference. Remember dismissal per FID and avoid repeated
prompts. Public reads may lag a save. Use the identity from `onChange` to repaint
the name and picture immediately. The edit call resolves when the surface opens.

Keep posting scopes unchanged. Reserve `profile.update` for applications that
need delegated profile writes. Passkey users save through the Hyperpass
account panel with their device signer. Wallet users confirm the same custody
account and approve a separate profile-only signer for the batch. Its network
record lasts one day and counts toward the network signer limit. The SDK
keeps this key in memory for the save and leaves the existing app signer
alone. Wallet code runs in the host page, so use it only on trusted sites.
Fields publish individually. After a partial failure review the saved fields
before retrying.

#### Optional image hosting

Paste a public HTTPS URL or clear the field to remove it. To enable **Choose
photo** in the in-page editor, supply your own uploader.

```js
Hyperpass.configure({
  async uploadAvatar(jpeg) {
    const response = await fetch("/api/my-avatar", {
      method: "POST", body: jpeg, headers: { "Content-Type": "image/jpeg" }
    });
    if (!response.ok) throw Error("Could not upload this photo.");
    return (await response.json()).url;
  }
});
```

This example assumes your app provides an authenticated upload route.
Keep provider secrets server-side. The SDK accepts JPEG, PNG or WebP up to
10 MB and re-encodes the zoomed center crop as a 512 × 512 JPEG. Only after
the user presses Upload does the callback receive that blob. Return a public
HTTPS URL up to 256 characters without embedded credentials. The user
reviews the URL before saving. Cancelling or replacing a picture does not
delete hosted files. Set `uploadAvatar: null` to disable the picker. Standalone
and popup passkey settings retain URL entry. No image provider is required.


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
| `reaction.like` | `targetFid targetHash` | `{ hash, fid }` |
| `reaction.remove` | `targetFid targetHash` | `{ hash, fid }` |
| `link.follow` | `targetFid` | `{ hash, fid }` |
| `link.unfollow` | `targetFid` | `{ hash, fid }` |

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
Hyperpass.settings({ app: "my-app", placement: "modal" }); // account settings including profile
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
