# Hyperpass design

## Mission
World class bare bones account creation, authentication, authorization,
social verification for Hypersnap. One script tag for app devs. User owns
keys. No app ever sees custody. No popup ever does two jobs.

## Three panels, one job each
1. Connect panel. Authentication + authorization only.
   States: signed out, confirm passkey, create account, recover.
   Approves app + scopes, issues or reuses app signer, closes.
   Never shows settings, cast, profile editing.
2. Account panel. Settings only, opened from connected state.
   Sections dev can toggle: account (collapsed optional X row;
   Hypersnap twitter field is a saved handle claim, verified only
   with this device's proof-check record for that FID + handle),
   security (passkey, recovery, passphrase, seed export),
   move (device pass, encrypted backup file). Close affordance always.
   Back means close. Never asks connect, never casts.
   Target, not yet built: profile, devices, permissions sections
   under those names. Do not document them as available until they
   exist in auth.html.
3. Verify panel. Social verification only, one platform at a time.
   Shows current verified handle and re-verify. Proof link display
   and revoke are target, not yet built. X first, GitHub next.
   Claim field is registry, signed post is proof.

## Lifecycle states
- No account: Create account primary, Continue with passkey secondary,
  Sign-in chooser asks Is this your device? This is my device (synced passkey, full access manage/recovery) is primary and known-account rows are that path unchanged; Just use my ID here (scoped expiring guest pass, no backup/passkey/custody) is a visible secondary. Apps always get scoped expiring permission, never the encrypted backup. Can't use your passkey here? stays collapsed with Recover your account nested, one chosen unlock method; seed import is a visible I have a seed phrase door beside Use existing (hidden on explicit Create intent), one tap to the phrase field with FID preview before saving; in an app sign-in request Use my wallet is the fourth door (hidden on Create intent and for site.publish), handing back to the SDK in the app origin so the signer stays app-local. Recovery type-back success hides the code box immediately, clears code/input, shows a brief saved note, and focuses the next primary action.
- Has account, signed out: Continue with passkey primary, auto-fire in
  SDK connect, create/recover only after cancel.
- Connected: app bar shows Disconnect + Settings. Nothing else.
- Custody action: fresh passkey step-up, then continue original action.

## API
Relay is dumb: ciphertext bundles, signed message forwarding, public reads.
- GET /api/profile?fid=  GET /api/signers?fid=  GET /api/casts?parentUrl=
- GET|PUT /api/bundle/<credentialId> signer-signed writes
- POST /api/submit signed Hypersnap message
- POST /api/x-verify stateless proof check
- Pairing-signer receiver-first device pass: ephemeral ECDH SAS, 5 min, decision single-read, no custody payload. Guest is a persistent access level across success, home, settings, reload, and switch. In a requesting app, Continue returns to that app; approved guest scopes satisfy app consent and pending actions without custody, while excess scopes or site.publish open full access with app intent preserved. Full access is a guided upgrade: unlock the same ID's encrypted backup (synced passkey first, then recovery code, backup password, or backup file), create a passkey on that device, save your backup, then continue to the app. Wrong-ID unlocks are refused without replacing the guest pass. Diagnostics are opt-in only. Approval links carry requesting app name/host for display; approver copy says the link opens Hyperpass on purpose and receiver returns to that app. Signed-out approver gets synced-passkey picker directly when no account is known locally, plus No passkey for my ID here recovery of the same ID with Create hidden; unlock returns to approval.

## SDK
- Hyperpass.bar({el, app, scopes, sections}) standard Connect /
  Disconnect + Settings flow. Settings only when connected.
- Hyperpass.connect({app, scopes}) identity + delegated app signer,
  reused per app+scopes until expiry, KEY_ADD only first grant.
- Hyperpass.account({sections}) account panel, host themed.
- Hyperpass.request({type, app, ...}) cast, react, follow, profile.
- Hyperpass.comments({el, app, parentUrl}) gated on connect.
- Hyperpass.session() / onChange / disconnect() headless state.
- Theme via CSS variables, host owns presentation, SDK owns consent.

## Rules
- Auth panel authenticates and authorizes, never acts (Kevin, Dec 16).
  No permissioned action affordances in connect/account panels.
  Remaining action surfaces to resolve against this rule: SDK
  request() approves then acts in the popup (cast, react, follow,
  remove, profile), and the card composer posts via #cast=.
  Current: request() authorizes, then the Hyperpass-origin vault
  signs with a non-extractable app signer. The app holds public
  metadata plus a sealed signer-reference leaf, never a raw seed.
- Permissions/revoke shipped v1120: Settings lists live signers with
  scopes and expiry, revoke is custody-signed KEY_REMOVE from any
  device. FID 4294967451 already had 28 live signers on Dec 16 from
  browser/device testing, all expiring Jan 15, 2027. Signer sprawl
  is the same problem as passkey sprawl.
- Scope consent (Kevin, Dec 16): each requested permission is a
  checkbox, on by default, user can turn any off; copy warns less
  authority may break app capabilities. Only chosen scopes are
  granted and issued. All off = sign-in only, no app signer, no
  passkey. Consent is owed again whenever a requested scope is not
  already granted; a prior identity grant never silently approves
  expanded scopes. A live cached signer for exactly the chosen
  scopes needs no passkey; custody is only for issuing a new signer.
  Implemented v1140 (local, pending push at time of writing).
- One thing at a time, completed setup disappears.
- Errors where user is looking, never only log.
- Copy names the action, no defensive explanations.
- Version stamp subtle, findable, synced everywhere.
- Demo page uses only public SDK surface, same as any app.
- Security: custody passkey sealed, app signers scoped expiring revocable,
  relay never plaintext, recovery seed standard BIP39 exit.

- Backup is one artifact: Save your backup shares/downloads one encrypted file containing account and site recovery, including sealed bound-site material when present. Passkey opens it normally; recovery code or optional backup password opens it when passkey is unavailable. Site-key and seed exports are advanced leaving/Croptop/CLI tools, not backup steps.

- Social-first site: posting never requires site setup. Account home and FTUE do not promote a site; Settings order is Profile with X account, collapsed Your site, Backup, Permissions, then Passkey and recovery. Opening Your site is the intent: Create my site publishes starter and auto-sets empty profile link; existing site shows link plus Write on your site composer. Advanced site tools stay nested.


## BYO custody (external wallet)

Custody approver, app-local signer: the app generates a
non-extractable Ed25519 signer in its own IndexedDB; the user's
external wallet (EIP-6963 injected or WalletConnect v2) signs typed
KeyAdd + SignedKeyRequest only (KeyRemove on revoke). No generic
custody signing, no seed phrase, custody never enters app or
Hyperpass. It is a guest pass for that app/browser: scoped,
expiring, revocable, no passkey or encrypted backup. Unified
chooser door plus Approve with my wallet instead inside
Can't-use-passkey and on the Bring-my-ID waiting panel (switching
approvers cancels the pending device-pass signer); session(),
button, onChange and request() treat it
like passkey sign-in; silent actions sign locally. Consent names
app, account/FID/wallet, scopes (Already allowed marked on wider
re-grant) and user-chosen 1/7/30-day duration. Grant/session rows
are cache, not authority: live KEY_ADD signer proof heals them and
covered scopes stay silent across passkey, guest and wallet flows;
partial coverage asks only the new scope, revoked/expired re-asks. Multiple shared
wallet accounts get an account picker with FID lookup before any
signing prompt; only custody can approve. WalletConnect shows QR,
open-wallet link and copy link. SDK submits KEY_ADD to a node and
verifies via signersByFid before success. Pending intent in
sessionStorage resumes mobile wallet round-trips; nonce/replay
re-signs once with a fresh nonce; renewal is fresh signer + revoke
old; revoke confirms first, then KeyRemove. Remembered wallet identity is separate from active session:
disconnect ends session only, chooser lists Continue as <name>
via wallet (Guest pass via wallet, ordered active-first then
recency with passkey rows), tap reconnects silently while signer
live, wallet re-approves only if signer deleted/expired/revoked,
no passkey creation in wallet flow. Account/wallet switch
(forceSwitch or chooser Switch account) bypasses silent reuse for
the new choice, clears pending intent, and makes it the one active
identity; previous guest pass stays remembered inactive for
explicit switch-back. Passkey sign-in ends active wallet session
without deleting remembered row/signer. Forget deletes row +
local signer; Revoke deletes signer + onchain permission but keeps
row for re-approval. One active identity per app origin arbitrates
the app session jar, wallet guest-pass jar and memory by connect
time and heals the app jar to the winner; Settings routes to the
active identity (wallet sheet in app origin, passkey panel on auth
origin), so comments and Settings cannot name different accounts.
Disconnect removes all active identity jars before emitting
onChange and writes a disconnect marker so auto-connect/stale
jars cannot silently resurrect the identity; pill renders
signed-out immediately, cleanup is background and race-guarded.
Remembered rows + signers stay inactive. Per-account remembered
passkey identities + sealed leaves live in app-origin storage, so
switching among many granted accounts carries each account's
consent proof; signer/grant reuse binds proven origin + custody
+ scopes, so an app-id rename on the same origin never re-asks
granted scopes. Only a new scope consents, covered Already
allowed.
Existing FID only, no minting in this path.
