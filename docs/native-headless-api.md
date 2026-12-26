# Hyperpass headless native API v1

For native apps (macOS/iOS Swift) that own their UX. No popup, no
WKWebView, no Hyperpass page. The app renders its own sheet;
Hyperpass serves constants and ciphertext; all decryption happens
on device. Hyperpass knows only: account (FID/custody), app
namespace, opaque item type/label, purpose text the app supplies,
recipient key, expiry. It never learns what an item means
(site/PEM/adopt semantics belong to the app).

## Security boundary (read first)

- PRF output never leaves the device and is never sent to any
  server. The relay stores ciphertext + routing metadata only.
- Unlocking decrypts the account bundle **inside the app process**:
  custody private key exists briefly in app memory. That is the
  embedded-SDK trust model: the user trusts the app binary. Wipe
  PRF, custody, bundle plaintext, and item payloads as soon as the
  operation finishes. Never log them, never persist them outside
  the Keychain, never send them over the network.
- Server never verifies the passkey assertion. Proof of unlock is
  local: AES-GCM opens + decrypted custody matches the bundle
  record custody + FID resolves to that custody on a Hypersnap
  node. A stolen ciphertext without the passkey is useless; a
  lying relay can withhold/rollback ciphertext, not forge it
  (GCM + manifest signatures + monotonic `updatedAt`).
- Consent is the app's UI duty: before release, show account,
  app, item label, purpose, and expiry, with explicit Approve /
  Cancel. Cancel must abort with error `cancelled` and write
  nothing. Check expiry before unlock and again before release.

## Platform requirements

- iOS 18.0+ / macOS 15.0+ for native PRF
  (`ASAuthorizationPublicKeyCredentialPRFAssertionInput`).
  Older OS: assertion works, PRF does not -> `prf_unavailable`
  fallback below.
- RP ID: `hyperpass.castrater.xyz` (exact, no scheme).
- App entitlement (Associated Domains):
  `webcredentials:hyperpass.castrater.xyz`
- AASA: `GET https://hyperpass.castrater.xyz/.well-known/apple-app-site-association`
  returns `{"webcredentials":{"apps":["TEAMID.bundleId", ...]}}`.
  The app's `TEAMID.bundleId` must be in that list or the OS
  refuses the ceremony. Register it with Hyperpass (one string);
  until then, developer builds may use
  `webcredentials:hyperpass.castrater.xyz?mode=developer` plus
  the Associated Domains Development toggle.
- User verification: required. Discoverable credentials
  (no `allowedCredentials`) for account discovery; named
  credential for account switch / step-up.

## Endpoints

Base `https://hyperpass.castrater.xyz`. JSON. Errors are
`{"error": "<plain message>"}` with HTTP status.

| Call | Purpose |
|---|---|
| `GET /api/native/v1/config` | RP, PRF salt, paths, error codes |
| `POST /api/native/v1/challenge` | `{challenge, expires}` 32-byte base64url, 5 min advisory |
| `GET /api/bundle/<credentialId>` | encrypted account bundle record |
| `PUT /api/bundle/<credentialId>` | reseal write, signed (below) |
| `GET /api/directory/<directoryId>` | encrypted account directory |
| `PUT /api/directory/<directoryId>` | directory write, signed (below) |
| `GET /api/app-key-bundle/<credentialId>` | encrypted app-key (Pako) envelope record |
| `PUT /api/app-key-bundle/<credentialId>` | envelope write, signed (below) |

`credentialId` is base64url-no-padding of the raw credential ID,
exactly as WebAuthn `cred.rawId` encodes in the browser. Native
`credential.credentialID` bytes encode identically.

Signed writes: body `{recJson, sig, custodySig}` where `recJson`
is the exact JSON string stored, `sig` is an Ed25519 device-signer
signature (browser clients; native may send `null`), and
`custodySig` is the native path: 65-byte `r||s||v` (v=27/28,
low-s) secp256k1 signature by custody over
`SHA-256(statement)`, hex encoded. Statements:

- bundle: `hyperpass-bundle-v1 cid=<credentialId> sha256=<hex sha256(recJson)>`
- app-key: `hyperpass-app-key-bundle-v1 cid=<credentialId> sha256=<hex sha256(recJson)>`
- directory: body `{version, sealed, writePub, sig}`; statement
  `hyperpass-directory-v1 id=<id> version=<n> sha256=<hex sha256(JSON.stringify({version,sealed,writePub}))>`;
  `sig` Ed25519 by write key derived below. Version must increase.

Stale `updatedAt` writes get `409`. Custody mismatch `403`.
Unknown bundle/envelope `404` (`no bundle` / `no app-key bundle`).

## State machine

```
idle
 -> discovering        (passkey assertion, discoverable, PRF)
 -> fetchingBundle     (GET bundle by credentialId)
 -> unlocking          (PRF decrypt; custody/FID check)
 -> accounts           (directory decrypt -> account rows, labels)
 -> pickingItem        (app-key envelope fetch+decrypt, labels only)
 -> confirming         (app sheet: account/app/item/purpose/expiry)
 -> sealing | releasing (mutate envelope, PUT, then result)
 -> done | error(code)
```

Cancel from any state -> `cancelled`, no writes. Expiry checked
at `confirming` entry and before `releasing` -> `expired`.

Error codes (plain, stable): `cancelled`, `expired`,
`prf_unavailable`, `no_bundle`, `no_app_key_bundle`,
`decrypt_failed`, `wrong_account`, `network`. Map
`ASAuthorizationError.canceled` -> `cancelled`; missing PRF
output -> `prf_unavailable`; GCM failure -> `decrypt_failed`;
custody/FID mismatch -> `wrong_account`.

## 1. Account discovery + passkey unlock

```swift
import AuthenticationServices

let rp = "hyperpass.castrater.xyz"
let provider = ASAuthorizationPlatformPublicKeyCredentialProvider(
  relyingPartyIdentifier: rp)
let challenge = try await fetchChallenge()          // POST above, or 32 random bytes
let request = provider.createCredentialAssertionRequest(challenge: challenge)
request.userVerificationPreference = .required
if #available(iOS 18.0, macOS 15.0, *) {
  request.prf = ASAuthorizationPublicKeyCredentialPRFAssertionInput(
    inputValues: .init(saltInput1: Data("hypersnap-auth-prf-v1".utf8),
                       saltInput2: nil))
}
// account switch / step-up: request.allowedCredentials =
//   [ASAuthorizationPlatformPublicKeyCredentialDescriptor(credentialID: rawId)]
let controller = ASAuthorizationController(authorizationRequests: [request])
// delegate: credential.credentialID (Data), credential.userID,
// credential.prf?.first (Data?) on iOS 18/macOS 15 assertion output
```

PRF salt bytes are exactly UTF-8 `hypersnap-auth-prf-v1`
(base64url `aHlwZXJzbmFwLWF1dGgtcHJmLXYx`), identical to the web
`prf.eval.first`, so native and web derive the same secret for
the same passkey. Verify the assertion's user-verification flag
(authenticatorData flags byte, bit 0x04) before trusting PRF.

Then `GET /api/bundle/<base64url(credentialID)>`. Record:

```json
{ "v": 2, "credentialId": "...", "salt": "<b64url 16B>",
  "custody": "0x...", "signerPub": "<hex Ed25519>", "fid": "4163",
  "prfSealed": {"iv": "<b64url>", "ct": "<b64url>"},
  "recoverySealed": {...}, "passphraseSealed": {...},
  "passphraseKdf": {...}, "updatedAt": 1735689600000 }
```

Decrypt (CryptoKit):

```
key  = HKDF-SHA256(ikm: prfOutput, salt: b64urlDecode(rec.salt),
                   info: "hs-auth-bundle-v1", length: 32)
plain = AES-256-GCM.open(nonce: rec.prfSealed.iv,
                         ciphertext+tag: rec.prfSealed.ct,
                         aad: "custody:" + rec.custody)
bundle = JSON(plain)   // {v:2, custodyPriv:<hex>, entropy?, siteSeed?,
                       //  directory?: {id, key:<hex 32B>}, ...}
```

Check `custodyAddress(bundle.custodyPriv) == rec.custody`
(keccak256 of uncompressed secp256k1 pubkey, last 20 bytes) and,
when `rec.fid` is set, that a Hypersnap node reports that custody
for the FID. Mismatch -> `wrong_account`, wipe, stop.

Fallbacks when PRF is unavailable (old OS, provider without PRF,
`prfSealed` null): same `plain`, different key, AAD unchanged:

- recovery code: `PBKDF2-HMAC-SHA256(code UTF-8, salt=rec.salt,
  210000, 32)` opens `recoverySealed`. Code format
  `XXXX-XXXX-XXXX-XXXX` as issued; use exactly as typed,
  uppercased, hyphens included.
- backup password: `PBKDF2-HMAC-SHA256(
  "hyperpass-passphrase-v1:" + password,
  salt = "hyperpass.castrater.xyz/passphrase-seal/v2" || 0x00 ||
         b64urlDecode(rec.passphraseKdf.salt),
  iterations = rec.passphraseKdf.iter (600000), 32)` opens
  `passphraseSealed`. Legacy records without `passphraseKdf`
  domain use salt = `rec.salt`, 210000 iterations, same prefix.

After a fallback unlock, the app may offer to create a fresh
passkey for this device (registration with PRF check-for-support)
and reseal `prfSealed` + `PUT /api/bundle/...` custody-signed.
That is optional; never block seal/release on it.

## 2. Account list (directory)

If `bundle.directory` exists: `GET /api/directory/<id>` ->
`{version, sealed:{iv,ct}, writePub}`.

```
key = HKDF-SHA256(ikm: directory.key, salt: 16 zero bytes,
                  info: "hyperpass-fid-directory-v1", 32)
plain = AES-GCM.open(sealed, aad: "directory:" + id)
entries = JSON(plain).entries  // [{fid, custody, credentialId, at}]
```

Rows are FID + custody + credentialId only. Labels (name/pfp)
come from public Hypersnap node reads
(`GET https://hypersnap.castrater.xyz/v1/userDataByFid?fid=<fid>`),
never from Hyperpass. Switching account = new assertion with
`allowedCredentials` = that row's credentialId, then bundle
fetch/decrypt as above; refuse if decrypted custody != row
custody (`wrong_account`). Accounts never co-unlocked with a
migrated account are absent; that is by design, not an error.
No directory in bundle -> single-account list (the unlocked one).

## 3. App-key envelope: list, create, seal, release

`GET /api/app-key-bundle/<credentialId>` ->
`{v:1, credentialId, custody, fid, signerPub, updatedAt, envelope}`
or `404 no_app_key_bundle` (first seal: create, below).
Envelope is a Pako v0.1 bundle (`docs/pako.md`, reference
`pako.js`). Decrypt steps, exact:

1. Verify manifest: `core_hash`/`item_hashes` are base64url
   SHA-256 of ciphertext bytes (empty-hash for tombstones);
   `manifest.signature` is Ed25519 by `envelope.admin_pub` over
   JCS(manifest without signature). JCS here: sorted keys, NFC,
   integers only, no whitespace.
2. Find `unlock[]` entry `kind == "passkey-prf"` with
   `credential_id == credentialId` (fallback entries:
   `password`/`recovery-code`, PBKDF2-HMAC-SHA256 600000 with
   `entry.kdf.salt`, secret as typed).
   `kek = HKDF-SHA256(ikm: prfOutput, salt: b64url(entry.salt),
   info: "pako1-kek", 32)`.
   `bundleKey = AES-GCM.open(kek, entry.wrapped_bundle_key,
   aad: JCS({bundle_id, unlock_id: entry.id, kind: entry.kind}))`.
3. Core: `coreKey = HKDF(bundleKey, b64url(envelope.bundle_salt),
   "pako1-core")`; `core = unframe(AES-GCM.open(coreKey,
   envelope.core_ciphertext, aad: JCS({bundle_id, owner_id:
   "fid:<fid>", updated_at: core_ciphertext.updated_at})))`.
   Frame: `uint32_be(len) || utf8_json || zero pad`.
   Core holds `signers`, `consents`, `admin_key` (PKCS8 Ed25519,
   base64url). Keep in memory only.
4. Items: `wrapKey = HKDF(bundleKey, bundle_salt,
   "pako1-item-wrap")`. Per item header
   `{id, app, type, version, export_policy, tombstone,
   updated_at, wrapped_item_key, nonce, ciphertext}`:
   `itemKey = AES-GCM.open(wrapKey, wrapped_item_key,
   aad: JCS({bundle_id, item_id: id}))`;
   `body = unframe(AES-GCM.open(itemKey, header, aad: JCS({app,
   bundle_id, export_policy, item_id: id, owner_id, tombstone,
   type, updated_at, version})))` -> `{label, payload}`.
   Labels exist only after this decrypt; the relay and the
   envelope headers never carry them.
5. List = items filtered `app == <app namespace>`,
   `type == <item>`, not tombstone. Show label + updated_at.
   Payload convention for opaque bytes:
   `payload = {"bytes": "<base64url>"}`.

Create (first seal, envelope 404): build a fresh envelope exactly
as `Pako.create` in `pako.js`: random `bundle_id`
(`bnd_` + 26-char base32 of 16 random bytes), random bundle key,
Ed25519 admin keypair, owner `{type:"hypersnap-fid", fid,
custody}`, owner proof = custody signature (65-byte, base64url)
over `SHA-256(JCS({bundle_id, fid, custody, admin_pub}))`,
one `passkey-prf` unlock entry for this credential, core
`{signers:[], consents:[], admin_key}`, plus the sealed item.
Then `PUT` custody-signed. Web clients do the same; whichever
seals first, the other fetches.

Seal opaque payload (existing envelope): new item header as in
step 4 sealing direction (random item key, wrapped; frame
`{label, payload:{bytes}}`; `export_policy:"allow"`,
`version:1`, `updated_at` = unix seconds), append/replace by id,
reseal core (fresh nonce, `updated_at` = now), re-sign manifest
with admin key, `PUT` with `updatedAt` = epoch millis, custody
signature. Result to app: `{itemId, label}`.

Release to recipient: after explicit Approve in app UI:

1. Re-check `expires` (epoch millis; app-supplied, 8-128 char
   `requestId`, recipient = raw 65-byte uncompressed P-256
   public key, base64url).
2. Append consent `{id:"con_...", app, item_id, action:"release",
   granted_by:"owner", granted_at, until: expires/1000,
   revoked:false}` to core, reseal + manifest + `PUT` first, so
   the grant is recorded before bytes move.
3. Seal item bytes to recipient, exact web-compatible scheme:
   ephemeral P-256 ECDH; `key = HKDF-SHA256(shared,
   salt: requestId UTF-8, info: "hyperpass-release-app-key-v1",
   32)`; `ciphertext = nonce(12) || AES-256-GCM(key, bytes,
   aad: requestId UTF-8)`; result `{publicKey, ciphertext}`
   base64url (publicKey = ephemeral raw uncompressed point).
   Recipient reverses with its private key + same requestId.
4. Wipe payload, bundleKey, custody. Result state `done`.

Cancel at confirm -> `cancelled`, no consent write, no PUT.
Expired request -> `expired` before unlock if possible.

## What Hyperpass does not do here

No account creation/registration, no profile editing, no casting,
no site semantics, no consent UI, no assertion verification
server-side. Those stay web SDK / app / node concerns. Native v1
is discovery, unlock, directory, and generic app-key
list/create/seal/release only.
