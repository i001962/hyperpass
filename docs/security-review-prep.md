# Hyperpass security review prep

Status: prep package for an external review. Hyperpass is not
promoted to production until signing and recovery are hardened
and this review is done. Version under review must be named by
git commit + live version stamp + auth.html SHA-256 (SDK pin)
before the review starts; do not review a moving target.

## What to review first (highest blast radius)

1. Custody in browser memory during unlock (`auth.html`):
   passkey PRF output, bundle decryption, custody private key
   lifetime, wiping, XSS surface, CSP script hashes, SDK
   `authHash` pin verification (`hyperpass.js`).
2. Scoped signer issuance: consent sheet scope/duration choice,
   KEY_ADD construction, signer seed storage (non-extractable
   Ed25519 CryptoKey in Hyperpass-origin IndexedDB), sealed leaf
   reference in app storage, silent signing frame origin checks.
3. Delegate grants (`consent.js`, `app-key.js`,
   `cloudflare/src/app-key-handoff.js`): user may grant a subset
   of requested scopes and a shorter expiry, never more; relay
   meta validation enforces the same bound; UCAN verification;
   revoke/renew records; receipt hash chain.
4. External-wallet approve: EIP-712 `ConsentGrant` typed data
   only, account picked before signing, custody recovery check,
   nonce replay registry, deadline, no generic signing path.
5. Pako bundle (`pako.js`, `docs/pako.md`): envelope crypto,
   unlock wrapping (PRF/password/recovery), per-item keys, AAD
   binding, unknown-extension preservation, import owner checks.
6. Recovery: recovery code, backup password (PBKDF2-SHA256
   600k, domain-separated salt), backup file import, seed import
   derivation and preview, guest pass / device pairing (SAS,
   receiver-generated signer, custody never moves).
7. Relay (`cloudflare/src/`): ciphertext-only stores (bundle,
   directory, app-key handoff), single-read terminal results,
   rate limits, meta bounds, no plaintext item transit, forbidden
   `hyperpass` namespace in handoffs.

## Trust boundaries (state these, then try to break them)

- App origin: gets scoped signer signatures or a sealed delegate
  payload, never custody, never the encrypted backup.
- Hyperpass origin: code sees custody briefly during unlock.
  Compromised Hyperpass JS at unlock time is total account
  compromise; hashes/CSP reduce, not eliminate, this.
- Passkey provider (Apple/Google/device): sync and PRF trust.
  Honest claim is no lock-in and Hyperpass cannot open the
  backup or act as the user. Not "no trusted middle".
- Relay: sees ciphertext + metadata (app/item/purpose/expiry,
  timing, IP, result FID/profile/flags). Cannot decrypt or act.
- Hypersnap node: public reads and message submission; signer
  TTL is sliding idle, not absolute expiry. Absolute death needs
  revoke (KEY_REMOVE) or protocol `not_after`.
- Requesting app identity in handoffs is self-asserted; the
  6-digit check code binds recipient key + requestId to the
  session the user started. Consent copy must not overclaim.

## Crypto inventory

- WebAuthn passkey + PRF extension; PRF output wrapped via
  HKDF, never a raw AEAD key.
- AES-256-GCM sealed bundles/items, random nonces, JCS AAD.
- PBKDF2-SHA256 600k for backup/bundle passwords (decision
  record: `docs/passphrase-kdf-decision.md`).
- Ed25519 signers, UCAN 0.10 (EdDSA, did:key), bundle-admin key
  inside core ciphertext.
- secp256k1 custody (BIP39/BIP32 `m/44'/60'/0'/0/0` for new
  accounts), EIP-712 typed data for KEY_ADD/KEY_REMOVE and
  ConsentGrant; domain chainId is wallet compatibility only.
- P-256 ECDH ephemeral recipient keys for handoff sealing
  (HKDF-SHA256 + AES-256-GCM, requestId as salt/AAD).
- SHA-256 manifest + SDK auth pin; SRI for the SDK file.

## Known gaps to confirm, not discover

- No external security review yet (this package).
- Custody-proof verification on Pako import needs client
  ecrecover; manifest + owner/custody match are verified.
- UCAN proof field in Pako consents is carried; delegate UCANs
  are issued/verified in `consent.js`, bundle-level UCAN
  issue/verify for third-party item release is not built.
- Multi-device bundle sync transport is unspecified; merge rules
  exist, transport does not.
- Real WalletConnect pairing is unproven (no projectId in demo);
  injected-wallet path is the tested one.
- Passkey inventory is local-only; removal signals parked.
- Consent-label spoofing: appName/icon are caller-supplied;
  proven origin is shown but should be more prominent.
- P-256 passkey signatures are not post-quantum; migration path
  (hybrid/reissue/revoke) is documented, not built.

## Evidence to hand the reviewer

- Full harness: `cd tests && node run.mjs` (virtual passkey,
  mocked relay/node, pageerror fails).
- Unit vectors: `tests/consent.test.mjs`, `tests/pako.test.mjs`,
  `tests/app-key.test.mjs`, `tests/byo-wallet.test.mjs`,
  `tests/seed-import.test.mjs`, `tests/csp.test.mjs`,
  `tests/terminology.test.mjs`.
- Relay tests: `cd cloudflare && npm test`.
- Live parity: `/auth`, `/`, `hyperpass.js`, manifest byte-match
  repo at the named commit; auth SHA equals SDK pin.
- Docs: `docs/scoped-consents.md`, `docs/native-headless-api.md`,
  `docs/pako.md`, `docs/ftue-pairing-states.md`,
  `SECURITY-BACKLOG.md`, `SPEC.md`.

## Reviewer checklist

- [ ] Try to grant more scopes / later expiry than requested
      via UI, SDK fragment, and relay meta. All must refuse.
- [ ] Replay a ConsentGrant signature; reuse a nonce; sign with
      a non-custody wallet; expire the deadline. All must refuse.
- [ ] Revoke a delegation, then present its UCAN. Must refuse.
- [ ] Release an item to the wrong app; import a bundle for a
      different owner. Must refuse.
- [ ] Read app-origin storage: no key material, sealed leaf only.
- [ ] Tamper auth.html bytes: SDK pin must block the popup.
- [ ] Cancel/expire every consent state: nothing released, plain
      copy, retry works.
- [ ] Check every user-visible claim against recovery reality.

## Out of scope

- Hypersnap protocol/validator security (separate review).
- App templates, themes, and extensions (not Hyperpass).
- Passkey provider implementation security.
