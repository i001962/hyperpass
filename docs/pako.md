# Pako v0.1 in Hyperpass

Personal App Key Ownership: a sealed, local-first bundle — identity,
consents, passkey recovery, app extensions. Library: `pako.js`
(browser + Node 18+, WebCrypto, no dependencies). Vectors:
`tests/pako.test.mjs`.

## Bundle

- Owner anchor: `hypersnap-fid` (Hyperpass profile). Custody
  signature in `owner.proof` binds bundle id + FID + custody +
  admin pubkey; clients that can recover the custody address verify
  it against the Hypersnap registry FID→custody binding.
- Core (encrypted): signers (delegated, scoped, expiring,
  revocable — a signer is a key, not a grant), consents
  (app, item_id, action, until, revoked, granted_by, granted_at,
  optional UCAN proof), bundle-admin key.
- Extensions: items `{id, app, type, version, label, payload}`,
  label inside ciphertext. Consents reference item_id, never label.
  Unknown extensions are preserved encrypted on import/export and
  carried into the next Hyperpass export untouched.
- Custody seed is a sealed extension (`hyperpass/custody-seed`,
  export_policy `sealed-only`), never plaintext export by default.
  App-specific keys are extensions, not core.

## Wire envelope

Suite `pako1-aesgcm-pbkdf2`. Random bundle key wrapped per unlock
(passkey PRF, backup password, recovery code): HKDF-SHA256
`pako1-kek` over PRF output or PBKDF2-SHA256 600k; raw PRF/PBKDF2
output is never an AEAD key directly. Core key HKDF `pako1-core`;
per-item keys wrapped under HKDF `pako1-item-wrap`. AES-GCM,
random nonce per seal, AAD is JCS (RFC 8785 subset: sorted keys,
NFC, integer timestamps, no floats in signed structs) binding
bundle/item/app/type/version/owner/updated_at. Plaintext frame
`uint32_be(len) || utf8_json || zero_pad` to 1K/4K/16K buckets.
Base64url no padding. IDs `bnd_/sgn_/con_/itm_/ulk_` + 128-bit
base32. Limits: bundle 10 MB, item 1 MB, label 128 chars.
Errors: `bad_version`, `bad_proof`, `bad_kdf`, `decrypt_failed`,
`expired`, `revoked`, `unknown_extension`, `too_large`, `conflict`.

Manifest: SHA-256 of core/item ciphertext (empty hash for
tombstones), signed Ed25519 by the bundle-admin key (private half
inside core ciphertext). Manifest mutations only by owner proof
key or bundle-admin; delegated signers cannot un-revoke themselves
or expand scope. Merge: same bundle id, newer item `updated_at`
wins, tombstone beats active when newer, unknown items merge by id.

## Hyperpass surface

Settings → Backup → App-key bundle (Pako): passkey step-up seals
`hyperpass-pako-fid-<fid>.pako.json`; optional bundle password is a
second unlock. Import through the existing encrypted-backup file
picker (passkey, or bundle password / recovery code entered above
the picker). Recovery rotation (`Pako.rotate`) makes a new bundle
key + admin key and revokes signers; FID unchanged.

App item release is consent-gated in the library
(`Pako.releaseItem`): an app gets only its own item, only with a
live consent. Scoped signer delegation, UCAN issue/verify,
revoke/renew, audit receipts, and external-wallet EIP-712 grants
live in `consent.js`; see `docs/scoped-consents.md`.

## Not solved here

Multi-device sync transport (dumb ciphertext relay + merge/revoke
processing rules), registry/signed app claims, XChaCha/Argon2
suite (reserved).
