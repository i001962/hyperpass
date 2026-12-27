# Scoped consents and signer delegation

Generic layer: no partner names, namespaces, or endpoints in core.
Apps own app/item namespaces, scope strings, and item meaning.
Library: `consent.js` (browser + Node, WebCrypto, no dependencies).
Vectors: `tests/consent.test.mjs`.

## Model

BYO user and keys: the user brings an identity (passkey bundle or
external custody wallet); apps bring a namespace and ask for the
narrowest thing that works, in this order:

1. **Scoped signer delegation (default).** A fresh Ed25519 signer,
   scoped capabilities, an expiry, a consent record, a UCAN proof,
   and a hash-chained audit receipt. Revocable and renewable.
   The full-strength item never moves.
2. **Anchor grant.** The app holds a delegate key; the sealed
   main item signs one pointer record to the delegate name,
   validity = granted expiry. No seed moves either way.
   Contract: `docs/anchor-grant.md`.
3. **Item release (advanced/export).** A permanent copy of sealed
   item bytes. Consent copy says so plainly: permanent copy, not a
   temporary permission, cannot be taken back or expired. Request
   expiry bounds the handoff, never the released bytes.
4. **Seal.** App supplies opaque bytes; Hyperpass stores them
   sealed under the app namespace after consent.

## Records (Pako core)

- Signer: `{id sgn_, kind ed25519, app, public_key, did, scope[],
  resource, created, expires, revoked}`. A signer is a key, not a
  grant; the seed is never stored in core.
- Consent: `{id con_, app, item_id, action, scopes[], signer_id,
  resource, ucan, granted_by, granted_at, until, revoked}`.
  Consents reference item_id, never labels.
- Receipt: `{id rcp_, kind grant|renew|revoke|release, app,
  signer_id, consent_id, scopes, until, at, prev_hash, hash}`.
  Hash is SHA-256 over JCS of the receipt without `hash`;
  `verifyReceipts` walks the chain. Receipts are audit, not
  authorization: verifiers check signer + consent + UCAN live.
- Resource URI: `hyperpass://fid/<fid>/app/<app>/item/<item>`.
  Account id (CAIP-10 shaped, unregistered namespace):
  `hsnap:mainnet:<fid>`.

## UCAN proof

UCAN 0.10 JWT, `alg EdDSA`, issuer and audience are `did:key`
Ed25519 identities (multicodec `0xed01`, base58btc). Capabilities
are `{with: resourceUri, can: scope}`; `exp` is the delegation
expiry. `verifyUcan` checks header, expiry/nbf, audience,
signature, and the exact capability. `verifyDelegation` also
checks the core signer record is known, unrevoked, unexpired,
and scoped: a live UCAN alone never overrides a revocation.

Passkey-bundle delegations are issued by the bundle-admin key
(private half inside core ciphertext, opened only after WebAuthn
PRF step-up). External-wallet delegations are authorized by an
EIP-712 custody signature (below); their UCAN is issued by the
signer itself and carries the EIP-712 proof in facts, so the
authority root a verifier must check is that custody signature,
not the UCAN issuer.

## Pairing grant flow (web SDK)

`Hyperpass.delegateAppKey({app, item, scopes, until, requestId,
publicKey, expires, purpose})` opens the consent overlay:
account picker, passkey unlock, open app keys, plain scope +
expiry consent, explicit Approve. Hyperpass creates the signer,
records consent + UCAN + receipt, seals the seed as the app item,
and releases one delegate grant document `{v, kind, fid, app,
item, signerId, signerDid, signerPub, scopes, until, resource,
ucan, seed, proof}` sealed to the recipient P-256 key (same
ECDH/HKDF/AES-GCM envelope as item release, check code binds the
request). Native apps use the same records via the handoff relay
`delegate` kind. Consumption contract (open, verify, signed
actions, renew/revoke): `docs/delegate-grant.md`.

The consent sheet lets the user uncheck scopes and pick the
duration (default 7 days; 1/7/30 or shorter as requested,
never later than asked and never over 30 days); the sealed payload and result meta carry the granted
scopes/until. Settings → Permissions → Review scoped app access
lists delegations grouped by app/device with plain scope
words, Active/Ends soon/Expired/Revoked state, pointer expiry,
Renew 7/30 more days (extend-only, still within 30 days of
approval), Active/Ends soon/Expired/Revoke queued/Revoked,
and online two-tap Revoke. Offline anchor revoke says
Connect to revoke now, queues intent in core, and executes
on reconnect after fetching the current pointer at
current + 1; no guessed sequence jumps.
Open verifier + contributor aggregation: `docs/verifier.md`. Revoke marks
signer + consents revoked and appends a receipt; renew re-issues
the UCAN with a later `exp` and appends a receipt. Neither
recalls bytes already released.

## BYO external-wallet custody (EIP-712)

The external wallet is custody; Hyperpass never holds it and
never asks for a generic signature. It signs one typed struct,
`ConsentGrant`, domain `{name: "Hyperpass Consent", version:
"1", chainId: 1}` (chainId is wallet compatibility only; no
transaction is sent and no chain is locked in). Fields: `fid`,
`custody`, `app`, `item`, `signerDid`, `scopes` (comma-joined),
`resource`, `nonce`, `deadline`, `until`.

`Consent.recordExternalGrant` verifies, in order: domain and
primary type, deadline in the future, until in the future, nonce
unused for that custody (replay registry in core consents),
recovered signer equals `custody` (secp256k1 ecrecover over the
EIP-712 digest), scopes present. It then records signer +
consent (`granted_by: "external-wallet"`, signature stored) +
receipt, and optionally issues the UCAN described above.
Renewal is a fresh wallet signature with a fresh nonce and a
later until. Revoke is the core record; if the signer was also
registered at the network layer, revoke there too (KEY_REMOVE
typed data, wallet-signed) so both layers stop honoring it.

Approve-panel wallet sign is wired for delegate grants:
"Approve with my wallet instead" discovers injected EIP-6963
wallets, account is picked before any signing prompt, custody
must resolve to an FID, and the wallet signs exactly one
ConsentGrant. The signed proof travels in the sealed payload
with the signer seed + UCAN; result meta carries granted
scopes/until and displayName. WalletConnect inside the approve
panel is not wired (injected only); real WalletConnect pairing
remains unproven. Wallet-only grants have no bundle record, so
early revoke is a verifier-side check, not a Settings flip;
expiry is enforced by the verifier and copy says so.

## Delegated-key proof binding

A standalone Ed25519 delegated key can be bound to an Ethereum
EOA custody without Hyperpass holding either key. Custody signs
an EIP-712 `DelegatedKeyAttestation` (same domain as above):
`fid`, `custody`, `app`, `delegatedDid` (did:key),
`delegatedKey` (base64url public key, must match the did),
`subjectId`, `scopes`, `resource`, `nonce`, `deadline`, `until`,
`supersedes`. `subjectId` is opaque to core: the app interprets
what identifier the delegated key names; Hyperpass only binds
the string into the signed struct so it cannot be swapped.

`buildDelegatedKeyProof` emits a JSON proof document
`{v:1, kind:"hyperpass-delegated-key-proof", delegated:{did,
public_key, subject_id}, custody, fid, app, scopes, resource,
until, supersedes, attestation:{typed_data, signature}, ucan}`.
The UCAN capability grant is issued by the delegated key with
the EIP-712 proof in facts; authority root is the custody
attestation, as above. `verifyDelegatedKeyProof` checks domain,
deadline, expiry, did/key/subject/custody/resource/scope match
between proof and attestation, recovered custody signature, and
UCAN capability; with core supplied it also refuses revoked or
rotated-away keys. `recordDelegatedKeyProof` verifies, enforces
nonce replay registry, records signer + consent + receipt, and
on `supersedes` revokes the old signer and its consents in the
same step (receipt kind `rotate`). Revocation is the core
record plus any network-layer registration removal; an offline
proof alone cannot prove non-revocation, so verifiers that care
check core or the network layer live.

## Standards map

| Standard | Use here | Not adopted |
|---|---|---|
| WebAuthn + PRF | Passkey unlock/step-up; PRF output wraps bundle key via HKDF, never a raw AEAD key | Passkey as signer for app actions |
| UCAN 0.10 | Portable capability proof for delegations | UCAN as sole authority (core revocation wins) |
| did:key | Issuer/audience/signer identities, Ed25519 | did:web / registry resolution |
| JCS (RFC 8785 subset) | Signed structs, receipt hashes, AAD | Floats in signed structs |
| Pako v0.1 | Sealed bundle: core signers/consents/receipts, app items | Sync transport (unspecified) |
| EIP-712 | External-wallet ConsentGrant + consent receipt typed data | Generic/personal signing |
| EIP-4361 (adapted) | Sign-in message naming domain, fid, custody, nonce, expiry | Ethereum address as identity |
| CAIP-2/10 | Account id shape `hsnap:mainnet:<fid>` | Registered namespace claim |
| WalletConnect v2 | Pairing URI parse/build for QR/code handoff; typed-data-only wallet requests | Relay/session as trust root |
| ERC-4337 / ERC-7579 concepts | Session-key shape: scoped, expiring, revocable signer under a stronger root key | Account abstraction, bundlers, on-chain modules |
| Ed25519 | Signers, UCAN, bundle-admin | — |

## Not solved here

Approve-panel external-wallet
sign step, multi-device sync of consent/receipt state (merge
rules exist for items; core comes from the newer manifest),
scope registry/signed app claims, and network-layer absolute
expiry for registered signers (sliding TTL today).
