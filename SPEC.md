# Hypersnap Auth for Player Cards — prototype spec

2026-12-14. Separate from the published `jb/` arcade, which does not
change. Goal: a Player Card app where a new customer gets a
Hypersnap-native FID and can sign actions from inside an X post,
passkey-first, with existing-FID and QR paths beside it.

## Key custody model

Three keys, three homes:

- Passkey private key: authenticator only (iCloud Keychain, Google
  Password Manager, Windows Hello, hardware key). Never exported,
  cannot sign Hypersnap messages.
- Custody (secp256k1) + signer (Ed25519): generated in the signer
  origin popup, encrypted into a bundle, plaintext only in popup
  memory during a session.
- Wrapping key: HKDF over the WebAuthn PRF output. The relay stores
  ciphertext keyed by credential ID + FID. A second copy is sealed
  under a recovery code shown once at signup.

Native custody has no rotation in this release, so recovery code or
second passkey is mandatory at signup, not a settings page later.
PRF support varies by provider; detect at registration, degrade
loudly to recovery-only or password-derived sealing, never silently.

## Flows

New customer (passkey-first):
1. Card opens signer origin popup (X sandbox allows popups to escape;
   mobile opens the player as a web popup, same flow full-page).
2. Create passkey, get PRF output.
3. Generate custody + signer, mine 22-bit hashcash in a worker,
   sign NativeOnboard (EIP-712, HypersnapNativeOnboard v1, chain 10),
   relay submits to shard 0, poll for assigned FID.
4. Custody signs gasless KEY_ADD for the signer, relay submits,
   confirm signer active.
5. Seal bundle under PRF key + recovery code, upload ciphertext to
   relay, wipe plaintext, return session info to card via postMessage.

Returning: passkey assertion, fetch ciphertext, PRF decrypt in popup,
session signer in memory with timeout, custody re-prompts per use.

Existing FID: custody wallet signs KEY_ADD for a fresh app signer
generated in the popup. No bundle for custody; signer sealed as above.
QR fallback: card shows challenge QR, phone signs, relay session
returns to card. Covers popup-blocked and custody-on-phone cases.

Actions: card proposes typed intents via postMessage; signer origin
renders capability prompt (allow once / session with caps / deny),
signs, relay forwards the signed message verbatim to gRPC
SubmitMessage. Relay is trusted for liveness, not authenticity.

## Constraints

- X gives the card no identity. No handle, no viewer token.
- Card page is public static HTML: no keys, no secrets, ever.
- Storage in the card is partitioned; treat as cache.
- Signer origin is the crown jewel: pinned code, no third-party
  scripts, strict CSP, published hash. Compromise at unlock time
  means key theft.
- Rate limits: KEY_ADD 1/min/FID, ~1,008 msgs/hour/FID.
- Player Cards are undocumented; QR fallback is insurance against
  sandbox tightening.

## Phases

Phase 1 (built, this folder): card + signer popup, passkey create /
unlock with PRF, key generation, bundle seal/open, recovery code,
signer-signed test action with prompt. Localhost only, no relay, no
registration. Crypto cross-checked against Node (keccak, secp256k1
address, Ed25519 deterministic signatures, AES-GCM bundle).

Phase 2: relay service (ciphertext store, hashcash + NativeOnboard +
KEY_ADD submission, write forwarding, QR sessions), signer origin on
its own domain, card published as its own Player Card folder.
Success test: post the card, connect from inside the post, land one
signed cast that reads back with the new FID.

Phase 3: capability prompts per action class, session caps,
revocation page, second-passkey enrollment, existing-FID flow.

Graduation: protocol-level WebAuthn custody (passkey is the custody
key, no bundle). Bundle becomes the migration path.
