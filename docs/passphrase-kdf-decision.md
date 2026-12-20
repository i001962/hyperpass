# Passphrase KDF decision: PBKDF2 stays, Argon2id deferred

Dec 20, 2026, 10:06 PT. Kevin decided: keep PBKDF2-HMAC-SHA256
at 600,000 iterations, ship as-is, NO Argon2id WASM. Minimum
16 characters for new passphrases.
Revisit at the external security review, or sooner if a WASM
module is vendored for another reason. The numbers below are why it is not urgent. Zero-WASM covers
shipped with the decision: common-passphrase denylist +
4-random-words quality gate at creation, domain-separated KDF
salt (origin/purpose/version + per-seal 128-bit salt), and a
versioned v3 KDF header (kdf, iter, salt, domain) in the bundle
record. Legacy bundles unlock at legacy derivation and re-seal
current on unlock.

## What we have

- PBKDF2-HMAC-SHA256, 600k iterations (OWASP floor for SHA-256),
  WebCrypto native, zero added bytes, no CSP change.
- Measured unlock cost: ~94 ms at 600k on this machine (Node,
  Dec 20, 2026); expect roughly 100-400 ms on phones.
- KDF parameters are versioned in the bundle record
  (`passphraseKdf`), legacy 210k bundles unlock at their params
  and re-seal at the current floor. The same mechanism carries a
  future Argon2id seal: add `kdf: "argon2id"` plus params, keep
  the PBKDF2 path for old bundles. No bundle format break.
- Recovery codes are separate: 128-bit random, PBKDF2 210k is
  fine there at any iteration count; they are not
  dictionary-attackable.

## What Argon2id would cost

- No WebCrypto support. Ships as WASM: a minimal Argon2id module
  is roughly 40-100 KB before gzip, plus JS glue, on the signer
  origin's critical path or lazy-loaded on the passphrase path.
- CSP: current `script-src 'self' 'unsafe-inline' blob:` blocks
  WASM compilation. Argon2id needs `'wasm-unsafe-eval'` added,
  widening the signer page policy for one feature.
- Unlock latency at OWASP-ish parameters (m=19 MiB, t=2, p=1) to
  stronger (m=64 MiB, t=3): roughly 0.3-1 s, worse on low-end
  mobile, plus 19-64 MiB transient memory in a popup/modal frame.
- Bundle size: unchanged in practice, params add ~50 bytes.

## What Argon2id would buy

Attacker cost against a stolen passphrase-sealed bundle, order of
magnitude per high-end GPU:

- PBKDF2 600k SHA-256: a few thousand guesses/second.
- Argon2id 64 MiB, t=3: memory-bound, on the order of a hundred
  guesses/second.

That is roughly 10-30x attacker cost, equivalent to about 4-5
extra bits of passphrase entropy. For a random 16+ character
passphrase the difference is irrelevant; both are out of reach.
For a human-chosen phrase in the 40-60 bit range, Argon2id is a
real but modest margin, and passphrase quality dominates either
way. The 16-character floor bought more than the KDF swap would.

## Trigger to revisit

External security review says so, a WASM dependency lands for
another feature (then Argon2id rides along nearly free), or
passphrase unlock becomes a primary path rather than a fallback
behind passkey PRF. Until then: PBKDF2 600k, 16+ chars, versioned
params, legacy bundles keep unlocking.
