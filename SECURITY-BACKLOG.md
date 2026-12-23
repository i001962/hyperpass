# Hyperpass security backlog

From Dec 16, 2026 review discussion. Ordered by risk reduction per effort.

## Now
1. DONE v1510 Dec 16, hardened v2026.12.21-1415: Signer iframe vault. Current storage: app signer private key is a non-extractable CryptoKey in Hyperpass-origin IndexedDB; app-origin localStorage holds public metadata plus a sealed leaf v3 signer reference, never a raw seed. App sends sign requests via postMessage, receives results only. Deletes app-XSS key exfiltration; XSS becomes temporary misuse while page is open, bounded by scope.
DONE v1100 Dec 17: 2. Context binding in the vault: sign only for the granted app origin and scopes, validate message shape per scope.
DONE v1400 Dec 17: 3. Shorter default app-signer TTL once silent signing no longer needs long-lived keys in app storage.
DONE v1100 Dec 17: 4. SRI hashes for the SDK script tag, published per release, documented for app devs and in the agent prompt.
DONE v1100 Dec 17: 5. Bundle generation stamp on export; recovery rotation forces fresh export. (v1/v2 mismatch lesson, Dec 16.)

## Next
DONE v2026.12.20-0905: 6. Non-extractable WebCrypto vault key: ECDH private key is a non-extractable CryptoKey in IndexedDB (exportKey rejects); legacy extractable JWK in localStorage re-imports non-extractable on first use (same keypair, sealed leaves keep opening) and the JWK is deleted. No IndexedDB = memory-only key, silent signing fails closed to consent. Same release: sealed signer leaves bind app+origin in AES-GCM AAD (vault:v2), origin proven by host SDK postMessage hello (event.origin), unknown origin rejects instead of bypassing; legacy leaves open only for their named origin and re-seal v2 on next connect. Passphrase floor raised: PBKDF2-HMAC-SHA256 210k -> 600k, minimum 12 -> 16 chars for new passphrases; KDF params versioned in bundle (passphraseKdf), legacy bundles unlock at 210k and re-seal at 600k on unlock.
DONE Dec 18: 7. SDK verifies signer page SHA-256 against hash pinned in SDK release before opening popup/iframe/account. SRI pins SDK, SDK pins signer page. Self-hosters set configure({authHash}). Signed manifest/transparency log remains item 11.
DONE v1100 Dec 17: 8. Rate and anomaly limits in the signer vault; cut off signature spam from a hijacked page.
DONE v1400 Dec 17: 9. Least-privilege device signer scopes; today device signers are broad.
DONE v1100 Dec 17: 10. Signer metadata labels (app, device, browser) so Settings revocation is legible.

## Later, parked
11. Reproducible builds, signed release manifest, transparency log. Manifest verification built Dec 18, off by default on dev channel: SDK configure({manifestKey}) enforces Ed25519-signed /.well-known/hyperpass-manifest.json, scripts/make-manifest.mjs signs with HYPERPASS_RELEASE_KEY held offline. Turn on at first public release. Transparency log still open.
12. Relay federation: auth relay / relay host naming, signed host roster, gossip hash-checking of served signer code, byte-identical signer code across hosts, differentiation on service only.
13. Host economics: apps pay hosts per connect/submit in SNAP, users never pay; hosts likely Hypersnap validators. Free/self-host path always exists.
14. Cross-domain bundle handoff (QR/popup sealed transfer) and related-origin passkey lane for cooperating hosts.
15. Existing-FID delegation flow.
16. External security review before promoting to production users.

## Standing facts
- Custody key never leaves signer origin; app signer authority is scoped and expiring, cannot mint/revoke signers or move custody. The app holds only a sealed signer-reference leaf, not signer key material.
- Ability to invoke a signer through the vault is permission within scope until expiry or revocation. No second check exists today.
- SRI pins SDK code in the app page; SDK pins signer page hash (item 7 done). Items 11, 12 close release signing and federation gossip.

## Added from external audit, Dec 16 2026
17. Bundle redundancy: encrypted bundle copies beyond one relay (user devices, second relay, content-addressed storage). Relay loss plus no export currently locks out passkey-sealed bundle.
DONE v1320 Dec 17: 18. PoW on low-end mobile: benchmark 22-bit hashcash in in-app browsers, move mining to a worker with progress, consider difficulty UX if phones stall.
19. Node read resilience: caching, backoff, multi-node fallback if public REST nodes rate-limit or close CORS.
20. Popup/storage-partitioning fallback paths for sandboxed embeds where popups or postMessage fail.
DONE v1100 Dec 17, superseded storage format v2026.12.21-1415: 21. Sealed-leaf vault for silent signing under storage partitioning. Historical v2 leaves encrypted the scoped app signer seed to the vault keypair; current v3 leaves carry only a signer reference, and the signer private key is a non-extractable CryptoKey in Hyperpass-origin IndexedDB. App stores sealed reference ciphertext plus public metadata only; vault iframe resolves the reference and signs. Removes popup flash on a sandboxed-embed post (v1520 fallback) without returning seed to app storage. Embed post lands with v1520 but double-posted; double-post root causes: legacy device-signer path v1000 and pendingCast leak fixed v1310. Silent posting confirmed working by Kevin Dec 17 after v1350 sealed-path gate fixes; double post gone.
22. Pairing-signer request abuse controls: rate limit per IP and per pubkey, pending cap. Patch DONE Dec 18 Dec 18 (10/5min per hashed IP, 3/5min per pubkey, 429 + retryAfterSeconds, unit tests in cloudflare/test/ratelimit.test.mjs), deployed, live 429 verified. Requester proof-of-possession signature still open; making it required would break already-shipped requesting apps, so it needs a versioned rollout.
23. Pfp proxy exit (Dec 18): GET /api/pfp?fid= on the Hyperpass Worker is a temporary bridge, not identity. Added only because sandboxed extension frames cannot load pfp images (data-only CSP, fetch limited to declared origins, pfp hosts send no CORS). Hyperpass stays id, authenticate, authorize. Exit condition: delete the endpoint when either the Hypersnap node serves a pfp image proxy beside its REST API, or the host platform proxies declared-origin images for extensions generically. Until then: no new non-identity endpoints without the same justification (blocked embed, generic, small), and split to its own Worker/subdomain before external apps depend on it or image traffic shows in metrics, so proxy abuse surface and bandwidth stay off the signer origin.
24. Legacy bridge pair tear-out (Dec 18, Kevin): auth.html dual-accepts hyperpass:review/result (preferred) and legacy croptop:review/result, reply mirrors pair sent, live v2026.12.18-2039. Remove the croptop:review/result legacy pair from auth.html once upstream Croptop template supports provider-declared bridgeReviewType/bridgeResultType in the extension package AND the extension declares hyperpass:*; then regen authHash pin, manifest, SRI and redeploy. Do not remove before both conditions hold or stock-template bridge breaks.

25. DONE v2026.12.20-0919: Bundle plaintext lifetime. Custody key + root entropy zeroed on lock/switch/pagehide and after a 5-minute TTL from unlock; custody actions re-confirm with passkey. Plaintext bundle buffers and PRF output zeroed after seal/parse; seed-phrase export auto-clears after 2 minutes. Custody plaintext never in web storage (harness-checked). Signer-seed plaintext remainder closed v2026.12.21-1415 (item 29).
26. DONE v2026.12.20-0919: Recovery verification UX. Fresh recovery code gets a type-it-back check; Settings, Custody and recovery, gets Check your recovery works (code or passphrase). Opens the sealed bundle in place, compares custody address, zeroes plaintext, stamps recoveryVerifiedAt/gen in the bundle record, completed state shows as a status line. New code generation clears the stamp. Also navigator.storage.persist() requested after account connect, denial silent.
27. DECIDED Dec 20, 2026: Passphrase KDF stays PBKDF2-HMAC-SHA256 600k, 16+ chars; Argon2id deferred. Numbers and revisit triggers in docs/passphrase-kdf-decision.md. KDF params versioned, legacy bundles keep unlocking either way.
28. DONE v2026.12.20-0919: Chooser panel state-driven redesign. Sign-in intent: Continue as <name> primary account row (avatar/initials, FID small), other accounts selectable rows, Pick existing passkey / Recover account / Create a new ID / other-device as quiet rows, Create never primary. Create intent leads with Create, one existing-account line. Names/avatars from profile reads cached in hp-profiles, fallback initials. Duplicate signed-in lines removed.

29. DONE v2026.12.21-1415: Signer storage hardening. Device/app signer
private keys are non-extractable Ed25519 CryptoKeys in IndexedDB with
pub/scopes/expiry metadata; plaintext localStorage seeds and the
session-cache seed are imported once and deleted, sealed signer leaves
v3 carry a signer reference only (legacy v2 leaves migrate on open and
re-seal v3), composer incrementor JWK migrates the same way, and
revoke deletes local signer records. Unsupported/missing IndexedDB
fails closed to memory-only + reissue on consent, never plaintext.
CSP script-src drops 'unsafe-inline' for build-computed SHA-256 hashes
of inline scripts; style attributes remain style-src-attr
'unsafe-inline'; frame-ancestors https: http: is deliberate for SDK modal embeds.
Pairing custody transfer deleted Dec 21: unified receiver-first
device pass uses /api/pairing-signer/, ephemeral ECDH SAS typed match,
sender-chosen scopes/duration, custody KEY_ADD only. Relay stores
public keys and decision metadata, never custody/entropy/sealed
account payload. Old pair-request/pair-seal/pair endpoints removed.

30. DONE v2026.12.21-2335, narrow WebAuthn Signal API slice:
`signalCurrentUserDetails` only. Passkey creation stores the generated
opaque user handle locally by credential ID; assertions capture
`response.userHandle` for older credentials. After FID/profile are
known, Hyperpass feature-detects the API and fire-and-forgets a
profile/FID picker-label hint with a 1.5s timeout; failures never
block sign-in or profile save, and no UI promises the provider acted
(providers may ignore hints). The handle map is browser-local only:
not in the encrypted backup, backup file, or relay upload. New
passkeys no longer use the `hyperpass-new-account` placeholder.
Removal signals remain parked. Do not call the all-accepted-credentials
hint until Hyperpass has a complete, trustworthy credential inventory
for the user handle; an incomplete list can hide/delete valid
passkeys, and iOS cross-account deletion behavior must be disproven
with throwaway multi-account tests. Do not call the unknown-credential
hint except for a credential definitively proven unknown (never on
relay 404, missing PRF, wrong account, or transient failure).
