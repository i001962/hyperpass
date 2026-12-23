# Private encrypted FID directory

Goal: synced-passkey mobile chooser lists every migrated FID; any
migrated account's bundle is reachable by credential ID; Final
Whistle and pairing approver use the same account select.

## Design

- Random 256-bit directory key + random directory ID.
- Key/ID wrapped inside each migrated account's encrypted backup
  plaintext, so passkey PRF, recovery-code, and backup-password
  seals each carry it after that seal next unlocks (gradual).
- Relay object `/api/directory/<random-id>`: AES-256-GCM ciphertext
  (HKDF domain `hyperpass-fid-directory-v1`, AAD directory ID),
  monotonic version, Ed25519 write key derived from directory key.
  First write is TOFU for that random ID; later writes must match
  write pubkey and increase version.
- Entries minimized: FID, custody address, credential ID, recency.
  No names/pfp/site/X in ciphertext; profiles are public node reads.
- Relay metadata: random ID, ciphertext size, timing, write pubkey,
  version. It cannot read FIDs or link entries from ciphertext.
  Bundle relay already links credential ID to custody/FID metadata;
  directory does not worsen content privacy, but timing correlation
  across bundle+directory writes is possible for the relay operator.
- Local cache: entries plaintext in auth-origin localStorage (same
  exposure as existing hp-accounts); directory key only vault-sealed
  (non-extractable ECDH vault key) for same-browser join, never raw.
- Chooser merges local accounts, app-remembered identities, wallet
  rows, directory cache. "Show all my IDs" runs discoverable
  passkey assertion (any synced passkey), fetches that bundle,
  syncs directory, returns to account select before app consent.
  Pairing approver Switch uses same chooser; approval still names
  the selected account before approve.

## Migration

1. Unlock account A (passkey/recovery/password): creates/adopts
   directory, reseals that seal with pointer, publishes merged
   known accounts.
2. Unlock account B on same browser: vault-sealed join key wraps
   pointer into B; B now reveals directory alone on mobile.
3. Mobile new browser: Show all my IDs -> any migrated synced
   passkey -> directory rows -> tap target -> its passkey/bundle.
4. Accounts never co-unlocked with a migrated account stay absent:
   separate passkeys share no secret, inventing linkage would need
   a common identifier and break privacy. Recovery/password unlock
   on a joined browser joins the same way.

## Risks / tradeoffs

- Directory key compromise reveals account linkage (not custody).
  Rotation requires rewrap in every bundle; not in this slice.
- Relay can withhold/rollback to an older signed version; monotonic
  version + local cache limit, no transparency log.
- TOFU write-key squatting needs guessing 144-bit random ID.
- Credential IDs in entries let a directory-key holder fetch bundle
  ciphertexts; PRF/recovery still required to open them.
- Deleted/renamed accounts remain until a future tombstone/edit UI;
  entries cap 32, recency ordered.
- FW/native app still needs SDK select_account prompt to get this
  chooser; silent reconnect intentionally does not switch accounts.
