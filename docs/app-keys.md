# Portable application credentials

An account backup and an application bundle serve different purposes. Keep the files distinct and check the unlock method for each before you move. A scoped grant lets a destination act within bounds. A permanent release gives it an independent copy.

## Pako app-key bundle

Settings → Backup → App-key bundle (Pako) seals a portable
`.pako.json`: identity anchor (Hypersnap FID + custody proof),
signer/consent core, and app extension items other apps can add
under their own namespace. Passkey PRF opens it; an optional bundle
password is a second unlock. Unknown app items are preserved
encrypted through import/export; an app only ever gets its own
item, after consent. Library `pako.js`, spec `docs/pako.md`,
vectors `tests/pako.test.mjs`. Native handoff
(`docs/native-headless-api.md`) verified end to end 2026-12-26
with a desktop app: first-seal of an existing vault item,
passkey approve with check code, sealed release through the
relay, app used the item locally with no further approval.
Release is a permanent copy of the item bytes, not a scoped or
expiring grant; see the security boundary in that doc.
`Hyperpass.setupAppKey({app, item, label, purpose, requestId,
publicKey, expires})` is the FTUE sequence in one sheet:
account first (profile name/picture, passkey, register,
backup), then create+seal the opaque app item when none
exists, then approve release (or scoped delegation with
`mode: "delegate"` + scopes/until). Result meta carries fid,
profile, itemId, proof, and createdAccount/createdItem/
existingItem flags; the app owns item meaning and everything
after approval. States: `docs/ftue-pairing-states.md`. Native
apps get the same sequence over the relay pairing request
(`kind: "setup"` / `"delegate"` / `"release"`, poll result
meta + ciphertext, single-read): `docs/native-headless-api.md`.
Scoped delegate and anchor grants keep the main key sealed:
each device/contributor gets a replaceable scoped key with
expiry, renew, and revoke in Settings → Connected apps & devices. Hosts and
gateways verify grants, signed actions, anchor records, status,
and contributor aggregation with the open verifier contract in
`docs/verifier.md` (`docs/delegate-grant.md`,
`docs/anchor-grant.md`).
