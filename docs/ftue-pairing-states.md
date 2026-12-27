# FTUE setup states and result metadata

Generic setup/pairing states for app-item creation, release,
seal, and scoped delegation. No partner names, copy, or routes
in core: apps own namespace, item meaning, theme/template
layer, and everything after approval (their site, posts, setup).
Hyperpass owns account discovery, profile-first identity,
passkey proof, backup, consent, sealing, and the result
contract.

## One-call setup: `Hyperpass.setupAppKey`

Account, then the app item, then approve, in one sheet with a
visible stepper (Account → item label → Approve):

```js
const result = await Hyperpass.setupAppKey({
  app: "example-app", item: "thing", label: "Thing",
  purpose: "Set up your thing",
  requestId, publicKey, expires,
  // mode: "release" (default, permanent copy) or
  //       "delegate" + scopes + until (scoped, revocable)
  // payload: optional base64url opaque bytes to seal when
  //          creating; absent, Hyperpass creates random bytes
  // displayName: optional typed-name prefill, never branding
});
// -> { publicKey, ciphertext, meta }
```

| State | Sheet | Next tap |
|---|---|---|
| No Hypersnap ID on device | Profile first: display name + picture (initials or link), stepper on Account; "I already have an ID" unlock stays one tap away | Create my Hypersnap ID → passkey → register → save profile → backup (recovery code + file, skippable with reminder) → back in sheet |
| ID known, locked | Selected account row only, tap Unlock; check code prominent when present; other accounts and Create a new ID collapsed under Wrong account? (never on anchor-renew) | Passkey unlock (account select before prompt) |
| Pending account (keys, no FID) | Register step in sheet | Register → profile → backup → back in sheet |
| Unlocked, app keys closed | "Open my app keys" | Passkey PRF step-up opens sealed envelope; no-PRF providers set/use an app-key password instead, never a dead end |
| ID, no matching item | "Account ready. No <label> yet"; create+seal is primary, copy/paste/import collapsed under "Use an existing item instead" | Create and seal my <label> → Approve |
| Item exists | Matching items listed, choose one; consequence copy plain (permanent copy vs scoped) | Approve — release app key / allow scoped access |
| Delegate mode | Scope checkboxes in plain words + duration choice (default 7; 1/7/30 or shorter as requested, max 30 days), "does not get your full key", "not a permanent copy", revoke/renew in Settings → Connected apps & devices named; no full item needed or moved | Approve — allow scoped access |
| Done / removed / removal-queued / renewed / cancelled / expired | Plain outcome naming account + app; existing-grant Remove/Renew sends its status + effective expiry to the app, never a later cancel; nothing released on cancel/expire | Return to app |

`releaseAppKey` / `sealAppKey` / `delegateAppKey` remain the
single-step doors for apps that already know the state.

## Profile-first and passkey proof binding

- New IDs choose display name and picture before the passkey;
  app/site branding is never a default name or picture, and a
  typed-name prefill is the only app-supplied profile input.
- Account selection happens before any passkey prompt; the
  consent names the account (name + FID), app/item, purpose,
  scopes or permanent-copy consequence, and expiry.
- The 6-digit check code binds recipient key + requestId; the
  requesting app shows the same code. Mismatch = cancel.
- Passkey unlock proves the account; PRF step-up opens the
  sealed envelope. Consent, UCAN (delegations), and a
  hash-chained audit receipt are recorded in core before release.
- External-wallet custody signs EIP-712 typed grants only
  (see `docs/scoped-consents.md`); replay, deadline, expiry, and
  revocation are enforced at record/verify time.

## Result metadata contract

Setup, release, seal, and delegate results carry plaintext
`meta` beside the sealed body so the requesting app can finish
its own setup (theme/template defaults are the app layer,
never core):

```json
{
  "publicKey": "<ephemeral P-256, base64url>",
  "ciphertext": "<nonce || AES-GCM sealed payload, base64url>",
  "meta": {
    "v": 1,
    "fid": "4294967472",
    "displayName": "…", "name": "…",
    "profile": { "display": "…", "displayName": "…",
                 "name": "…", "pfp": "…", "url": "…" },
    "app": "example-app", "item": "thing", "label": "Thing",
    "setup": { "mode": "release", "createdAccount": true,
               "createdItem": true, "existingItem": false },
    "itemId": "itm_…",
    "signerId": "sgn_…", "signerDid": "did:key:z…",
    "scopes": ["thing/read"], "until": 1798156800,
    "proof": { "consentId": "con_…", "receiptHash": "…" }
  }
}
```

`setup` appears on setup results only; signer/scope/until
fields appear on delegate
results. `displayName`/`name` (and `profile.display`) carry
the user's own display name on every path — cold creation,
existing account, item-exists approve, delegate, and release —
resolved from the just-chosen profile, the local profile
cache/choice, or the wallet identity, never from app branding
or an unconfirmed prefill for an existing account, so an app
naming its setup from meta needs no local rename fallback.
The sealed payload itself is unchanged: item bytes
for release, `{seed, ucan, signerId, signerDid, scopes, until}`
JSON for delegate. Meta is routing and setup data, not
authorization: apps verify the sealed payload, UCAN, and proof
binding for anything security-critical.

## Blockers / next slices

- Native relay pairing (`setup`/`delegate`/`release` kinds on
  `/api/app-key-handoff/request`) reuses these states and the
  same result contract; poll result is single-read. Seal and
  setup payloads stay off the relay (plaintext transit).
- Approve-panel external-wallet sign step (injected /
  WalletConnect provider, account picker before signing) is not
  wired; EIP-712 grant verification/record is shipped.
