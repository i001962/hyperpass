# FTUE pairing states and result metadata

Generic pairing/approve states for app-key release, seal, and
scoped delegation. No partner names or endpoints in core: apps
own namespace, item meaning, theme/template layer, and what
setup they apply after approval. Hyperpass owns account
discovery, profile-first identity, passkey proof, consent,
sealing, and the result contract.

## States

| State | Approve surface | Next tap |
|---|---|---|
| No Hypersnap ID on device | "No Hypersnap ID remembered on this device yet", Create a Hypersnap ID link, Unlock stays available for a synced passkey | Create (profile name/picture first, then passkey, then register), return, Unlock |
| ID known, locked | Account rows first, tap account or Unlock with passkey; check code prominent when present | Passkey unlock (account select before prompt) |
| Unlocked, app keys closed | "Open my app keys" | Passkey PRF step-up opens sealed envelope; existing site vault item detection runs here |
| ID, no site vault item | First-seal: no matching item, site/vault does not auto-create it; guidance to create profile + site in Settings first, paste, create new, or import file | Create site, return, Seal existing vault item; or paste/create/import |
| ID + site, no sealed item | "Your existing vault item (k51…) can be copied into app/item; vault unchanged", primary Seal existing vault item | Seal, then Approve release (permanent copy copy) |
| Item exists | Matching items listed, choose one | Approve release |
| Delegate request | Scopes + expiry plain, "does not get your full key", revoke/renew named | Approve scoped access |
| Done / cancelled / expired | Plain outcome, nothing released on cancel/expire | Close, return to app |

Detection of the existing site vault item covers entropy,
site-seed, and legacy-custody derivations; when the account site
address is known, only a candidate deriving exactly that address
is offered. The sealed payload format is owned by the site
cousin/app layer; the generic panel copies opaque bytes.

## Profile-first and passkey proof binding

- New IDs choose display name and picture before consent
  finishes; app/site branding is never a default name or picture.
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

Release, seal, and delegate results carry plaintext `meta`
beside the sealed body so the requesting app can finish its own
setup (theme/template defaults are the app layer, never core):

```json
{
  "publicKey": "<ephemeral P-256, base64url>",
  "ciphertext": "<nonce || AES-GCM sealed payload, base64url>",
  "meta": {
    "v": 1,
    "fid": "4294967472",
    "profile": { "display": "…", "pfp": "…", "url": "…" },
    "site": "k51…",
    "app": "example-app", "item": "thing", "label": "Thing",
    "itemId": "itm_…",
    "signerId": "sgn_…", "signerDid": "did:key:z…",
    "scopes": ["thing/read"], "until": 1798156800,
    "proof": { "consentId": "con_…", "receiptHash": "…" }
  }
}
```

`profile` is null when not cached; `site` is the detected vault
site address or cached site name, else null; signer/scope/until
fields appear on delegate results. The sealed payload itself is
unchanged: item bytes for release, `{seed, ucan, signerId,
signerDid, scopes, until}` JSON for delegate. Meta is routing
and setup data, not authorization: apps verify the sealed
payload, UCAN, and proof binding for anything security-critical.

## Blockers / next slices

- Create-ID and create-site run on the account surface in a new
  tab today; in-panel creation (profile gate + register + site
  publish without leaving the approve sheet) is the next FTUE
  slice. The request stays open across the detour.
- Native handoff relay is release-only; a `delegate` kind there
  reuses these states and the same result contract.
- Approve-panel external-wallet sign step (injected /
  WalletConnect provider, account picker before signing) is not
  wired; EIP-712 grant verification/record is shipped.
- Site publish from the panel (starter render + record) exists
  in Settings/composer, not in the approve sheet.
