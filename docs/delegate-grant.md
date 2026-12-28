# Delegate grant consumption contract

Generic: Hyperpass core knows no app, site, or publish semantics.
The app owns its namespace, item, scope strings (e.g. `publish`),
and what a signed action authorizes. Hyperpass issues one scoped
signer grant; the app consumes it with the API below.

Library: `consent.js` (browser + Node, WebCrypto, no dependencies),
also exposed on the web SDK as `Hyperpass.openDelegateResult`,
`Hyperpass.verifyDelegateGrant`, `Hyperpass.signDelegateAction`,
`Hyperpass.verifyDelegateAction`, `Hyperpass.delegateGrantStatus`,
`Hyperpass.verifyAnchorDelegate`, and contributor aggregation
(`docs/verifier.md`). Vectors: `tests/consent.test.mjs`.

## 1. Request

Web: `Hyperpass.delegateAppKey({app, item, scopes, until,
sourceLabel, requestId, publicKey, expires, purpose})`
(`sourceLabel` optional device/source name, display only), or
`setupAppKey` with
`mode:"delegate"`. Native: handoff relay `kind:"delegate"` or
`kind:"setup", mode:"delegate"` (`docs/native-headless-api.md`).
`publicKey` is the app's ephemeral P-256 recipient key (raw
uncompressed, base64url). The user may grant a subset of scopes
and a shorter duration than requested; read what was granted from
result meta / the grant, never from your request.

## 2. Result

`{publicKey, ciphertext, meta}`. Meta (routing data, relay-bound):
`fid`, `displayName`/`name`, `profile`, `app`, `item`, `itemId`,
`signerId`, `signerDid`, `signerPub`, `scopes`, `until`,
`resource`, `grantedBy` (`owner` | `external-wallet`),
`proof:{consentId, receiptHash}`.

Open the sealed body with your recipient private key:

```js
const grant = await Hyperpass.openDelegateResult(result,
  { privateKey, requestId });
```

Sealing is ephemeral P-256 ECDH, HKDF-SHA256
(salt `requestId`, info `hyperpass-release-app-key-v1`),
AES-256-GCM `nonce || ciphertext`, AAD `requestId`. A wrong key
or requestId fails AEAD (`bad_proof`).

## 3. Grant document

```json
{ "v": 1, "kind": "hyperpass-delegate-grant",
  "fid": "4294967472", "app": "example-app", "item": "publish-key",
  "signerId": "sgn_…", "signerDid": "did:key:z…",
  "signerPub": "<base64url 32-byte Ed25519 public key>",
  "scopes": ["publish"], "sourceLabel": "Laptop",
  "until": 1798156800,
  "resource": "hyperpass://fid/4294967472/app/example-app/item/publish-key",
  "ucan": "<UCAN 0.10 JWT, aud=signerDid, att=[{with:resource,can:scope}], exp=until>",
  "seed": "<base64url 32-byte Ed25519 seed, sealed payload only>",
  "proof": { "grantedBy": "owner",
             "consentId": "con_…", "receiptHash": "<sha256 hex>" } }
```

Store `seed` privately (it signs actions); everything else is
public. `signerPub` is the key whose signatures you honor, for
exactly `scopes` on `resource` until `until` (epoch seconds).

External-wallet grants: `proof.grantedBy` is `external-wallet`
and proof also carries `typedData` + `signature`, the custody
EIP-712 `ConsentGrant` naming fid/custody/app/item/signerDid/
scopes/resource/nonce/deadline/until. Owner (passkey bundle)
grants carry consent/receipt ids and a UCAN issued by the
bundle-admin key; their authority root is the sealed handoff to
your recipient key, not an offline custody signature. Do not
claim otherwise to verifiers.

## 4. Verify before honoring

```js
const live = await Hyperpass.verifyDelegateGrant(grant,
  { can: "publish", app: "example-app", item: "publish-key" });
// live.until / live.scopes are effective values; seed is stripped
```

Checks: grant shape, `signerPub` matches `signerDid`, app/item/
fid/resource binding, UCAN signature + audience + capability +
expiry. Errors are `ConsentError` with `.code`: `bad_grant`,
`bad_scope`, `bad_proof`, `expired`, `revoked`, `bad_ucan`.

## 5. Signed actions (publish)

The holder signs one canonical action per thing you honor;
`digest` is your hash of the content/request (CID, SHA-256 hex,
sequence intent — app-owned meaning):

```js
const signed = await Hyperpass.signDelegateAction(seedBytes,
  { can: "publish", resource: grant.resource, digest });
// {v, kind:"hyperpass-delegate-action", signerDid, can,
//  resource, digest, at, nonce, signature}
const replayGuard = await Hyperpass.createDelegateReplayGuard();
await Hyperpass.verifyDelegateAction(publicGrant, signed,
  { can: "publish", digest, replayGuard });
// freshness default 600s, hard cap 3600s
```

Verify requires the expected `digest` (no any-digest default),
checks strict digest/nonce shape, grant live at action time,
capability, resource, freshness, and the Ed25519 signature
under `signerPub`. Pass `replayGuard`, durable
`replayStore {has, add}`, or `seenActionKeys` Set; a second
use fails `replay`. The replay key binds signer + capability
+ resource + digest + nonce. For durable protection back the
store with the app database; the default guard is one process.
App sequence/content meaning remains app-owned.

## 6. Expiry, renew, revoke

- Expiry binds everywhere: UCAN `exp` = `until`; verify refuses
  after it. Default approval is 7 days, maximum 30 days from
  approval or renewal. There is no silent extension.
- Renew: user renews in Hyperpass Settings → Connected apps & devices (7/30 more days from the current
  end; never shortening), producing a fresh UCAN
  for the same `signerDid` with later `exp`. Deliver that UCAN to
  the app (re-request flow or your own channel) and verify with
  `verifyDelegateGrant(grant, {can, ucan: renewedUcan})`;
  effective `until`/`scopes` come from the renewed UCAN. A fresh
  delegate request (new signer) is always an alternative.
  Wallet grants renew only by fresh wallet signature.
- Revoke: online is default. Anchor revoke fetches current
  pointer and supersedes at current + 1 before core revoke.
  Offline anchor revoke queues intent in core and executes on
  reconnect after fetching current; UI says Connect to revoke
  now. Signer + consents are then marked revoked and a receipt
  is appended. An offline grant cannot prove non-revocation:
  verifiers that need early revocation pass `core` or maintain
  `revokedSignerIds` and pass it to verify. Already-released
  seed bytes cannot be recalled; expiry is the hard bound.

## 7. Anchor grants (caller-held delegate key)

When the app holds its own delegate key and the user's main
key is sealed in Hyperpass, use an anchor grant instead:
Hyperpass signs one anchor record pointing the main name at
the delegate name, validity = granted expiry (30-day
maximum), and the grant document carries `anchor` and no `seed`.
Full contract: `docs/anchor-grant.md`.

Author/sponsor/operator roles: see [acting-for.md](acting-for.md). Scoped requests may carry `actingFor:{mode:"self"|"agent",author,sponsor,operator}`; resolved roles return in meta and the grant.

Human invite relay / agent exact-request initiation: see [agent-invite.md](agent-invite.md). Claim link/code/prompt, agent claims destination keys only, exact request auto-registers for pending human approval; digests bind destination context, scopes, expiry, author identity, operator, and optional sponsor context; sponsor display is derived from human authentication.
