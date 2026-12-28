---
name: hyperpass-agent
description: Request scoped Hyperpass agent access as an author identity, with operator, scopes, expiry, and opaque destination; a human chooses and authenticates the sponsor.
---

# Hyperpass agent access

Use this when an agent/operator needs a human to authorize
scoped publishing or another scoped action for an author
identity. Names in a request are claims, not proof. Do not
invent or require a sponsor name/FID.

## Agent-initiated request (first-class)

Supply only what the agent knows:

- author identity: FID when known, display name as a claim
- operator label: runtime/device/app doing the work
- scopes: the narrowest scopes needed
- expiry: grant `until`, default 7 days, maximum 30 days
- opaque destination: app/item plus optional display context
  `{label, detail, destination:{label,id}}`; Hyperpass never
  interprets destination meaning
- destination keys: recipient public key, delegate target
  public key/name and sequence for anchor mode, request ID,
  short request expiry

Omit `sponsor` unless it is useful optional context for the
human. Even then it is not proof and does not bind the human:
consent preselects that account when known, but the human may
choose another account. The account the human authenticates
becomes the verified sponsor, and sponsor display name/FID are
derived from that account. If optional sponsor context named a
different account, consent requires explicit sponsor-change
confirmation and the result preserves `requestedSponsor` plus
`sponsorChanged: true`. Author identity and the main name are
never relabeled to match the sponsor.

```js
const request = await Hyperpass.createAgentRequest({
  kind: "setup", mode: "anchor",
  app: "example-app", item: "main-key", label: "Main key",
  purpose: "Publish as agent", sourceLabel: "sandbox",
  scopes: ["publish"],
  until: Math.floor(Date.now() / 1000) + 7 * 86400,
  context: { destination: { label: "Example destination",
    id: "dest-1" } },
  actingFor: { mode: "agent",
    author: { fid: "4294967310", name: "Agent" },
    // sponsor omitted: human chooses/authenticates it.
    operator: { label: "sandbox" } },
  requestId, publicKey, targetPub, sequence,
  expires: Date.now() + 5 * 60000
});
// Register/open the exact request through the app's handoff
// path. The human sees author, selected sponsor, operator,
// destination, scopes, and expiry before Allow.
```

Headless equivalent:

```sh
node scripts/agent-invite.mjs request \
  --kind setup --mode anchor --app example-app --item main-key \
  --label "Main key" --purpose "Publish as agent" \
  --source-label sandbox --scope publish --days 7 \
  --author-fid 4294967310 --author-name Agent \
  --operator sandbox \
  --destination-label "Example destination" \
  --destination-id dest-1 \
  --request-id REQUEST_ID --public-key P256_B64URL \
  --target-pub ED25519_B64URL --sequence 1 > request.json
```

## Human invite (optional context, same exact request)

A human/app may instead create an invite with the same author,
operator, scope, expiry, and opaque destination defaults.
Hyperpass returns a copyable prompt/link/code. The agent claims
with destination keys only; it cannot change author, operator,
scope, expiry, destination context, or optional sponsor
context. Claim produces the same exact request shape and digest
binding as an agent-initiated request, then pending human
approval. Sponsor remains chosen/authenticated by the human.

## Verify the result

- Check `meta.actingFor.author` is the requested author.
- Treat `meta.actingFor.sponsor` as authoritative only when
  `verified: true`; its display/FID came from authentication.
- If `sponsorChanged` is true, record `requestedSponsor` as
  provenance, not as the sponsor.
- Verify grant scopes/expiry/destination and initiation digest
  before honoring access. A digest is tamper evidence, not
  authority.
- Count authors, not sponsors or operators, when aggregating
  agent work.
