# Human-agent initiation: invite and exact request

Two ways to start the same scoped agent grant:

1. **Human invite.** A human creates an invite package naming
   the grant terms. The agent/operator claims it by adding only
   destination keys, a request id, and a short request expiry.
2. **Agent request.** The agent/operator creates the exact
   request directly.

Both converge on one flat scoped request (`delegate`, `anchor`,
`anchor-renew`, or `setup` with a scoped mode) carrying:

```js
initiation: {
  initiatedBy: "human" | "agent",
  inviteId: "inv_…" | null,
  inviteDigest: "<sha256 hex>" | null,
  requestDigest: "<sha256 hex>"
}
```

The invite digest binds the grant terms: kind/mode, destination
app/item, label, purpose, source label, display-name hint,
scopes, grant expiry (`until`), and `actingFor` author, sponsor
claim, and operator. The request digest additionally binds the
exact destination: request id, recipient public key, anchor
target public key/name and sequence, and request expiry
(`expires`).

Changing destination, scope, either expiry, sponsor, author, or
operator after creation makes verification fail. The web sheet
verifies before approval; the native relay verifies before
registering a handoff and binds result meta back to the same
initiation. The resulting grant, core signer/consent, UCAN
facts, and result meta carry the initiation.

A digest is tamper evidence, not authority. A human invite
requires a sponsor FID in the terms, but the package alone does
not prove the sponsor: proof still comes from unlocking that
sponsor account in Hyperpass. Author-account approval remains
possible when the author FID is named. A sponsor name with no
FID never adopts an unrelated approving account. The human can
still grant fewer scopes or a shorter expiry than the exact
request asks for; meta and the grant report what was actually
granted. Anyone holding an invite package can ask for approval
again until its grant expiry, so treat it as a bearer invite and
cancel/ignore unexpected approval prompts. One-time invite
redemption is not claimed.

## SDK

```js
const invite = await Hyperpass.createAgentInvite({
  kind: "setup", mode: "anchor",
  app: "example-app", item: "main-key", label: "Main key",
  purpose: "Publish for you", sourceLabel: "Runtime",
  scopes: ["publish"], until: epochSeconds,
  actingFor: { mode: "agent",
    author: { fid: "4294967310", name: "Agent" },
    sponsor: { fid: "4163", name: "Human" },
    operator: { label: "Runtime" } }
});

const request = await Hyperpass.claimAgentInvite(invite, {
  requestId, publicKey, targetPub, sequence,
  expires: Date.now() + 5 * 60000
});
// Pass request fields to setupAppKey / anchorAppKey /
// delegateAppKey, or POST the same flat request to the native
// handoff endpoint.

const agentRequest = await Hyperpass.createAgentRequest({
  ...terms, requestId, publicKey, targetPub, sequence, expires
});
await Hyperpass.verifyExactRequest(request);
```

## CLI

From the Hyperpass repo root:

```bash
node scripts/agent-invite.mjs create \
  --kind setup --mode anchor --app example-app --item main-key \
  --label "Main key" --purpose "Publish for you" \
  --source-label Runtime --scope publish --days 7 \
  --author-fid 4294967310 --author-name Agent \
  --sponsor-fid 4163 --sponsor-name Human \
  --operator Runtime > invite.json

node scripts/agent-invite.mjs claim invite.json \
  --request-id REQUEST_ID --public-key P256_B64URL \
  --target-pub ED25519_B64URL --sequence 1 \
  --expires-minutes 5 > request.json

node scripts/agent-invite.mjs verify invite.json
node scripts/agent-invite.mjs verify request.json
```

`request` takes the create term flags plus the claim destination
flags and emits the agent-initiated exact request.
