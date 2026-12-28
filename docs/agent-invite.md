# Human-agent handoff: invite link, claim, pending approval

One flow, no manual JSON:

1. **Human/app creates an invite with defaults it already
   knows**: author, sponsor, operator, scope, expiry, and
   opaque destination context.
2. Hyperpass returns a **copyable claim link, code, and agent
   prompt**.
3. **Agent claims with destination keys only**. The relay
   constructs the exact request from the invite terms, verifies
   it against the invite digest, and registers the existing
   app-key handoff automatically.
4. Human sees **pending approval** with author, sponsor,
   operator, destination context, scope, and expiry, then
   approves with passkey. Wrong-account state stays plain:
   unlock the sponsor or author account; an unrelated account
   is never relabeled as the author.

```js
const invite = await Hyperpass.createAgentInviteLink({
  app: "example-app", item: "main-key",
  // Defaults: setup + anchor, publish scope, 7 days.
  context: { destination: { label: "Example destination",
    id: "dest-1" }, detail: "Agent posts go here." },
  actingFor: { mode: "agent",
    author: { fid: "4294967310", name: "Agent" },
    sponsor: { fid: "4163", name: "Human" },
    operator: { label: "sandbox" } }
});
// Show/copy invite.prompt (or invite.claimUrl / invite.code).
// Poll invite.status(); when claimed, open status.approveUrl.
```

Agent claim, SDK or plain HTTP:

```js
const claimed = await Hyperpass.claimAgentInviteLink(
  inviteLinkOrCode,
  { requestId, publicKey, targetPub, sequence });
// claimed.approveUrl -> human pending approval
// claimed.poll + claimed.receipt -> sealed grant result
```

HTTP relay:

```text
POST /api/agent-invite
  { terms, context?, claimWindowHours? }
  -> { id, receipt, claimUrl, code, prompt, summary, expires }

POST /api/agent-invite/<id>/preview { claim | receipt }
  -> { status, summary, expires, approveUrl? }

POST /api/agent-invite/<id>/claim
  { claim, requestId, publicKey, targetPub?, targetName?,
    sequence? }
  -> { status:"claimed", approveUrl, poll, receipt,
       requestDigest, summary, expires }

POST /api/agent-invite/<id>/status { receipt }
  -> { status, approval, summary, approveUrl?, ... }

POST /api/agent-invite/<id>/cancel { receipt }
```

Claim adds destination keys only. Extra term fields are
refused; changing destination context, scope, either expiry,
sponsor, author, or operator makes exact-request verification
fail. Context is opaque display labels
`{label, detail, destination:{label,id}}`, bound into the
invite/request digests and returned in result meta; Hyperpass
never interprets it.

Claim window defaults to 24 hours, capped at 7 days and at
grant expiry. Claim and creator receipt secrets are stored
hashed. A claim link is a bearer capability until claimed,
cancelled, or expired: anyone holding it can ask for approval
with their destination keys, so the human must still check
author/sponsor/operator/context on the pending approval.
Digest is tamper evidence, not authority: sponsor proof comes
from unlocking the sponsor FID account (or author approval).
A sponsor name with no FID never adopts an unrelated approving
account. Human can grant fewer scopes or shorter expiry;
meta/grant report what was actually granted.

## Low-level exact request

Agent-initiated requests and offline invite packages still
converge on the same flat scoped request carrying:

```js
initiation: {
  initiatedBy: "human" | "agent",
  inviteId: "inv_…" | null,
  inviteDigest: "<sha256 hex>" | null,
  requestDigest: "<sha256 hex>"
}
```

`createAgentInvite`, `claimAgentInvite`, `createAgentRequest`,
`verifyExactRequest`, and `scripts/agent-invite.mjs` remain
for headless/tooling use. Product UX should use the relay
link/prompt above, never ask a human to paste a claimed JSON
package.
