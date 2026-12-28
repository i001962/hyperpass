# Agent access: agent request or human invite

Two starts, one exact request, no manual JSON. Names are
claims, not proof. Sponsor is never required in either start:
the human chooses and authenticates the sponsor account, and
sponsor display/FID are derived from that authentication.

**Agent-initiated (first-class):** the agent supplies author
identity, operator, scopes, expiry, opaque destination
app/item/context, and destination keys through
`createAgentRequest`, the CLI, or the agent skill
([../skills/hyperpass-agent/SKILL.md](../skills/hyperpass-agent/SKILL.md)).
Optional sponsor context may preselect an account, but does not
bind the human.

**Human invite (optional context):**

1. Human/app creates an invite with defaults it already knows:
   author identity, operator, scope, expiry, and opaque
   destination context. Sponsor context is optional.
2. Hyperpass returns a **copyable claim link, code, and agent
   prompt**.
3. **Agent claims with destination keys only**. The relay
   constructs the exact request from the invite terms, verifies
   it against the invite digest, and registers the existing
   app-key handoff automatically.
4. Human sees **pending approval** with author, operator,
   destination context, scope, and expiry, then chooses and
   authenticates the sponsor account in consent. Consent shows
   author / selected sponsor / operator before Allow. If
   optional sponsor context named another account, sponsor
   change requires explicit confirmation; author/main name are
   never relabeled.

```js
const invite = await Hyperpass.createAgentInviteLink({
  app: "example-app", item: "main-key",
  // Defaults: setup + anchor, publish scope, 7 days.
  context: { destination: { label: "Example destination",
    id: "dest-1" }, detail: "Agent posts go here." },
  actingFor: { mode: "agent",
    author: { fid: "4294967310", name: "Agent" },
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
author, operator, or optional sponsor context makes
exact-request verification fail. Context is opaque display labels
`{label, detail, destination:{label,id}}`, bound into the
invite/request digests and returned in result meta; Hyperpass
never interprets it.

Claim window defaults to 24 hours, capped at 7 days and at
grant expiry. Claim and creator receipt secrets are stored
hashed. A claim link is a bearer capability until claimed,
cancelled, or expired: anyone holding it can ask for approval
with their destination keys, so the human must still check
author/operator/context on the pending approval and the
selected sponsor in consent. Digest is tamper evidence, not
authority: sponsor identity comes only from the account the
human authenticates (or author approval). Human can grant
fewer scopes or shorter expiry; meta/grant report what was
actually granted, including requested-sponsor provenance when
the authenticated sponsor differs from optional context.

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

`createAgentRequest` is the agent-initiated API;
`createAgentInvite` / `claimAgentInvite` are the optional
human-invite path. Both converge on the same exact request.
`verifyExactRequest` and `scripts/agent-invite.mjs` support
headless/tooling use. Product UX should use the relay
link/prompt above, never ask a human to paste a claimed JSON
package.
