# Acting-for: author, sponsor, operator

Scoped delegate and anchor grants can name who the work belongs
to separately from who authorizes it and what runs it.

```js
actingFor: {
  mode: "agent", // or "self"
  author: { fid: "4294967310", name: "Agent name" },
  // sponsor omitted by default; optional context only.
  operator: { label: "This device" }
}
```

- `self` is publish-for-me. Author and sponsor resolve to the
  unlocked approving account. A claimed author or sponsor FID
  that names a different account is refused.
- `agent` is publish-as-agent. The author identity owns the
  work/name. The sponsor is the human who authorizes access.
  The operator is the app/device/runtime that acts.
- Agent mode requires author identity (FID when known; name is
  a display claim) and an operator. Sponsor is optional
  context, never required and never proof. Names do not prove
  identity.
- The human chooses the sponsor by authenticating an account.
  Consent preselects a requested sponsor/author account when
  known, otherwise offers **Choose sponsor account**. Before
  authentication there is no wrong-account block: consent shows
  author, requested sponsor context if any, selected sponsor,
  and operator. Unless the authenticated account is the author,
  it becomes the verified sponsor; sponsor FID/display are
  derived from that account. If optional sponsor context named
  another account, consent shows the consequence and requires
  explicit sponsor-change confirmation before Allow/Extend/
  Renew. Remove access remains available. The result preserves
  `requestedSponsor` and `sponsorChanged: true`.
- Wrong account appears only after authentication when that
  account cannot sponsor or author the request. Author and
  main name are never relabeled to match the sponsor account.
- `operator.label` defaults to `sourceLabel`, then the app
  namespace. It is display/routing data, not authority.

Consent copy follows the mode. Agent consent asks to publish
**as the author**, names author / selected-or-authenticated
sponsor / operator before Allow, and says it will not publish
as the sponsor. Self consent says publish for me and names the
author account.

Resolved roles are returned in result `meta.actingFor`, stored
on the core signer/consent as `acting_for`, carried in the
delegate grant document as `actingFor`, and summarized in UCAN
facts (`acting_for`, `author_fid`, `sponsor_fid`). Native relay
requests accept the same field on scoped kinds and bind result
meta back to the registered request.

Verifiers can require the roles:

```js
await Hyperpass.verifyDelegateGrant(grant, {
  can: "publish",
  actingForMode: "agent",
  authorFid: "4294967310",
  sponsorFid: "<authenticated sponsor FID>"
});
```

Contributor verification returns `actingFor`, `authorFid`, and
`sponsorFid` per accepted source, plus distinct author/sponsor
FID counts. Distinct grant FID counting is unchanged for
backward compatibility; apps that aggregate agent work should
count authors, not sponsors or operators.

## Later: sub-agents

Human → agent is the shipped slice. Human → agent → sub-agent
needs a parent-grant proof with attenuation (child scopes and
expiry no wider than parent) and cascade removal. Do not treat
a caller-supplied parent label as that proof.

Human invite relay / agent exact-request initiation: see [agent-invite.md](agent-invite.md). Claim link/code/prompt, agent claims destination keys only, exact request auto-registers for pending human approval; digests bind destination context, scopes, expiry, author identity, operator, and optional sponsor context. Agent skill: [../skills/hyperpass-agent/SKILL.md](../skills/hyperpass-agent/SKILL.md).
