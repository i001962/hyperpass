# Acting-for: author, sponsor, operator

Scoped delegate and anchor grants can name who the work belongs
to separately from who authorizes it and what runs it.

```js
actingFor: {
  mode: "agent", // or "self"
  author: { fid: "4294967310", name: "Agent name" },
  sponsor: { fid: "4163", name: "Human name" },
  operator: { label: "This device" }
}
```

- `self` is publish-for-me. Author and sponsor resolve to the
  unlocked approving account. A claimed author or sponsor FID
  that names a different account is refused.
- `agent` is publish-as-agent. The author identity owns the
  work/name. The sponsor is the human who authorizes access.
  The operator is the app/device/runtime that acts.
- Agent mode requires an author name or FID. Author and sponsor
  FIDs must differ when both are known.
- The unlocked account must be proven as one party by FID:
  either the author FID matches it, or the sponsor FID matches
  it. A sponsor name with no FID never adopts the approving
  account. So an author FID naming someone else requires a
  sponsor FID equal to the approving account; otherwise consent
  stops at a wrong-account state and offers choosing/unlocking
  the sponsor or author account. The one exception is a newly
  created setup account becoming a name-only author.
- A party is `verified: true` in the resolved result only when
  its FID is the unlocked approving account. The other party's
  name/FID remains a request claim (`verified: false`) unless
  the app verifies it another way. In anchor mode the sealed
  main name is labeled by the account whose sealed keys hold
  it. Sponsor approval does not prove that main name belongs
  to the claimed author, and consent never labels the selected
  account's main name as the author's on a mismatch.
- `operator.label` defaults to `sourceLabel`, then the app
  namespace. It is display/routing data, not authority.

Consent copy follows the mode. Agent consent asks to publish
**as the author**, states the sponsor authorizes it, and says
it will not publish as the sponsor. Self consent says publish
for me and names the author account.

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
  sponsorFid: "4163"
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

Human invite relay / agent exact-request initiation: see [agent-invite.md](agent-invite.md). Claim link/code/prompt, agent claims destination keys only, exact request auto-registers for pending human approval; digests bind destination context, scopes, expiry, sponsor claim, author, and operator.
