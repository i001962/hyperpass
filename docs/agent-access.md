# Give an agent permission

Start with a scoped grant. Keep the primary account and permanent application keys out of agent configuration. Before approval, show the author, sponsor, requested capability, recipient and expiry together. A supplied sponsor name is a claim until authenticated.

### Agent access prompt

For an agent that needs scoped access for an author identity,
give it [skills/hyperpass-agent/SKILL.md](../skills/hyperpass-agent/SKILL.md)
or this prompt:

```text
Request Hyperpass agent access with createAgentRequest. Supply
author identity (FID when known), operator label, narrow scopes,
expiry, opaque destination app/item/context, and destination
keys. Omit sponsor: names are claims, not proof. A human will
choose and authenticate the sponsor account in Hyperpass;
sponsor display/FID are derived from that authentication. If
you include optional sponsor context and the human authenticates
another account, consent requires sponsor-change confirmation
and the result preserves requestedSponsor/sponsorChanged. Verify
author, verified sponsor, scopes, expiry, destination, and
initiation digest before honoring the grant.
```

Human invite link/code/prompt is optional context for the same
exact request; see [docs/agent-invite.md](./agent-invite.md).

## Verification at the receiving service

Read the [verification contract](verifier.md). Obtain trusted authorization records independently. Define what each action digest covers and what happens if the current record cannot be read. Treat uncertain authorization as unavailable. A browser session or redirect marker is insufficient.

## Add Connect using a coding assistant

```text
Add Hyperpass sign-in to this app. Hyperpass gives users a real Hypersnap FID with a passkey, no backend, no seed phrase on day one.

1. Use the pinned SDK snippet from the root README for the release you are integrating.
2. Add the standard sign-in button where sign-in belongs:
   <span id="hyperpass"></span>
   <script>
     Hyperpass.button({ el: document.getElementById("hyperpass"),
       app: "my-app-name", scopes: [] });
   </script>
   Signed out it renders "Connect with Hypersnap". It renders the user's pfp and name with a menu for Switch account, Settings, and Disconnect. Do not build your own connect/disconnect buttons.
3. Pick a stable app name and only the scopes the app needs: cast.publish, cast.remove, reaction.like, cast.recast, reaction.remove, link.follow, link.unfollow, profile.update. The user approves once; actions then sign silently with a scoped, expiring, revocable signer. No popup per action.
4. React to identity: Hyperpass.session() returns { fid, custody, displayName, pfp, handle } or null. Hyperpass.onChange(fn) fires on connect, disconnect, and account switch. Use this only to render the UI. Verify authorization independently.
5. Show who is acting at the point of action: Hyperpass.identityChip(el, { prefix: "Posting as" }).
6. Only if the app publishes, add cast.publish to scopes and use: await Hyperpass.request({ type: "cast.publish", app: "my-app-name", text: "..." }). Also reaction.like, link.follow, profile.update, identity.read.
7. Read publicly straight from a Hypersnap node, no auth: Hyperpass.casts({ parentUrl }) or Hyperpass.casts({ parentFid, parentHash }), and Hyperpass.request({ type: "profile.read", fid }). Presentation, refresh, and polling are the app's job, not the SDK's.
8. The sign-in mark is inline SVG, dark tile by default. Pass
mark: "light" for the transparent inverse mark on light surfaces, or
mark: "auto" to follow prefers-color-scheme. Theme the button with CSS variables on a parent: --hyperpass-surface, --hyperpass-fg, --hyperpass-border, --hyperpass-radius, --hyperpass-font.

Docs and live demo: https://hyperpass.castrater.xyz/sdk-demo.html
Source, MIT, self-hostable: https://github.com/i001962/hyperpass
Proof of concept, unaudited. Custody keys stay with the user, export as a standard seed phrase, and existing 12/24-word phrases can be imported to adopt their FID or register a new one.

```
