# Choose a Hyperpass relay

| Distribution | Entry point | Included |
| --- | --- | --- |
| Core | src/index.js | Identity, encrypted storage, pairing, invitations, handoff and signed message submission |
| Hosted | src/hosted.js | Core plus X attribution, optional avatars, IPNS publishing and scheduled republishing |

For an independent deployment, copy wrangler.core.jsonc, set a unique Worker name and your Hypersnap gRPC host, build static assets, then run Wrangler with `--config` pointing at your copy. The core example has no custom domain or scheduled publishing. The shared frontend can still display optional integration controls. Unavailable APIs return 404. The shared storage class retains its existing methods so switching the composition of an existing Worker does not require a schema change.

For the existing hosted composition use wrangler.jsonc. Set AVATAR_HOSTS for the sandboxed-embed image bridge: empty turns that endpoint off, a comma-separated list allows only those exact hostnames, and `"*"` allows any public HTTPS host (profile pictures are arbitrary URLs). Every mode requires HTTPS without credentials or a non-standard port, follows at most 3 redirects re-validating each hop, and serves only raster images (PNG/JPEG/GIF/WebP/AVIF, magic bytes must match the claimed type, no SVG) up to 2 MiB within 8 seconds, inertly with `nosniff` and a sandbox CSP. `"*"` additionally refuses IP-literal, localhost, `.local`, `.internal`, and trailing-dot hosts. Direct profile images are unaffected. The social proof service is optional profile attribution. It must never authorize a session.

To remove publishing from an existing deployment, remove its registration and cron after moving any IPNS republishing responsibility to your own operator. Changing a Worker name creates separate storage. Export and verify account backups and app bundles before migrating. Existing passkeys remain scoped to their relying party. A new domain can require enrolling new passkeys. This configuration does not automatically copy Durable Objects or port app grants.

## Hosted storage

BundleStore serializes encrypted bundle and directory writes. It also holds the IPNS records and index used by the optional publishing service. PairingRoom manages device passes, short-lived app handoff and invitation records, and rate-limit state. Preserve the existing class names and migrations when updating the same Worker.

## Connecting to a Hypersnap node

Hypersnap writes and several reads are native gRPC over cleartext
HTTP/2 on TCP port 3383. Workers `fetch()` cannot call that directly.

This deploy option uses the Workers outbound TCP socket API plus a small
unary HTTP/2 client in `src/grpc-h2c.js`. One request per connection,
no multiplexing or streaming. That is enough for every relay call,
because all of them are unary.

Tradeoff: we own that protocol code. It is tested against a local
HTTP/2 server and live from the deployed Worker to a real Hypersnap
node.

Cloudflare has also announced gRPC-web to gRPC translation for
Workers calling external gRPC servers. At the time of writing that
was private beta, and it assumes a gRPC endpoint reachable in the
form Cloudflare expects. The socket client avoids depending on beta
access or putting a TLS gRPC proxy in front of every node.

## Installer experience

```bash
cd cloudflare
npm install
npm run deploy
```

Then attach a custom domain in Cloudflare. The custom domain matters:
passkeys are bound to the origin, so moving an existing Hyperpass
deployment to a new hostname means existing passkeys and bundles do
not carry over by magic. A fresh installer gets a fresh origin and
fresh accounts unless they bring the same domain with them.

Configuration is two variables in `wrangler.jsonc`:

- `HYPERSNAP_GRPC_HOST`
- `HYPERSNAP_GRPC_PORT`

No Docker, no Caddy, no Python, no protobuf stubs, no volume to back
up by hand. Durable Object storage is managed by Cloudflare.

## What installers gain

- One-command deploy, global HTTPS, no server to patch.
- Bundle and pairing state survive deploys without volume surgery.
- Static assets and API share one origin, which passkeys require.
- Abuse controls, rate limiting, logs, and WAF rules are available in
  the same dashboard.
- Cost should be near zero at prototype scale. Workers and Durable
  Objects have free tiers; heavy use moves to the paid Workers plan.

## What installers lose or accept

- **Cloudflare trust and lock-in.** Cloudflare serves the signer page
  JavaScript and stores encrypted bundles. It never sees plaintext
  keys, but compromised or malicious served JavaScript is still the
  crown-jewel risk, exactly as with any hosted Hyperpass origin.
  Self-hosting on a VPS keeps that trust with the operator.
- **Custom h2c client.** Small and unary-only, but ours to maintain.
  A Hypersnap node that only exposes gRPC behind unusual proxies may
  not work until tested.
- **No long-lived connections.** Fine for this API. It would not fit
  subscriptions or streaming reads without more work.
- **Platform limits.** CPU time, subrequests, socket counts, and
  Durable Object storage are metered. Current calls are tiny; a
  public relay at scale needs rate limiting before it needs more
  compute.
- **Data export is now an API problem.** Bundles are ciphertext, but
  leaving Cloudflare means exporting Durable Object state. That tool
  does not exist yet and should exist before anyone treats this as
  production custody infrastructure.
- **Origin is identity.** Changing hostname breaks passkey continuity
  for existing users. Choose the domain before inviting anyone.

## Quilibrium comparison

Quilibrium can host the static site from QStorage today, and bundles
are ciphertext that could live in QStorage. What is missing for a
full installer target is the dynamic layer: QConsole currently
offers storage and key management services, while lambda-style
functions and Redis-like databases are roadmap items. There is no
Durable Objects equivalent to coordinate bundle writes and pairing,
and no general serverless function that can open a TCP socket to a
Hypersnap node and speak h2c gRPC.

So today Quilibrium is a plausible static host plus ciphertext store,
with the relay still running somewhere else. Cloudflare is the only
one of the two that can plausibly run the whole thing serverless now.
If Equinox-style functions land with outbound TCP, the Worker code
here is the reference for what they would need to replace.

## Status

- Worker, Durable Objects, static asset build: implemented.
- Local HTTP/2 gRPC client test: passing.
- Live Worker deployed 2026-12-16 at `hyperpass.castrater.xyz`.
  Registration info, signers, and profile reads returned live node
  data through the h2c client. Pairing single-read, bundle
  stale-version and signer-mismatch checks passed. A deliberately
  invalid signed message reached node validation and was rejected
  for invalid hash, proving the submit path reaches the node.
- Bundle export/import tooling: not built.
- Rate limiting: body caps only, same as the VPS relay.
