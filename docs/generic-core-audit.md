# Generic-core audit (2026-12-26)

Kevin: no backward compat for partner interop. Core stays
generic; partner meaning lives in the partner app.

## Removed this slice

- Legacy bridge pair `croptop:review` / `croptop:result` from
  auth.html. Bridge is `hyperpass:review` / `hyperpass:result`
  only. Hosts still sending the legacy pair get no reply.
- Client-facing `X-Croptop-*` push headers renamed `X-Site-*`
  in auth.html, composer, README. The Worker site-push relay
  translates to the site host's own header names at the host
  boundary (`cloudflare/src/site-push.js`), so publishing keeps
  working while clients see a generic protocol.
- SDK: removed site-address (`k51…`) to partner-host URL
  candidate generation; published-site escape is explicit opts,
  canonical, or og:url only. Example app names generic.
- Copy: Settings site-key export/import, help, DESIGN, README
  no longer name a partner app or its CLI.

## Invariant

`tests/generic-core.test.mjs` fails if partner names, partner
host, `planet.json`, partner headers, or legacy bridge pairs
appear in core modules, SDK, consent/Pako docs, README, help,
index, or examples; auth.html additionally bans partner copy
and legacy pairs while allowing site-cousin vocabulary.

## Remaining vocabulary, classified

Tracked-tree grep after this slice (lines): partner name 285,
PEM 110, k51 77, adopt 286. All remaining partner-name lines
are in the allowlisted site-cousin boundary or tests:

- `site-key.js`, `site-bound.js`, `site-delegation.js`,
  `site-mldsa.js`, `site-starter.js`, `site-starter/`,
  `site-hello/`, `composer/`: the site cousin itself (IPNS
  site key, bound co-signer, starter render, publish). Its
  host protocol tuples/headers are host-defined; renaming the
  signed tuple would break host verification, so translation
  happens at the Worker boundary instead.
- `cloudflare/src/site-push.js`, `site-hello.js`,
  `site-delegation.js`: host adapter + delegation oracle.
- `docs/site-*.md`, `docs/site-key-vectors.json`: site-cousin
  derivation/resolver docs.
- `auth.html`: site-cousin sections (site publish, bound-site
  import, site link) inside the account surface.
- `tests/*`: fixtures and the generic-pairing ban list itself.
- PEM/k51: site-key file format and IPNS names in the site
  cousin; core app-key payloads stay opaque bytes.
- adopt: internal identifier (`adoptReq`, `stepAdopt`) for the
  approve surface, plus site-import copy. Not partner interop;
  renaming is churn with regression risk, left as-is.

## Your call

- Deleting the site cousin entirely (site publish, starter,
  composer, bound co-signer) is a product decision, not an
  interop cleanup. It is generic IPNS publishing today with a
  host adapter; nothing in consent/app-key/Pako core depends
  on it.
- `site-starter/` still ships partner-format starter files
  (planet.json, partner scripts). Replacing the starter format
  is a site-cousin redesign slice.
