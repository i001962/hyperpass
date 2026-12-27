# Generic-core audit (2026-12-26)

Kevin: no backward compat. The site cousin is deleted. Core is
generic identity/consent/app-key only; partner meaning lives in
the partner app.

## Deleted

- Site cousin entire: hosted composer, starter render/files,
  hello page, site-key derivation/export/import, bound co-signer,
  ML-DSA site material, Settings "Your site", profile-link
  auto-set, seed-import site seed, backup site/bound fields.
- `site.publish` scope, delegation certs, sealed site leaf,
  publish oracle, and Worker delegation endpoints.
- Existing-item detection that derived a site key from the
  bundle. First-seal is generic now: copy another sealed item,
  paste an opaque item, create new, or import an app-key file.
  An app that wants an existing key sealed supplies the bytes
  through its own flow; Hyperpass does not derive them.
- Result metadata no longer carries a site address.

## Kept: generic IPNS host adapter + anchor signing

`anchor.js` + the anchor grant (`docs/anchor-grant.md`): a
sealed main item signs one bounded pointer record to a
caller-held delegate name after scoped consent. Generic
IPNS only — no partner names, namespaces, endpoints, or
allowlist; the caller owns item/scope/delegate meaning and
publishes the record. IPNS/k51 vocabulary is allowed only
in the adapter, anchor surfaces, their tests, and docs.

`cloudflare/src/ipns-record.js` + `ipns-host.js`, routes
`/api/ipns-record`, `/api/ipns-host/push`,
`/api/ipns-host/keys/<name>`. No host, tuple, or header names in
repo; deployment config supplies them, unset fails closed.
Caller signs; Hyperpass holds no IPNS keys. See
`docs/ipns-host-adapter.md`.

## Invariant

`tests/generic-core.test.mjs` scans the whole tracked tree and
fails on partner names/hosts, partner file formats, partner
headers/bridge pairs, `site.publish`, site-cousin vocabulary
(site key/seed, starter, hello page, hosted composer route),
outside the ban-list definitions themselves.

## Consequences (by design, no backward compat)

- Published pages and delegations that relied on the cousin or
  `site.publish` stop working through Hyperpass.
- Stored IPNS records under the old namespace lapse until
  callers re-POST to `/api/ipns-record`.
- Profile URLs already set remain user data, unchanged.
- Old bundles/backups containing site fields: account recovery
  still opens them; site fields are ignored and dropped on
  re-seal. Nothing site-shaped is read, shown, or exported.
