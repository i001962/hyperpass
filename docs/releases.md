# Release integrity

Node 24 is sufficient to produce and verify release metadata. Run from the root.

1. After editing executable assets, run `node scripts/make-manifest.mjs dev --refresh-pins`. Review the signer, SDK, README, INTEGRITY.txt and manifest diff together. Use a fixed SOURCE_DATE_EPOCH for a reproducible timestamp.
2. Run `npm --prefix tests test`. No install is required for this step. Run the browser and relay suites in tests/README.md.
3. On an offline signing machine with a clean reviewed checkout, set HYPERPASS_RELEASE_KEY to a private Ed25519 PEM path outside the repository. Run `node scripts/make-manifest.mjs vYYYY.MM.DD-HHMM --production`. Never upload the key to the deployment host.
4. On a separate machine set HYPERPASS_RELEASE_PUBLIC_KEY to a trusted public PEM path obtained independently. Run `node scripts/make-manifest.mjs --check --production` before packaging. Use `npm --prefix cloudflare run deploy:verified` for the guarded deployment. The existing dev deployment command remains unsigned.
5. Serve the reviewed assets together. Update consuming applications to use the matching SRI and configure manifestKey with the raw Ed25519 public key in standard base64. Self-hosters control their own keys and signer domain.

Format 2 covers every listed file name and digest. Clients configured for signed releases must upgrade the SDK and manifest together. Old signed manifest formats are rejected. The checked-in development manifest is unsigned.

The browser preflight compares the expected signer page against a fetch. Navigation is a separate request. Trust in the serving origin, dependency delivery and release freshness remains necessary. This does not implement a transparency log or rollback resistance. Pin a version of the SDK on infrastructure you control if you cannot update the embed when the hosted SDK changes.
