# Hyperpass security backlog

Reviewed 28 December 2026 against [main at e96c8b4](https://github.com/i001962/hyperpass/commit/e96c8b41f01c2659ea184ecd345381fa3bd79886), including [PR #9](https://github.com/i001962/hyperpass/pull/9). **Experimental and unaudited. Keep funds and production secrets out.**

This tracks repository behavior. Deployment, operator configuration and independent review require separate evidence. The original item numbers are stable. See the [December 16–26 notes](https://github.com/i001962/hyperpass/blob/e96c8b41f01c2659ea184ecd345381fa3bd79886/SECURITY-BACKLOG.md) for historical versions and decisions.

## Before a production release

| ID | Status | Work remaining | Evidence needed to close |
| --- | --- | --- | --- |
| 11 | Partial | Roll out signed releases. Format 2 covers file names and digests, including the offline download. The checked-in manifest is unsigned. SDK verification via `manifestKey` and the `deploy:verified` command are opt-in. | Independently verify a signed release, publish trusted key and rotation procedures, and demonstrate rollback handling. Track reproducible full builds and a transparency log separately from the reproducible offline reader. |
| 16 | Open | Obtain independent review of the signer, both relay implementations, recovery, handoff and delegated authorization. | Record the reviewed commit, scope, findings and remediation retests. Repository CI and earlier review notes do not establish external audit coverage. |
| 17 | Partial | A downloaded account file plus its matching secret works offline. Automatic encrypted redundancy and recovery after operator loss without a prior export remain open. | Rehearse operator loss, recovery on a clean device and migration to another client. Test account and app-key backups separately. |
| 20 | Partial | The SDK has iframe and popup fallbacks. Permanent releases from embeds require a separate review window. A blocked window can prevent completion. | Exercise real iOS Safari, Android, in-app webviews, partitioned storage, blocked popups, cancellation and expiry. Verify no unintended release or duplicate action. |
| 31 | Partial | Verify current authorization at the relying service. The standalone verifier requires a trusted resolver and atomic consumer. Browser signer checks allow a five-minute fresh-grant grace period and can reuse cached state on read failure. | Test a real durable registry with concurrent submissions, revocation during acceptance, expired grants and outages. Deny consequential actions when authority cannot be confirmed. Test anchor and wallet proofs on their separate paths. |
| 32 | Open | Reconcile Python and Cloudflare relay behavior. The Python relay retains legacy pairing routes and inline script allowances. The Worker and current client use receiver-first device passes and the Worker build hashes inline scripts. | Document supported endpoints per backend, retire unused Python pairing routes or justify their retention, and test equivalent script and framing policies before claiming parity. |

See [release procedures](docs/releases.md), [offline recovery](recovery/README.md), [gateway obligations](verifier/README.md), [Worker configuration](cloudflare/README.md) and the [Python relay](relay.py).

## Operational follow-up

| ID | Status | Next step |
| --- | --- | --- |
| 19 | Partial | Configurable node lists and fallback exist. Document retry budgets for outages, rate limits and CORS failures. Test read recovery without resubmitting an accepted write. |
| 22 | Partial | Worker pairing requests have per-IP and per-public-key limits of 10 and 3 per five minutes respectively. Verify pending-request limits and plan versioned requester proof of possession. Validation of a pairing public key alone does not establish possession. |
| 23 | Partial | [Avatar delivery](cloudflare/src/services/avatars.js) is excluded from the core Worker. The hosted adapter defaults off with an empty `AVATAR_HOSTS`, limits raster images to 2 MiB and refuses redirects. Verify actual host configuration and embedded clients. Move traffic off the signer origin or retire the bridge once the node or host platform can proxy images. |
| 33 | Open | Document release-key compromise, signer-origin incidents, user notification, emergency revocation and restoration procedures. Rehearse them with test identities. |

The [hosted entry point](cloudflare/src/hosted.js) composes avatars, X attribution and IPNS publishing in the **same Worker**. The [core entry point](cloudflare/src/index.js) excludes those routes. Module separation alone provides no independent deployment or origin isolation. Keep X attribution out of authentication decisions.

## Implemented controls and limits

| IDs | Repository behavior |
| --- | --- |
| 1, 2, 6, 21, 29 | The standard web vault uses non-extractable signing keys in signer-origin IndexedDB. App storage holds public metadata and a sealed v3 reference. The vault checks origin, scope and message shape. Legacy data is migrated. Missing persistent storage can require fresh consent. A compromised app page can still request permitted actions. Wallet signers and exported delegate keys have different storage boundaries. |
| 3, 8, 9, 10 | New standard consent starts at seven days. The vault uses a best-effort local counter of 30 attempts per minute. Device signers have an explicit scope set. Settings shows signer labels for review and revocation. Disconnecting ends a session while remembered grants can remain active. |
| 4, 7 | The [README](README.md) includes SDK Subresource Integrity. The SDK preflights the signer page against a pinned hash. Navigation is a separate request. Users still trust the origin delivering executable code. See item 11. |
| 5, 26 | Recovery generation changes invalidate the local check and prompt a new export. Setup and Settings can test the actual saved account file without importing it. Starting a download does not establish a usable backup. An old export may still open with its old secret. |
| 15 | Existing identities can connect through wallet custody or a scoped guest device pass. This does not transfer custody or automatically migrate a passkey to another domain. |
| 18, 28 | Proof of work runs in a worker with progress feedback. The account chooser distinguishes sign-in and creation. Include low-end phones and embedded browsers in item 20. |
| 24 | The client uses the Hyperpass review/result bridge. The old application-specific bridge is removed. This is separate from the Python pairing routes in item 32. |
| 25 | The signer clears custody buffers on switch, page hide and a five-minute timer. Custody export is top-level only and hides after 30 seconds or earlier on visibility or account changes. The offline reader requires a second unlock for key display. JavaScript cannot guarantee complete memory erasure or recall an exported copy. |
| 27 | The [backup password decision](docs/passphrase-kdf-decision.md) retains versioned PBKDF2-HMAC-SHA256 settings at 600,000 iterations for new password seals with legacy unlock support. Argon2id remains deferred. |
| 30 | The client uses `signalCurrentUserDetails` as a best-effort picker-label hint. Keep removal signals disabled until a complete, trustworthy credential inventory and multi-account device tests exist. Never infer that a credential is unknown from a relay error, missing PRF or account mismatch. |

### Recovery and authorization boundaries

- Keep the encrypted account file and its code or backup password separately. A code alone cannot reconstruct a missing file. Compare the recovered public address with an independent record.
- Export the Pako app-key bundle separately. A passkey alone cannot open the offline account reader. Rehearse both recovery paths before retiring a provider.
- Prefer scoped delegation. A permanent app-key release gives the recipient a copy that cannot be recalled. The [confirmation page](confirm-export.html) shows the destination and selected key before approval.
- Treat `Hyperpass.session()` as cached display state. Use independent server authentication and enforce current grants, expiry and replay protection at the receiving service.

## Deferred design work

- **12 — Relay federation.** Define trusted host discovery, independent release verification and consistency checks across hosts.
- **13 — Host economics.** Preserve free self-hosting and an operator-independent exit. Payment design is outside the security release criteria.
- **14 — Cross-domain handoff.** Investigate cooperating hosts, sealed transfer and related-origin passkeys. Device passes and offline exports do not automatically migrate relying-party credentials.

## Verification and maintenance

The [integration checks](https://github.com/i001962/hyperpass/actions/runs/52348186585) and [offline browser matrix](https://github.com/i001962/hyperpass/actions/runs/52348186624) passed on PR #9 at `d5ace55`. They cover the Chromium harness, Worker tests, Python image, browser export compatibility and offline recovery in Chromium, Firefox and WebKit. These results apply to that revision and do not certify a live deployment or physical device.

Follow the [test guide](tests/README.md). Update this file when a control, default or deployment boundary changes. Keep existing IDs, add new IDs for new work, and link evidence when closing an item.
