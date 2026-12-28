# Run your own Hyperpass service

The signer delivers the code that handles private credentials. Only use an operator you trust. For a fork, replace the configured domain and node endpoints before deployment. Use a separate relying-party domain for staged testing. Keep copies of your encrypted exports before moving accounts.

Read [release procedures](releases.md) before serving code. For Cloudflare see [Worker configuration](../cloudflare/README.md). The Python relay is an alternative for basic account operations. Check endpoint support before choosing a relay, especially for native clients, agent invitations and app-key handoff.

## Run locally

```sh
node recovery/build.mjs hyperpass-recovery.download  # first run, use a fresh output on updates
python3 relay.py            # serves http://localhost:8765
```

Passkeys require HTTPS or exactly `localhost`. Open
`http://localhost:8765/index.html`. Needs `grpcio` and `protobuf`.

The Python server serves only approved public files. Point PUBLIC_DIR at a dedicated static build if preferred. Keep the bundle database outside that directory. The Docker build packages public assets and the offline download automatically. Node is a build tool only.

## Deploy

### Option A: Cloudflare (what we run)

One Worker serves the static pages and SDK, Durable Objects hold
encrypted backups and pairing-signer state, and a small HTTP/2 client
forwards signed messages to a Hypersnap node over gRPC. No VPS, no
Docker, no Caddy, no TLS cert management.

```sh
cd cloudflare
npm install
npx wrangler login
npm run deploy:verified
```

Set your own custom domain in `cloudflare/wrangler.jsonc` before
deploying. It currently contains our `hyperpass.castrater.xyz`.
Passkeys are bound to the hostname that created them, so pick the
domain you intend to keep: moving to a different subdomain means users
create a new passkey there.

### Option B: your own server (Docker)

`relay.py` plus the static files in one container, behind your own
HTTPS reverse proxy:

```sh
docker compose up -d --build   # 127.0.0.1:4471
```

Point your proxy at it, keep the bundle volume backed up, and set
`HS_GRPC` to your Hypersnap node gRPC endpoint. `install.sh` and
`Caddyfile.snippet` show one first-time setup. Same passkey hostname
warning as above.

## Relay API

Identity and write plumbing only. Public reads (casts, profiles, feeds)
are node REST, see above; the relay has no read endpoints for app data.
Registration info, native account, and signer scopes stay here because
they are native-registration state the public REST API does not expose
in this shape.

- `GET /api/registration-info` — anchor, difficulty, window
- `GET /api/native-account?custody=0x...` — FID for custody address
- Native apps (Swift, no webview): headless account discovery,
  passkey PRF unlock, directory, and generic app-key
  list/create/seal/release — see
  [docs/native-headless-api.md](./native-headless-api.md).
  Discovery: `GET /api/native/v1/config`; AASA at
  `/.well-known/apple-app-site-association`.
- `GET /api/signers?fid=` — registered signers, scopes, expiry
- `GET|PUT /api/bundle/<credentialId>` — encrypted bundle store
- `GET|PUT /api/directory/<random-id>` — private encrypted FID directory ciphertext (see docs/private-fid-directory.md)
- `POST /api/submit {message: hex}` — forward signed message via gRPC
- `POST /api/x-verify {fid, url}` — stateless X proof verification

## Pairing signer and device pass

Experimental. Unaudited. Not production.

Hierarchy: synced Apple/Google passkey plus encrypted backup is the
default happy path (tap an account, or "Use my passkey" when no account is listed: full access to manage ID and recovery). "Use a guest pass instead" is the quiet secondary choice for borrowed/shared/passing-through devices; apps always receive scoped, expiring permission and never the encrypted backup either way. A receiver-first device pass is the guest escape
for cross-ecosystem, webview, or shared devices. For disaster recovery keep an encrypted account file and its matching code or backup password in separate locations.

Device pass: the receiving device generates a non-extractable signer
and an ephemeral ECDH key, then POSTs only public keys:

    POST /api/pairing-signer/request
    { kind:"device", pubkey, pairingPub, scopes, durationDays }
    -> { id, receipt, approveUrl, expires }

The approving device claims with its own ephemeral ECDH public key.
Both sides derive a 6-digit SAS; the approver must type the code
shown on the receiver, choose scopes and 1/7/30-day duration, and
approve with passkey. Custody signs KEY_ADD only. No custody key,
entropy, signer seed, or sealed account payload is sent to or stored
by the relay. The receiver lands as a guest: the success screen
names the guest pass, its expiry and permissions, and what did not
move (encrypted backup, passkey). Continue goes to the
account home, which keeps the guest state across reload and switch.
Full access is a separate guided upgrade on that device: unlock the
same ID's encrypted backup with a synced passkey first, or recovery
code, backup password, or backup file, then create a passkey for
that device. A backup or passkey for a different ID is refused and
the guest pass is unchanged. Receiver polls decision single-read
with its receipt:

    POST /api/pairing-signer/<id>/status { receipt }

Popup-less apps use the same endpoint without `kind:"device"`: app
mints its signer locally, POSTs `{ pubkey, app, context, scopes }`,
visitor approves, app polls `GET /api/pairing-signer/<id>`. Approved
is reported only after the signer is live onchain with the scopes.
Requests expire in 5 minutes and creation is rate limited
(10/5min per IP, 3/5min per signer pubkey). Revoke in Settings.

Encrypted backup files are portable JSON with a SHA-256 checksum
wrapper. FTUE, Settings, and full-access setup expose one Save your backup action (native share sheet when available, otherwise download); the one encrypted file contains account recovery. Can't use your passkey here?
in can choose/import it, then passkey, recovery code, or backup
password opens it. Hyperpass cannot open the file.

Return redirect: append `&return=<https-url>` to the approve URL
(`/auth?request=<id>&return=<url>`). After approval the browser
redirects to that URL with `?hyperpass=approved&fid=<fid>` appended;
denial appends `?hyperpass=denied`. Return URL must be https, no
userinfo, no private or local hosts. Marker is a UX signal only;
verify signer state through the poll endpoint, never trust marker.
