# Hyperpass

Give people a Hypersnap identity and let them choose what apps and agents can do with it.

> [!WARNING]
> Experimental and unaudited. Use test identities. Keep funds and production secrets out of these accounts. [Security review discussion](https://github.com/i001962/hyperpass/issues/1)

## Choose what you need

| Goal | Start here | What you control |
| --- | --- | --- |
| Sign in on a website | [Connect](docs/connect.md) · [Demo](https://hyperpass.castrater.xyz/sdk-demo.html) | App name, requested permissions and nodes |
| Recover or move an account | [Backup and recovery](#keep-an-exit) · [Offline tool](recovery/README.md) | Encrypted file and separate recovery secret |
| Move application credentials | [App keys](docs/app-keys.md) | Which items leave the vault |
| Authorize an agent | [Agent access](docs/agent-access.md) | Identity, destination, scope and expiry |
| Check signed actions | [Standalone verifier](verifier/README.md) · [Contract](docs/verifier.md) | Trust policy, revocation checks and replay storage |
| Operate your own service | [Operator guide](docs/operate.md) · [Releases](docs/releases.md) | Domain, relay, storage and release keys |

## Connect a page

Offer [Edit profile](docs/connect.md#let-people-edit-their-public-profile) from the account menu or call `Hyperpass.editProfile({ app })`. Users can add a name, bio, website and picture while your app keeps its existing permissions. Image hosting is optional.

Use the script from the release you deploy. The hosted demo can advance independently of this branch. If the hashes differ, use the matching build or serve your reviewed copy. Keep the integrity attribute.

```html
<script src="https://hyperpass.castrater.xyz/hyperpass.js" integrity="sha384-k2cK6bgyN4kkpPrWs9QqI9I9JbZmJi9VzTkYFkcJn+eRkRi9wD4PBIJtSd2d4mim" crossorigin="anonymous"></script>
<span id="hyperpass"></span>
<script>
  Hyperpass.button({
    el: document.getElementById("hyperpass"),
    app: "example",
    appName: "Example",
    scopes: []
  });
</script>
```

Start with identity only. An app that publishes posts can request `cast.publish`. A user approves the permission and duration. The app can then publish within that permission until it expires or is revoked.

`Hyperpass.session()` returns cached UI state. Authenticate protected server requests independently. Disconnect ends the local session. To withdraw authority, revoke it in **Connected apps & devices** and confirm its status. Previously released copies cannot be recalled.

[TypeScript definitions](sdk/connect.d.ts) · [Public reads and writes](docs/connect.md#calls) · [Device access](docs/operate.md#pairing-signer-and-device-pass)

## Keep an exit

1. On a trusted device, open **Settings → Backup** and save the encrypted account file somewhere you can reach if the device is lost.
2. Store the matching recovery code or backup password separately. Choose **Check a saved backup** and open the copy you actually saved. Repeat after changing recovery settings.
3. Export your app-key bundle separately if you use application credentials. Record which client and network you use and your public custody address.
4. Before changing providers, verify the destination can recover the same account. A new passkey domain may require new enrollment. Review grants and revoke old devices after the move.

A code alone cannot reconstruct a lost file. Older files may still open with their old secrets. Never share a recovery secret, private key or seed phrase with support.

## Where trust lives

The browser loads the signer from an origin you choose. That origin delivers the code handling your credentials. Encrypted server storage does not eliminate the need to trust the delivered code. Review releases, pin assets and protect the domain.

The hosted relay is one operating option. Public data comes from configurable Hypersnap nodes. Application policy, content, moderation, payment decisions and storage of replay records belong to the receiving application. The protocol libraries do not require an application framework.

## Take only the product you need

With Node 24 and a trusted checkout, run `node scripts/package-products.mjs ./portable` from the root. The destination must be new. Append one or more product names to select a subset. No package install or provider account is needed to assemble the files.

| Folder | Use | What it still needs |
| --- | --- | --- |
| `connect` | Browser SDK, SRI and TypeScript definitions | A trusted signer origin and Hypersnap nodes |
| `vault` | Pako app-key library and format | Your unlock method and encrypted data |
| `verifier` | Check delegated actions in your server | Your current grant registry and atomic replay storage |
| `recovery` | Single-file offline account recovery | Account export and matching code or backup password |

Each folder includes the license and SHA256SUMS. Check copied files with `shasum -a 256 -c SHA256SUMS` from that folder. Checksums alone cannot establish who produced a build. Verify the source before use.

[Run a core relay without the hosted adapters](cloudflare/README.md) or choose individual services in the hosted entry point. The distribution script does not include a relay, application code or operator credentials.

## Contribute

[Run checks](tests/README.md) · [Read the security backlog](SECURITY-BACKLOG.md) · [License](LICENSE)
