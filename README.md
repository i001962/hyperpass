# Hyperpass

Give people a Hypersnap identity and let them choose what apps and agents can do with it.

> [!WARNING]
> Experimental and unaudited. Use test identities. Keep funds and production secrets out of these accounts. [Security review discussion](https://github.com/i001962/hyperpass/issues/1)

## Choose what you need

| Goal | Start here | What you control |
| --- | --- | --- |
| Sign in on a website | [Connect](docs/connect.md) · [Demo](https://hyperpass.castrater.xyz/sdk-demo.html) | App name, requested permissions and nodes |
| Recover or move an account | [Backup and recovery](#keep-an-exit) | Encrypted file and separate recovery secret |
| Move application credentials | [App keys](docs/app-keys.md) | Which items leave the vault |
| Authorize an agent | [Agent access](docs/agent-access.md) | Identity, destination, scope and expiry |
| Check signed actions | [Verifier contract](docs/verifier.md) | Trust policy, revocation checks and replay storage |
| Operate your own service | [Operator guide](docs/operate.md) · [Releases](docs/releases.md) | Domain, relay, storage and release keys |

## Connect a page

Use the script from the release you deploy. The hosted demo can advance independently of this branch. If the hashes differ, use the matching build or serve your reviewed copy. Keep the integrity attribute.

```html
<script src="https://hyperpass.castrater.xyz/hyperpass.js" integrity="sha384-rlcIXD0KAesnvRvXPJcq6+6ZstXflE+sPyz/ovS3B95Ia+HIeQgAORugstSbbeG8" crossorigin="anonymous"></script>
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

## Contribute

[Run checks](tests/README.md) · [Read the security backlog](SECURITY-BACKLOG.md) · [License](LICENSE)
