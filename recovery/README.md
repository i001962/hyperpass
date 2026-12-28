# Recover an identity without a Hyperpass server

Use a trusted computer. Nobody helping you needs the file, code, password or private key.

## Before losing access

1. In Settings → Backup, save the **encrypted account backup**. The app-key bundle (.pako.json) is a different file. Export it separately if you use app keys.
2. Keep the matching recovery code or backup password separately from the file. Keep another copy of the encrypted file on a different device. Record your public custody address independently so you can compare it during recovery.
3. Save the offline HTML tool from a trusted release or build it independently. From a trusted checkout with Node 22 or newer, run `node recovery/build.mjs` from the repository root. No install, account, SDK, relay, or network is required. Archive the generated `hyperpass-recovery.html` and its SHA-256 separately from the backup. Use a fresh output path to rebuild.
4. Disconnect from the network. Open that local HTML file directly in a trusted browser with Web Crypto. Choose your file and enter its code or password. **Check this file** confirms that the secret opens this copy and the key matches the address. Compare the address with your own record. Clear the page. Do not reveal a private key for a rehearsal.
5. Repeat after changing recovery methods. An old copy may still open with its old secret. Replacing the secret does not revoke copies that have already left your control.

## If a device is missing

Try your synced passkey first. If the original service works, use its recovery screen with the saved file and matching secret. Create a passkey on the replacement device, review connected devices and revoke missing ones. Check your new backup before deleting old copies.

## If the service is gone

Use the local check above. For a permanent move, verify the destination supports importing this custody private key and the correct Hypersnap network. Choose **Move to another client** only in private. The second unlock reveals the key briefly. A copy can control the account indefinitely. Never send it to support. Avoid clipboard sync, screenshots, extensions and shared devices. Confirm the new client controls the same public address and FID before retiring your original access.

This reader supports v1 account exports with a recovery code or supported backup password, including legacy password seals. A passkey alone cannot open this tool. It does not restore Pako items, transfer a passkey between domains, confirm current network ownership, check revocations, rotate keys or recover a missing file. The file checksum detects accidental changes. Compare the address independently. JavaScript cannot guarantee erasure of all memory or screen contents.

## Design basis

- [FIDO UX guidance](https://fidoalliance.org/wp-content/uploads/2023/05/FIDO-Alliance-UX-Guidelines-for-Passkey-Creation-and-Sign-ins.pdf) informs the passkey-first path and plain-language alternatives.
- [NIST SP 800-63B, account recovery](https://pages.nist.gov/800-63-4/sp800-63b.html) informs separate offline storage and post-recovery review. Hyperpass codes unlock offline copies. They are reusable secrets, unlike single-use server recovery codes. This is not a claim of NIST compliance.
