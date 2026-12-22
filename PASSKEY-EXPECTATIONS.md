# What to expect where: passkeys, grants, signers

Three separate jars decide the experience, and they do not travel together:
1. Passkey: bound to the Hyperpass domain, lives in the device keychain.
   Some in-app browsers cannot see it.
2. Bundle + grants + app signer cache: Hyperpass-origin browser storage.
   Each browser and each in-app webview has its own jar.
3. App session: app-origin storage. Each browser/webview has its own.

| Where | Passkey visible | Bundle/grants seen | Expected UX |
|---|---|---|---|
| Same browser you connected in (Safari on phone, Chrome desktop) | Yes | Yes | Silent. Button shows pfp/name, posting signs with popup flash until backlog item 21. |
| Same device, different browser (Safari -> Chrome) | Yes, keychain shared | No, new jar | Continue with passkey finds account via relay bundle discovery. Scope consent asked once in this browser. |
| Incognito/private, same browser | Yes | No | Same as different browser: passkey unlock, consent once, nothing persists after close. |
| Discord/X in-app browser on phone | Often no | No, separate webview jar | Stranded panel: bring account from another device (QR), open in real browser, or recovery. Scope consent may appear because this jar has no grants, even though Safari on same phone does. Creating an account here mints an orphan FID. |
| X Player Card embed | Popup escapes to browser context | Depends | Connect opens popup; passkey prompt in popup context. |
| Brand new device | No passkey yet | No | Bring account from another device (QR pairing), or recovery code + bundle import, then create passkey here. |
| Different Hyperpass domain (self-hosted/app-hosted) | No, passkey is domain-bound | No | Bundle import or QR handoff, new passkey on that domain. Same FID, new namespace. |
| After revoking signer in Settings | Yes | Grant stale | Next action asks scope consent again and issues a fresh signer. By design. |
| After grant expiry (1/7/30 days chosen) | Yes | Expired | Passkey + scope consent again. By design. |

Rules of thumb:
- Scope consent appearing means this browser jar has no live grant+signer,
  not that the account is gone.
- Passkey not found means this context cannot see the keychain, not that
  the account is gone. Never create a new account to fix it.
- Identity (FID) is portable. Passkeys, grants, and sessions are per
  domain, per browser, per webview.

Passkey picker labels are provider hints. Hyperpass captures the opaque
user handle at creation/assertion and, where supported, signals the
current profile/FID label so new credentials do not stay under a
placeholder name. Some providers ignore the hint, so the picker label
is never proof of account state. Hyperpass does not signal passkey
removal: it has no complete credential inventory, and an incomplete
accepted list could hide or delete a valid passkey.
