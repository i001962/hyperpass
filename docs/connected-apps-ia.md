# Connected apps & devices IA

Hyperpass uses one Settings section, **Connected apps & devices**,
for every credential that can act with the user's ID. There is no
separate "scoped app access" species.

## Hierarchy

```
Connected apps & devices  (active count; app access locked when sealed)
  Connected apps
    <App> on <device>             [Active | Ends soon | Expired | Revoke queued] [•••]
      App access | Publishing access
      <plain scopes> · until <effective date>
      Main name k51… · FID <n> · delegate <device>  (publishing)
      Approved <date> · Last used not reported
      History · N superseded grants   (collapsed, when repeated)
      Overflow: Renew 7/30 days, technical details, destructive
      Remove/Revoke with confirm
  Devices & sessions
    This device | <label> | Other device   [Active | Ends soon] [•••]
      Device session | Guest pass | App session
      <plain scopes> · until <date>
      Active now | Last used not reported
      Overflow: technical key, destructive Remove access
```

Rules:

- Type of permission is on the card, not a separate product area:
  app access, publishing access, device session, guest pass, or
  app session.
- Plain scopes first; raw app id/key suffix is fine print.
- Expiry is always visible. Renewal only appears when the result
  stays within the 30-day approval limit.
- Last used is never fabricated. App use and other-device network
  use are not reported to Hyperpass today, so the card says so;
  approval/last-change dates come from receipts.
- Repeated grants for the same app + device + scopes collapse to
  the current card; older grants are History, labeled superseded,
  and do not inflate the active count.
- Publishing access groups by OG main name + app: one live
  delegate per main name on one card naming the main name, FID,
  and delegate device; every older grant for that name is
  History on the same card. Revoking the current delegate
  moves the main name; history revokes are core-only and never
  move the pointer.
- One effective expiry is shown: the earlier of grant and public-
  name validity. Mismatches are explained in overflow details.
- Removing one device/contributor does not remove others.
  Bulk device removal and expired cleanup stay under Devices &
  sessions.
- App access cards need the sealed app keys opened (passkey
  step-up). Until then the section says app access is locked;
  device/session cards still show.

## Industry pattern

- Apple: one Sign in with Apple app list; select an app to see
  shared info and stop using it.
  https://support.apple.com/en-ca/102571
- Google: linked apps grouped by link type (account access,
  Sign in with Google, linked account), each with See details
  and Remove access / Stop using / Delete link.
  https://support.google.com/accounts/answer/13533235?hl=lo
- Microsoft: Apps and services that can access your data;
  details show permissions and last used, Remove these
  permissions / Stop sharing. Devices and sign-out-everywhere
  are separate session controls.
- GitHub: Applications → Authorized OAuth/GitHub Apps with
  Revoke/Revoke all; Sessions lists web/mobile device sessions
  with Revoke session. Separate credential types, same account
  access taxonomy.
  https://docs.github.com/en/apps/oauth-apps/using-oauth-apps/reviewing-your-authorized-oauth-apps

Hyperpass follows the shared pattern: one account-access home,
grouped by connected app vs device/session, plain permissions,
expiry/last-used honesty, and per-credential remove/revoke.
