# /auth intent inventory

Rule: **intent locks the screen.** Every entry to `/auth` names
the one job the user came for. That job gets the headline and
the one primary action. Alternatives from other jobs are hidden
or collapsed behind an explicit escape ("Wrong account?",
"Other ways in", "Can't use your passkey here?"). Completed
steps disappear into status. `document.body.dataset.intent`
(and `#stepAdopt[data-intent]`) carries the classified intent
so harness checks can assert forbidden affordances per intent.

Create-new-ID belongs only to: first-run (no known account),
explicit create intent, the switch-account chooser, and
collapsed other-ways escapes. It never appears as a door beside
unlock/allow/extend/remove for an existing account, and never
at all on renew/remove: a new ID cannot extend or remove this
account's access.

| Intent | Entry / known state | Headline | One primary | Secondary / collapsed | Must be hidden | Completion |
|---|---|---|---|---|---|---|
| first-id | Direct /auth, no known account | Sign into Hypersnap | Create my Hypersnap ID | Use my Hypersnap ID; seed phrase quiet; recovery/guest/wallet in collapsed Can't-use-passkey | Account rows, settings, permissions | Profile → register → backup → home |
| create-id | App `prompt:create_account`, chooser Create, switcher create | Create my Hypersnap ID | Create my Hypersnap ID | Use my Hypersnap ID (returns to chooser); other ways collapsed | Account rows, guest/wallet/seed doors, silent reuse of existing FID | New FID profile/backup, then continue to app |
| existing-sign-in | Direct /auth, known account, locked | Welcome back / Confirm it's you | Continue with synced passkey / Use my Hypersnap ID | Other ways in (create, guest, wallet, recovery) collapsed | Create as a visible door, seed/wallet doors, account chooser | Home, or continue to requesting app |
| choose-account | App `prompt:select_account` ("I have an ID") | Continue to <app> | Continue as <recent account> row | Other account rows, Show all my IDs, guest pass, wallet, seed; Create inside collapsed Create-or-recover | Create re-ask beside existing, unlock duplicate when rows exist | Consent or silent grant for chosen account |
| switch-account | Switch account from home/settings/consent | Choose an account | Continue as <active account> row | Other rows, Show all my IDs, Create a new ID, guest pass, seed; recovery collapsed | Signed-in + sign-in competing primaries | Chosen account active; app request resumes |
| app-connect | SDK identity.read, known account, grant missing/expired | Continue to <app> | Account row / unlock, then Allow | Other ways in collapsed (create, guest, wallet, recovery) | Create door, seed/wallet doors beside primary | Consent → signed result to app |
| app-passkey | Custody step-up inside app request | Authorize this device and browser | Passkey prompt | Cancel/close only | Create, other ways, seed, wallet, chooser | Returns to consent/request |
| app-consent | Scopes ask (new, wider, signer renewal) | Continue to <app> | Allow / Allow selected / Continue | Scope checkboxes (granted locked "Already allowed"), duration, Cancel | Account switch, create, recovery, settings, post/comment actions | Signed result; covered scopes silent next time |
| silent-grant | Covered live grant + signer | (no screen) | (none) | — | Any consent/chooser/passkey re-ask | Identity/signing returns to app silently |
| setup-release | setupAppKey release; account known or not | Set up your <label>? | No ID: profile-first Create; known locked: Unlock; item ready: Approve | Wrong account? collapsed (accounts, create-new escape); copy/paste/import collapsed under Use existing item | Create beside Unlock; account list/search before Wrong account | Sealed result + meta, Return to app |
| setup-delegate | setupAppKey delegate | Allow <app> to <verb>? / Set up your <label>? | Unlock, then Allow | Scope/duration choices; wallet approve secondary; Wrong account? collapsed | Create beside Unlock; full-key release copy | Scoped grant result; renew/remove in Connected apps & devices |
| setup-anchor | setupAppKey/anchorAppKey anchor | Allow <app> to publish? / as <author>? | Unlock → Open app keys → Allow | Main-name panel, existing delegates, Remove access, other sealed keys collapsed, How this works collapsed | Delegate/older keys as selectable rows; create-new-ID door | Anchor record + grant result; main key never released |
| renew | anchor-renew (native or web), existing grant | Renew <app> publishing access? | Locked: Unlock with passkey. Unlocked: **Extend access** | Existing grant card (account, main name, delegate, permission, current end), duration, Renew 7 days, Remove access; Wrong account? collapsed (accounts only) | **Create a new ID anywhere**, setup stepper, account chooser/search, seal/create item doors, Allow-as-new framing | Access renewed → Return to app; status sent, never cancelled |
| remove | Remove access in renew sheet or Connected apps & devices | (existing grant card) | Remove access → Confirm remove | Offline: Connect to remove access now → Queue removal | Create, chooser, renew competing primary after removal | Access removed/queued → Return to app; app blocked, pointer stops |
| agent-invite | Claim link/code/prompt from human invite relay | Invite your agent → Review agent access | Waiting: Copy agent prompt; claimed: **Review approval** | Copy claim link/code secondary; author/operator/destination/expiry summary; sponsor chosen/authenticated in consent | Manual JSON paste, FID/settings forms, Create ID, account chooser, wrong-account relabel | Agent claim auto-registers exact request; human approves passkey in consent |
| delegate | delegateAppKey, existing account | Allow <app> to <verb>? / as <author>? | Unlock, then Allow | Scopes/duration, wallet approve secondary, Wrong account? collapsed | Create door, item release | Scoped signer grant result |
| release | releaseAppKey permanent copy | Release this app key? | Unlock → Open app keys → Approve — release app key | Item picker when multiple; first-seal copy/paste/create/import; Wrong account? collapsed | Temporary-permission framing; create-ID door | Sealed copy + meta; copy cannot be recalled (stated) |
| seal | sealAppKey | Save this app key? | Unlock → Approve — save app key | Wrong account? collapsed | Release/allow framing, create-ID door | Item sealed; Return/Close |
| pairing-guest | Bring my ID here (receiver) | Bring my ID here | Share approval link / waiting code | Wallet approve secondary; numbered steps | Create ID, backup/passkey promises, QR as primary on same phone | Guest pass received → return to requesting app |
| pairing-approve | Approval link on full-access device | Approve this device / sign-in | Approve device pass (code-gated) | Approving-as account + Switch quiet; permissions collapsed; Deny quiet | Create ID; guest approving another device | Approved status; other device returns set up |
| pairing-done | Guest/full access landed | You're in as a guest / Full access is ready | Go to my Hypersnap ID (guest) / Save backup or Continue (full) | Add full access secondary (guest); skip quiet | Backup demand on guest; re-offer completed setup | Home with access level named |
| full-access | Make this my device | Make this my device | Continue with synced passkey | Recovery methods; Back to guest pass quiet | Create new ID; losing guest pass on back-out | Passkey + backup here; full access |
| wallet | Use my wallet (BYO custody) | Continue to <app> | Pick wallet/account, sign typed KeyAdd | Remembered wallet row; Use a different wallet | Passkey creation before/after; generic signing; seed import | App-local scoped signer; silent while live |
| recovery | Can't use passkey / pairing recovery | Recover your Hypersnap ID | One chosen method: code, password, or file | Guest pass / wallet approvers; seed import collapsed | Create new ID (pairing recovery says so plainly); duplicate recovery headings | Same ID unlocked; return to original job |
| seed-import | Use a seed phrase | Bring your existing FID | Check phrase and show account | Preview FID before saving; Cancel import quiet | New-FID framing when FID exists; saving before preview | Adopts existing FID, creates encrypted backup |
| profile | New ID / profile gate | Who are you? (profile step) | Save profile / Continue | Picture initials or link; typed-name prefill only | App/site branding as default name/picture | Consent/home with chosen name |
| backup | After create/register | Save your backup | Save your backup | Recovery-code check, optional password collapsed, Do this later quiet | Re-offering after saved; two-passkey framing | Reminder clears; return to sheet/app/home |
| home | Signed in, direct /auth | Your Hypersnap ID | Manage your Hypersnap ID | Switch account secondary, Lock quiet, backup reminder only when unsaved | Create door, chooser, consent asks | Settings or switch |
| settings | Manage / Connected apps & devices | (account name) | The opened section's action | Profile, Backup, Connected apps & devices, Passkeys and recovery — each collapsed; passkey cards name synced/device, added, last used, inline Rename (local label, provider rename never promised), Remove confirm (local forget, current passkey blocked until another added), Add a passkey; overflow renew/remove per card; history collapsed | Scoped-access as separate species; giant duplicate buttons; create-ID | Result note in place; counts include every active grant |
| terminal | Done / removed / renewed / cancelled / expired / error | Done / Access removed / Access renewed / plain error | Return to <app> / Close | Effective expiry/status stated | Cancel after a completed result; create/chooser; silent reissue after remove | App receives exact status; nothing released on cancel/expire |

## Regression contract

Harness asserts, per intent: headline, primary label, and that
forbidden affordances are not visible (offsetParent null or
inside a closed details). Renew is the canary: locked renew
shows account + app + permission + requested end, Unlock
primary, Wrong account? collapsed, and no Create text visible
anywhere in the sheet.

Scoped consent with `actingFor.mode:"agent"` leads with author, selected/authenticated sponsor, and operator, treats requested sponsor names as context not proof, and says it will not publish as the sponsor; `self` says publish for me. See [acting-for.md](acting-for.md).

SDK permission consent stays bound to the selected account. To use another
ID, cancel and start the explicit account chooser from the app. A signer is
bound to its proven caller origin and custody. A different origin or browser
can require a new signer even for the same app name. Never reuse an origin's
signer or grant for an unverified domain alias. Covered live signers at the
same proven origin are reused, including after an app-name change.
