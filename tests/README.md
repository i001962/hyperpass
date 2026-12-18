# Hyperpass test harness

Real pages in headless Chromium, virtual passkey authenticator, mocked
relay and node. No network, no real FID, 4-bit proof of work.

Run from this directory:

    npm i
    npx playwright-core install chromium-headless-shell
    node run.mjs

Covers FTUE doors, account creation, registration submit, storage sanity.
Next: connect consent, silent post exactly once, revoke, switch, stranded UA.
