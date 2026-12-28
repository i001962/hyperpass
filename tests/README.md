# Test Hyperpass

From the repository root with Node 24, run `npm --prefix tests test` for release consistency, signed-manifest interoperability, Pako, recovery, product packaging, optional services and the verifier. This requires no install.

For the real Chromium harness use a test-only install.

```sh
npm install --prefix tests --ignore-scripts
tests/node_modules/.bin/playwright-core install chromium-headless-shell
npm --prefix tests run test:browser
```

The harness uses virtual passkeys and a mocked relay and node. It creates no live FIDs. Run the Worker suites with `npm ci --prefix cloudflare`, `npm --prefix cloudflare test` and `npm --prefix cloudflare run build`.

See [release checks](../docs/releases.md) for refreshing pins and signing.
