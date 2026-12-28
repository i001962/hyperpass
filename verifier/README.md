# Verify an action without running the Hyperpass app

Use this Node 22+ entry point for ordinary scoped delegate actions. Copy `verifier/index.mjs`, its TypeScript declaration and the repository's `consent.js` with their relative paths and license preserved. No network calls, package install, private keys, account UI or Hyperpass hosting are required. Run `node --test verifier/test.mjs` from the repository root.

## Integration contract

```ts
import { createVerifier } from "./verifier/index.mjs";

const authorize = createVerifier({
  resolve: readCurrentAuthorizedGrant,
  consume: claimActionOnce,
});

const receipt = await authorize({
  signerId: request.signerId,
  action: request.signedAction,
  expected: {
    app: policy.app,
    item: policy.item,
    fid: policy.ownerFid,
    can: "publish",
    digest: digestOfContentToPublish,
  },
});
```

The two callbacks are the operator's responsibility. Choose your own storage and trust policy.

1. **resolve** reads an independently authorized public grant from your trusted registry using the lookup tuple. Return `{ state: "active", revision, grant }` only after authenticating the issuer and establishing the current authorization, including any required sponsor and author. Use `Consent.publicDelegateGrant` to remove private seed material before storing the record. Never accept a grant supplied by the requester as proof of current authority.
2. **consume** must atomically verify that the revision is still current, the authorization is active and unexpired, and the replay key is unused. Claim that key with a uniqueness constraint shared by all workers. Retain claims at least through the action acceptance window including clock skew. Return `"accepted"` only on commit, otherwise `"replay"`, `"revoked"` or `"unavailable"`. Couple claim and work enqueueing in a transaction when lost jobs matter.
3. Derive the expected capability, resource and digest independently of the submitted action. Use the same content serialization on both sides. Treat every exception as denial. Retry availability failures with a current registry read.

The receipt contains no signer seed and is a local decision record, not a portable authorization token. This helper requires online access to your own current policy store even though the hosted Hyperpass service can be offline. A cached record cannot guarantee early revocation. Wallet attestations and anchor updates require their specialized checks in [the verifier reference](../docs/verifier.md). This entry point refuses those grants.
