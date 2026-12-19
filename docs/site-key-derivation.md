# Site key derivation (experimental, branch site-ipns-hello)

Status: experiment. Not wired to real bundles, passkeys, or publishing.
Label and index are still free to change on this branch. Once real users
derive sites from them, they are forever.

## Two branches, one seed

Root material is the bundle entropy, the same material behind the
recovery phrase. One recovery restores both branches.

Branch A, existing and unchanged:

    entropy -> BIP39/BIP32 -> custody secp256k1 -> owns FID
                                              -> KEY_ADD -> disposable app signers

Branch B, new:

    entropy -> HKDF-SHA256, info "hyperpass/site/ipns/v1/0"
            -> 32 byte Ed25519 seed
            -> public key wrapped as libp2p-key CID
            -> IPNS name (k51...)

HKDF parameters: SHA-256, salt empty, info is the UTF-8 label above,
output 32 bytes. Index 0 is the first site; /1, /2 for later sites.

The site key is long-lived and owns the IPNS title. It must never be a
disposable app signer: signer revocation or expiry would freeze the site
address, and the consent meaning is different.

## IPNS record

Record data is DAG-CBOR map with keys TTL, Value, Sequence, Validity,
ValidityType, in that order. Signature is Ed25519 over the bytes
"ipns-signature:" followed by the CBOR data. ValidityType 0 means
Validity is an RFC3339 timestamp. TTL is nanoseconds.

Anyone can relay a signed record. Nobody can forge or move it without
the site key. A host can pin content and republish records; it cannot
change where the name points.

## Limits, stated plainly

- No rotation under the same IPNS name. The name is the key. Rotation
  means a new name plus a signed redirect from the old one.
- Records expire and need republishing to stay resolvable.
- Imported custody-only accounts have no entropy to derive from. Later
  work: generate a site seed and seal it in the bundle. Recovery story
  is weaker there and must say so.
- Compromise of the recovery phrase endangers FID and site together.
  Same root, same blast radius. That is the trade for one recovery.

## Test vectors

See site-key-vectors.json. Test entropy only, published on purpose.
Anyone holding it can move the demo site. Never use it for anything real.
A client that cannot reproduce the vectors is wrong.
