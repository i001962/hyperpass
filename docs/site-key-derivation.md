# Site key derivation (experimental, branch site-ipns-hello)

Status: experiment. The auth UI shows the derived site name read-only
after unlock. Nothing is signed or published from the UI yet. Labels
and indexes are still free to change on this branch. Once real users
derive sites from them, they are forever.

## Three branches, one seed

Root material is the bundle entropy, the same material behind the
recovery phrase. One recovery restores all three branches.

Branch A, existing and unchanged:

    entropy -> BIP39/BIP32 -> custody secp256k1 -> owns FID
                                              -> KEY_ADD -> disposable app signers

Branch B, the site title:

    entropy -> HKDF-SHA256, info "hyperpass/site/ipns/v1/0"
            -> 32 byte Ed25519 seed
            -> public key wrapped as libp2p-key CID
            -> IPNS name (k51...)

Branch C, the post-quantum co-signer:

    entropy -> HKDF-SHA256, info "hyperpass/site/mldsa/v1/0"
            -> 32 byte ML-DSA-65 seed
            -> FIPS 204 key generation
            -> ML-DSA-65 keypair (public key 1952 bytes)

HKDF parameters for B and C: SHA-256, salt empty, info is the UTF-8
label above, output 32 bytes. Index 0 is the first site; /1, /2 for
later sites, and the same index names the same site in both branches.

Ed25519 holds the title because its 32 byte public key inlines into
the IPNS name. ML-DSA-65 cannot do that job. It is the insurance:
bound to the title now, while both keys are trustworthy, so a future
verifier can demand the ML-DSA signature after Ed25519 falls.

The site keys are long-lived and own the IPNS title. They must never
be disposable app signers: signer revocation or expiry would freeze
the site address, and the consent meaning is different.

## IPNS record

Record data is DAG-CBOR map with keys TTL, Value, Sequence, Validity,
ValidityType, in that order. Signature is Ed25519 over the bytes
"ipns-signature:" followed by the CBOR data. ValidityType 0 means
Validity is an RFC3339 timestamp. TTL is nanoseconds.

Anyone can relay a signed record. Nobody can forge or move it without
the site key. A host can pin content and republish records; it cannot
change where the name points.

## Site binding

The binding ties branch C to branch B. It is a CBOR map with integer
keys:

    1: payload, itself a CBOR map:
         1: version (1)
         2: Ed25519 title as libp2p-key CID bytes (40 bytes)
         3: "ML-DSA-65"
         4: ML-DSA-65 public key (1952 bytes)
         5: created, unix seconds
         6: sequence
    2: Ed25519 signature (64 bytes)
    3: ML-DSA-65 signature (3309 bytes)
    4: previous ML-DSA-65 signature (3309 bytes, rotation only)

Rotating the ML-DSA key increments the sequence, and the previous
ML-DSA key co-signs the new payload in outer key 4. Sequence 1 has no
previous signature; sequence above 1 requires one. That is how a host
that trusted the old key follows the rotation to a derived key.

Both signatures cover the same transcript: the domain string
"croptop-site-binding-v1", a zero byte, then the payload bytes. The
ML-DSA signature also carries that domain as its FIPS 204 context.
The domain string is part of the signed bytes in the binding format
site hosts already use; it is wire compatibility, not branding.

With deterministic ML-DSA signing, the whole binding regenerates
byte for byte from the entropy alone, given the same created and
sequence values. Hedged signing produces different bytes that verify
the same way. Either is valid; the vectors pin the deterministic form.

No ML-DSA implementation is bundled with Hyperpass yet. site-mldsa.js
takes an injected FIPS 204 implementation with the noble
post-quantum shape. Key generation from a 32 byte seed is
standardised, so any conforming implementation derives the same
public key.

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
