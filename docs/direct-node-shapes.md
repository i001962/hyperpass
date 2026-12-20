# Direct node REST shapes, captured Dec 20 2026 (slice 0)

validateMessage only, harness-built bytes, no submit, no mint.

- POST /v1/validateMessage, application/octet-stream, network-2 cast
  to hst0.schmidtiest.xyz: 200 {"valid":true,"message":{...,
  "network":"FARCASTER_NETWORK_TESTNET",...}}
- Same bytes to hypersnap.castrater.xyz: 200 {"valid":false,...}
- Network-1 cast: valid:true on both hosts (testnet accepts mainnet
  network stamp in validate; do not rely on it).
- Garbage bytes: 400 text/plain "Invalid protobuf data: Unable to
  decode message".
- GET hst0 /v1/nativeRegistration: 200 {active, anchorBlockHash
  0x-prefixed, anchorBlockHeight, anchorWindow 1024,
  firstNativeFid "4294967296", minDifficultyBits 22, nextBlock}.
- GET /v1/signersByFid?fid=: 200 {signers:[], gaslessSignerCount,
  gaslessSignerLimit, currentUserNonce}; signer entries carry
  0x-prefixed key and MESSAGE_TYPE_* scope strings (adapter maps).
- GET /v1/nativeAccount?custody=0x000...0: 400 JSON {error:
  "Native registration lookup failed", error_detail: "...native
  account not found..."}.

Unknown until first real direct submit: success body, duplicate and
rate_limit strings. Client maps duplicate/already-exists to success
and 429/rate_limit to the existing countdown retry; first Kevin tap
captures the real strings.
