# Site storage and resolution: modular interface

Goal: self-sovereign site storage/resolution. Croptop/IPFS now,
Quilibrium/QNS later, no identity migration either way.

## Pointer

The FID profile URL (Hypersnap `USER_DATA_TYPE_URL`, type 5) is the
phone-book pointer: FID -> https URL. Default is the user's own
site: FTUE starter publish sets it to `https://<k51>.crop.top/`
automatically when the profile link is empty, verified by node
readback. An existing link is never overwritten automatically; it
is editable in Hyperpass Settings to any https link, and the Site
section's one-tap "Use this site as your profile link" points it
back at the known site. Discovery is one node read:
`GET /v1/userDataByFid?fid=<fid>`, read the URL message.

## Resolver interface

A resolver maps a site name to (a) current content CID/record and
(b) an https URL a browser can open. Implementations:

- Croptop/IPFS (now): name is the IPNS k51, record signed by the
  site Ed25519 key (ML-DSA co-sign when bound), content is a
  planet.json folder on IPFS, URL is `https://<k51>.crop.top/`.
  Publish = sign record + host push; adopt = import site key.
- QNS/Quilibrium (later, not built): name resolves through QNS to
  QStorage content; URL is whatever https gateway serves it. The
  profile pointer just changes value; FID, passkey, scopes, and
  composer consent do not change.

Rules that keep the swap cheap:

- Profile URL is always a plain https URL, never a
  resolver-specific scheme in user data.
- Site key export (PEM) is the graduation path between hosts;
  scoped publish delegation never exposes it to apps.
- Adopted/updated state derives live from host/record signals and
  local user marks only. No server-side record of which other app
  a user adopted in.
- planet.json/IPFS folder stays the portable content format until
  a QNS publish path proves the same folder round-trips.
