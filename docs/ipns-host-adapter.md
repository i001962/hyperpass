# Generic IPNS host adapter

The Worker IPNS surface in Hyperpass. The Worker holds no IPNS
keys and signs nothing: the caller signs, the Worker verifies
and relays. (Browser-side anchor signing with a sealed main
item is `docs/anchor-grant.md`; Settings renew/revoke posts
superseding anchor records to `/api/ipns-record`.) No host, tuple, or header names are
baked in; deployment config supplies them. Unset host fails closed
(501), never an open proxy. Worker-only; the self-host relay has
no adapter.

## Routes

- `POST /api/ipns-record` `{name, record}` — verify a signed IPNS
  record against the Ed25519 key inside its k51 name (value
  `/ipfs/…` or `/ipns/…`, sequence, validity within 90 days),
  store it (sequence must increase), push to delegated routing.
  Daily cron re-pushes stored records while valid.
- `GET /api/ipns-record/<name>` — `{name, published, value,
  sequence, validity}` or `{name, published:false, sequence:0}`.
- `POST /api/ipns-host/push` — multipart `file:<path>` /
  `block:<path>` parts plus headers `X-Ipns-Name`, `X-Ipns-Cid`,
  `X-Ipns-Seq`, `X-Ipns-Time`, `X-Ipns-Sig` (base64 Ed25519 over
  the configured tuple), optional `X-Ipns-Record`, and opaque
  extras `X-Ipns-Binding`, `X-Ipns-Sig-Extra`,
  `X-Ipns-Succession` forwarded untouched for the host to verify.
- `GET /api/ipns-host/keys/<name>` — host key lookup; host 404
  normalizes to `{found:false, sequence:0}`.

## Config (deployment vars, not committed values)

| Var | Meaning |
|---|---|
| `IPNS_HOST_BASE` | https origin of the host; unset disables push/keys |
| `IPNS_HOST_PUSH_PATH` | default `/push` |
| `IPNS_HOST_KEYS_PATH` | default `/keys/{name}` |
| `IPNS_HOST_PUSH_TEMPLATE` | signed tuple template; `{domain}` `{name}` `{cid}` `{seq}` `{time}`; default `ipns-host-push\n{domain}\n{name}\n{cid}\n{seq}\n{time}` |
| `IPNS_HOST_BINDING_PREFIX` | optional; signed payload becomes prefix ‖ sha256(binding) ‖ tuple |
| `IPNS_HOST_HEADER_PREFIX` | header prefix sent to host, default `X-Ipns-` |
| `IPNS_HOST_MAX_PUSH` | byte cap, default 8 MiB, max 64 MiB |
| `IPNS_ROUTING_BASE` | delegated routing base, default `https://delegated-ipfs.dev/routing/v1/ipns/` |

The tuple template and header prefix must match the host
byte-for-byte or every push fails signature verification at the
host. Test against the real host before relying on a deployment.

## Threat model

Record/push signature is the authorization: only the key inside
the name can move the pointer or push content for it. Sequence is
monotonic in storage. The relay verifies the push signature
before forwarding so it is not an open upload proxy; the host
re-verifies everything, including opaque extras. Push time must
be within 10 minutes. Content is capped by size and file count.
