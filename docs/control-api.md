# Control API

Current control surfaces, as implemented and documented for Wave 5. There are four
distinct surfaces; they do not share a port or a credential:

| Surface | Where | Auth |
|---|---|---|
| Local health check (`labctl serve`) | plain HTTP, loopback `127.0.0.1:9127` by default | none |
| Coordinator protocol (`labctl srv`) | TLS on the intranet `coord.listen` address | bootstrap or node token (Bearer) |
| Coordinator Admin API (`labctl srv`) | same TLS listener as the coordinator protocol | admin token (Bearer) |
| `labctl status` | local CLI, reads the local state file | none (local file access) |

All HTTP responses below are JSON (`Content-Type: application/json`). Error bodies use
the coordinator style `{"error":"..."}` unless noted otherwise: `401` unauthorized,
`400` invalid request, `404` not found, `405` method not allowed (with `Allow`).
The `serve` health endpoint and unknown-path handling have their own exact bodies,
noted in their sections.

## Local health check: `labctl serve`

`labctl serve [-addr host:port]` runs the local control API (default
`127.0.0.1:9127`, plain HTTP, intended for loopback) and exposes exactly one endpoint.
It does not proxy or serve coordinator endpoints; those live on the `labctl srv` TLS
listener. Note the coordinator listener (`labctl srv`) also registers `GET /healthz`
with the same `{"status":"ok"}` response (no auth), so `/healthz` exists on both
listeners; every other coordinator path is coordinator-only.

### `GET /healthz`

- Auth: none. It is a supervisor liveness probe.
- Response `200`:

```json
{"status":"ok"}
```

- Other methods: `405` with `Allow: GET` and `{"error":"method not allowed"}`.
- Unknown paths on this listener: `404` with
  `{"error":"unknown endpoint: <path> (see docs/control-api.md)"}`. There are no other
  endpoints on `serve`: no `/status`, `/up`, `/down`, or `/peers` HTTP routes.
  Local state is reported by the `status` CLI instead (below); tunnel lifecycle stays
  with `labctl up` / `labctl down` / `labctl srv`.

## Coordinator protocol endpoints

Hosted by `labctl srv` on the TLS intranet listener (`server.coord.listen`; see
`docs/coord.md` for the binding rules and certificate pinning). Auth is
`Authorization: Bearer <token>`; a missing or malformed header is `401`.

### `POST /v1/register` — bootstrap, once

- Auth: a one-time bootstrap token from `server.coord.bootstrap-tokens-file`.
- Request:

```json
{"name":"alice","public_key":"<base64-public-key>"}
```

- Response `201` when the node is created (`200` on an idempotent re-register):

```json
{"name":"alice","allowed_ip":"10.191.0.2/32","node_token":"<issued-node-token>","created":true,"snapshot":{"version":7,"server":{"public_key":"<base64-server-key>","endpoint":"203.0.113.10:51820","tunnel_addr":"10.191.0.1","pool":"10.191.0.0/24","dns_suffix":"woobeat"},"peers":[{"name":"alice","public_key":"<base64-public-key>","allowed_ip":"10.191.0.2/32"}],"dns":{"alice":"10.191.0.2"}}}
```

- Errors: unknown or already-used bootstrap token → `401`
  `{"error":"unauthorized"}`; malformed body or invalid name/key → `400`
  `{"error":"invalid request"}`; pool exhausted → `507` `{"error":"pool exhausted"}`.
- The client persists `node_token` to `coordinator.node-token-file` and uses it for
  the endpoints below. The server stores only token hashes.

### `GET /v1/snapshot` — node credential plus ETag

- Auth: the node token issued by `POST /v1/register`.
- Optional `If-None-Match: <etag>` request header.
- Response `200` with an `ETag` header and the full snapshot body (same `snapshot`
  shape as in the register response above), or `304 Not Modified` with no body when
  the presented ETag matches the current snapshot version. Clients poll every 10s and
  keep their current config on `304`.
- Wrong or missing node token → `401` `{"error":"unauthorized"}`.

### `PUT /v1/endpoints` — report endpoint candidates

- Auth: the node's own node token. Only the token's bound node is updated; names in
  the request body are ignored.
- Request:

```json
{"endpoints":["192.168.1.21:51820"]}
```

- Response `200`:

```json
{"updated":true,"version":7}
```

  `updated` is `false` (and `version` unchanged) when the normalized candidate set
  is identical to the stored one. Invalid candidates → `400`
  `{"error":"invalid endpoints"}`.

## Admin API

Hosted on the same `labctl srv` TLS listener as the coordinator protocol. The Admin
API is **disabled unless `server.coord.admin-token-file` is configured**: when it is not
set, both endpoints return `404`. When set, the file holds the admin token (operator
only, mode `0600`) and requests authenticate with `Authorization: Bearer <token>`.
The admin token is a separate credential from the bootstrap and node tokens and is
not accepted by `POST /v1/register`, `GET /v1/snapshot`, or `PUT /v1/endpoints`.
Missing or wrong admin token → `401` `{"error":"unauthorized"}`.

### `GET /v1/nodes` — list registered nodes

- Auth: admin token (Bearer). No request body.
- Response `200`:

```json
{"nodes":[{"name":"alice","public_key":"<base64-public-key>","allowed_ip":"10.191.0.2/32","endpoints":["192.168.1.21:51820"]}],"version":7}
```

  `nodes` carries the registered nodes with their allocated `/32` (`allowed_ip`);
  `endpoints` is omitted for a node that has reported none. `version` is the current
  snapshot version.

### `DELETE /v1/nodes/{name}` — remove a node

- Auth: admin token (Bearer). No request body; `{name}` is the registered node name.
- Removes the node from the coordinator registry (persisted in
  `server.coord.state-file`) and **advances the snapshot version**, so the next
  snapshot ETag differs and polling clients converge on the reduced peer set. The
  deleted node's token no longer authenticates coordinator endpoints.
- Response `200`:

```json
{"removed":true,"version":8}
```

- Unknown node name → `404` `{"error":"not found"}`.

## Local status CLI: `labctl status`

`labctl status` is read-only and local: it reads the state file written by `labctl up`
(`/tmp/woobeat-state.json`) or `labctl srv` (`/tmp/woobeat-server-state.json` server
state) and prints, per recorded tunnel:

- mode (client or server, as recorded in state)
- interface name
- carrier (`kernel` or `userspace`)
- pid of the tunnel process
- listen port, as recorded in state (absent/0 when the port was kernel-chosen)
- per-peer WireGuard state where the carrier exposes it

For the **kernel** carrier, peer state comes from the device: handshake age (time since
the peer's last handshake) and transfer counters (bytes received / sent). For the
**userspace** carrier the device counters are not available, so the handshake field is
printed as `unavailable` rather than estimated. Example (illustrative):

```text
mode: client
interface: woobeat0
carrier: kernel
pid: 12345
listen-port: 51820
peer <base64-public-key>  handshake: 12s ago  rx: 102400  tx: 204800
```

`labctl status` makes no HTTP call: it does not talk to `labctl serve` and does not
contact the coordinator, so it also works while the coordinator is unreachable. With
no recorded state file, it reports that no tunnel state was found and exits non-zero.

## Boundaries

- `labctl serve` is health-check only; it has no mutating endpoints and no token file.
  Mutations happen through the coordinator protocol (registration) and the Admin API.
- Coordinator and Admin endpoints are TLS-only and intranet-bound
  (`server.coord.listen`); see `docs/coord.md` for the hard binding rules.
- There is no `PUT /peers`, `/up`, or `/down` HTTP API. Tunnel lifecycle is the
  `up` / `down` / `srv` CLI; peer membership changes go through
  `POST /v1/register` and `DELETE /v1/nodes/{name}`.
