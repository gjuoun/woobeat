# Control API (draft)

The local control surface the future NSH frontend will drive. This round it is a
draft document plus **one implemented endpoint**, `GET /healthz`. Everything else in the
table below is a proposal, not code.

## Transport

- **Default (this round): HTTP on `127.0.0.1:9127`.** Chosen because it is
  curl-debuggable, works the same on every platform, and is trivial for a Tauri /
  NSH webview frontend to consume.
- **Recorded alternative: a unix socket** (e.g. `/tmp/labctl.sock`). No port
  conflicts, and filesystem permissions are the access control. Not chosen yet
  because the frontend story is unproven; it stays a documented option until
  someone decides (see the plan's open question).
- Binding is loopback-only. `labctl serve -addr` can override the address, but
  exposing this API beyond localhost is not supported.

## Endpoints

| Method + path | Status | Behaviour |
|---|---|---|
| `GET /healthz` | **implemented** | `200 {"status":"ok"}`; other methods get `405` with `Allow: GET` |
| `GET /status` | draft | interface name, tunnel state, peer handshake age, bytes in/out, split-rule count |
| `POST /up` | draft | body: `{"config":"<path>"}`; idempotent; needs the daemon to hold privileges |
| `POST /down` | draft | tears down whatever `/up` brought up |
| `GET /peers` | draft | peer list from the last IpcGet (redacted keys) |
| `PUT /peers` | draft | add/replace a peer without restarting the interface |

Unknown paths return `404` with a JSON error body, never an HTML page.

## Authentication (draft)

Loopback HTTP is reachable by any local process, so the draft is:

- On first start, `labctl serve` writes a random 32-byte token to
  `~/.config/woobeat/token` (mode `0600`).
- Clients send `Authorization: Bearer <token>`.
- Missing/incorrect token → `401` with a JSON error body.
- `GET /healthz` stays unauthenticated: it must be usable as a liveness probe
  by the supervisor.

None of this is implemented yet; the token file and check land with the first
mutating endpoint.

## Error shape

```json
{"error":"unknown endpoint: /nope (see docs/control-api.md)"}
```

Every response is JSON with `Content-Type: application/json`; responses end with a
newline so `curl` output stays readable and greppable.

## Why not a full CRUD API this round

The acceptance criterion is "one runnable health check plus a written interface
definition". Mutating endpoints need the privilege story solved first (`up` is
root-only, while `serve` is not), and that decision belongs with the daemon design, not
with a skeleton.

## Implementation status

| Piece | State |
|---|---|
| `GET /healthz` | implemented in `internal/api/server.go`, covered by `internal/api/server_test.go`, exercised end to end by the healthz smoke script (`labctl serve` → curl → stop) |
| everything else in the endpoint table | draft only — no handlers exist, and `labctl serve` exposes nothing but `/healthz` |
| bearer token | draft only — no token file is written yet, so the API is unauthenticated and loopback-only |

## Relationship to the coordination plane

This local control API (`labctl serve` on loopback `127.0.0.1:9127`) is separate from
the coordination plane documented in `docs/coord.md`. The coordinator is a TLS,
intranet-bound server surface hosted by `labctl srv` with its own bootstrap/node
token checks; it does not reuse this API's port, transport assumptions, or draft
bearer-token scheme, and this API does not proxy coordinator endpoints. Everything
above in this document remains a draft unchanged by the coordinator work.

