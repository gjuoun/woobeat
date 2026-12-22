# Coordinator (intranet only)

The coordinator is an optional control plane hosted beside the egress node by
`wooctl srv`. It replaces hand-copied peer entries with one-time registration and a
short-poll snapshot. The data plane is unchanged: clients still run stock WireGuard,
and the server still forwards and isolates peers the same way.

It is **intranet-only by construction**. The HTTP endpoints speak TLS on a literal
intranet interface address; there is no public exposure, no port-forwarding mode and no
fallback to a wildcard listener. See the hard binding rules below.

## Architecture

```text
intranet only (TLS, pinned certificate)                  public WireGuard UDP
+----------------+  POST /v1/register (bootstrap token, once)  +--------------------+
| wooctl up      | -------------------------------------------> | wooctl srv         |
|  (client node) |  GET /v1/snapshot (node token, ETag, 10s)     |  coord.listen :8443|
|  node.token    | <------------------------------------------- |  coord.state-file  |
|  cache-file    |  200 snapshot or 304 Not Modified             |  kernel/WG :51820  |
+----------------+                                               +---------+----------+
                                                                           | egress eth0
```

The coordinator allocates one host address from `server.pool` per registered node (`/32` for an IPv4 pool, `/128` for an IPv6 pool) and hands the
node its WireGuard credentials in the snapshot. The server-side state file keeps only
token hashes; plaintext tokens exist only in the admin's bootstrap file and the client's
node-token file.

## Protocol endpoints

### `POST /v1/register` — bootstrap, once

- Authenticated with one bootstrap token from `coord.bootstrap-tokens-file`.
- A token is valid for exactly one successful registration and is invalidated
  immediately on use. The server records its hash in `coord.state-file`, so reuse
  after a restart is still refused.
- On success the server issues a node credential (node token) and returns the node's
  first snapshot. The client writes the node token to `coordinator.node-token-file`.
- Unknown, already-used or missing bootstrap tokens are rejected with an
  authentication error; no node is created.

### `GET /v1/snapshot` — node credential plus ETag

- Authenticated with the node token from registration, not with a bootstrap token.
- Returns the node's current credentials (its allocated `/32`, server public key,
  `server.public-endpoint`, tunnel CIDR) with an `ETag` header.
- A conditional request whose `If-None-Match` matches the current ETag gets
  `304 Not Modified` with no body; the client keeps its current config. A changed
  snapshot returns `200` with the new ETag.
- Clients poll every **10s**. Polling is read-only and does not change the client's
  tunnel route table.

## Intranet binding rules

These rules are hard requirements, not deployment advice:

- `coord.listen` must be a literal IP address of an intranet NIC, written as
  `<ip>:<port>` (for example `192.168.1.10:8443` or a ULA address).
- Wildcard listeners `0.0.0.0` and `::` are forbidden.
- Public/global unicast IP addresses (including IPv4-mapped IPv6 forms), multicast
  addresses, host names and any listener reachable through NAT or port forwarding
  are forbidden and rejected at config load.
- Allowed bind addresses are RFC1918 (`10/8`, `172.16/12`, `192.168/16`), IPv6 ULA
  (`fc00::/7`), link-local unicast, and loopback. Loopback (`127.0.0.1` / `::1`) is
  accepted only for local debugging on the same host; it is not a production
  binding and does not serve other nodes.
- The coordinator endpoint is TLS-only and separate from the WireGuard UDP port. Do
  not publish it on the public interface.

## TLS: self-signed certificate and fingerprint pinning

The coordinator serves a self-signed certificate; there is no CA enrollment step.

1. At startup `wooctl srv` prints the certificate fingerprint as
   `cert-sha256: <64 lowercase hex digits>` (SHA-256 of the DER-encoded SubjectPublicKeyInfo (SPKI) of the certificate, not of the whole certificate DER).
2. Put that exact value in the client's `coordinator.tls-fingerprint`. The client
   accepts the TLS connection only when the presented certificate matches this pin;
   system CA trust and hostname validation are not used as a substitute.
3. When the certificate is replaced or regenerated, its fingerprint changes. Update
   every client's `tls-fingerprint` in the same change window as the server rollover;
   clients still pinned to the old value fail the connection loudly instead of
   trusting the new certificate.

The all-zero 64-hex value in `configs/coordinator.yaml.example` is a placeholder and
must be replaced with the value `wooctl srv` prints.

## Server configuration

`configs/server.yaml.example` carries the block commented out inside the
`server:` section so the server sample keeps its existing shape. Remove the
leading `# ` from the coord-example lines to enable the coordinator:

```yaml
server:
  public-endpoint: 203.0.113.10:51820
  pool: 10.191.0.0/24
  coord:
    listen: 192.168.1.10:8443
    bootstrap-tokens-file: /etc/woobeat/bootstrap.tokens
    state-file: /var/lib/woobeat/coord-state.json
```

`public-endpoint` and `pool` are `server:` keys (the same level as `egress`);
the remaining fields live under `server.coord:`. Putting
`public-endpoint`/`pool` under `coord:` is rejected as an unknown key.

Fields:

- `coord.listen` — intranet IP literal plus port the coordinator listens on, subject
  to the binding rules above. This is the TLS control endpoint, not the WireGuard UDP
  port.
- `coord.bootstrap-tokens-file` — path to the pre-provisioned bootstrap tokens, one
  token per line. The file must be mode `0600`: `wooctl srv` refuses to read a
  group/other-readable token file (fix with `chmod 600`). Every token works once
  and is invalidated after use.
- `coord.state-file` — persistence file for consumed bootstrap token hashes, issued
  node token hashes and name-to-`/32` allocations. It stores hashes only, never
  plaintext tokens, and must be mode `0600`. Keep it across restarts so one-time
  tokens stay spent.
- `coord.admin-token-file` (`server.coord.admin-token-file`) — path to the operator
  admin token file (mode `0600`, enforced on read the same way as the bootstrap
  tokens file) for the Admin API below. Optional: when unset the Admin API
  endpoints return `404`.
- `server.public-endpoint` — WireGuard `host:port` that registering clients are told
  to dial over UDP (usually the server's public address and `interface.listen-port`).
  This is a `server:` key, not a `server.coord:` key.
- `server.pool` — a single-family IPv4 or IPv6 CIDR from which the coordinator
  allocates one host address per node (`/32` for IPv4, `/128` for IPv6). It must
  lie inside the tunnel CIDR served by the interface and must not overlap the
  server's own tunnel address. This is a `server:` key, not a `server.coord:` key.
- `coord.expose-endpoints` — when true, stored node endpoint candidates are
  included in snapshots (`false` by default; endpoints stay stored but hidden).
  Required, with `coord.direct-peers`, for direct connections.
- `coord.direct-peers` — server authorization for LAN direct connections:
  copied into every snapshot as `Snapshot.direct_peers` (`false` by default).
  Clients must not use peer endpoints unless this is true. See
  "Direct connections (LAN)" below.
- `server.coord.relay-pairs` — unordered node-name pair whitelist for hub
  relay (`- [alice, bob]`; empty/absent by default = off, 默认关,
  restart-required/重启生效). Server-only: effective only in the server nft
  forward chain, never copied into snapshots, and clients need no change.
  See "Hub relay" below.

Leaving out the `coord` block keeps the static-peer server behaviour; the two are
not silently interchangeable at runtime.

## Client configuration

`configs/coordinator.yaml.example` is the coordinator-enabled client template.
The `coordinator` section has eight fields:

- `coordinator.url` — `https://<intranet-ip>:<port>`, matching the server's
  `coord.listen`. It must be the same pinned TLS endpoint, not a public URL.
- `coordinator.name` — stable node name. It becomes the peer name on the server and
  the DNS name `<name>.<server.dns-suffix>`; keep it unique and do not change it after
  registration.
- `coordinator.tls-fingerprint` — the `cert-sha256` value printed by `wooctl srv`
  (64 lowercase hex digits), used for certificate pinning as described above.
- `coordinator.bootstrap-token-file` — path to the single-use bootstrap token
  provisioned by the admin (mode `0600`, enforced on read: the client refuses a
  group/other-readable file). It is read only for the first registration and is
  never rewritten by the client.
- `coordinator.node-token-file` — where the client persists the node token issued by
  `POST /v1/register` (`0600`, written atomically; the mode is also enforced when
  the file is read back on later starts). It is reused on later starts; the client
  never logs it. The server stores only its hash.
- `coordinator.cache-file` — last successful snapshot plus its ETag (`0600`). Used
  for **cache cold start**: on process start the client applies this cached snapshot
  immediately so a previously registered node can come up while the coordinator is
  temporarily unreachable, then retries the 10s poll. If there is no cache yet, a cold
  start requires a successful register/snapshot before the tunnel can be configured.
- `coordinator.advertise-endpoints` — opt in to reporting this node's endpoint
  candidates to the coordinator (`false` by default; turning it off withdraws
  candidates advertised by an earlier run). Required for direct connections.
- `coordinator.direct-peers` — opt in to building LAN direct peers for peers
  whose endpoints an authorized snapshot carries (`false` by default).
  Required, with the other three switches, for direct connections. See
  "Direct connections (LAN)" below.

The client polls `GET /v1/snapshot` every 10 seconds with its node token and
`If-None-Match`; `304` means keep the current snapshot, `200` replaces the cache.
Tunnel routes for the tunnel CIDR stay stable across snapshot updates and are not
hot-edited per allocated address.

Static fallback condition: YAML `peers` / `interface.addresses` are used only when
the configuration has **no** `coordinator` section (the existing static behaviour).
A config with a `coordinator` section does not silently fall back to hand-written
peers or addresses: it uses the cached snapshot when available, and otherwise fails
with an explanation if the coordinator is unreachable and no node token or cache
exists.

## Direct connections (LAN)

By default clients form a hub-and-spoke tunnel: each client dials the server,
and the server's peer-to-peer drop rules keep clients isolated from each other
(resolvable is not reachable). Direct connections are a **LAN-only, opt-in
exception** to that shape (separate from the server-enforced Hub relay
below): an authorized client builds a direct WireGuard peer
for another client and traffic between those two nodes flows directly on the
LAN instead of through the server.

### All four switches must be on

Direct connections require **both ends to opt in** — all four switches below
must be enabled. If any one is off, no direct peer is created and the default
hub-and-spoke isolation applies unchanged:

| Switch | Where | Effect |
| --- | --- | --- |
| `advertise-endpoints: true` | client `coordinator:` | This node reports its endpoint candidates to the coordinator. |
| `expose-endpoints: true` | server `coord:` | The server includes stored node endpoints in snapshots. |
| `direct-peers: true` | server `coord:` | Server authorization: copied into every snapshot as `Snapshot.direct_peers`. |
| `direct-peers: true` | client `coordinator:` | This client may act on snapshot authorization and build direct peers. |

When the server has authorized direct connections (`direct-peers` +
`expose-endpoints`), this client has `direct-peers` on, and a snapshot carries
a peer's endpoints (`direct_peers: true` plus that peer's `endpoints`), the
client creates a direct peer for that peer: the peer's public key, its
allocated `/32` as `allowed-ips`, and the chosen endpoint candidate. Per peer,
`advertise-endpoints` must be on for the *target* node as well, or its
endpoints never reach the snapshot. A client must not use peer endpoints from
a snapshot whose `direct_peers` authorization is absent or false.

```yaml
# client (coordinator:)                # server (coord:)
advertise-endpoints: true              expose-endpoints: true
direct-peers: true                     direct-peers: true
```

### Candidate selection

- **Same subnet wins**: a candidate endpoint on the same subnet as this
  node's LAN address is preferred over candidates on other subnets.
- Candidates are the target node's advertised interface addresses at its
  WireGuard listen port, as carried in the snapshot (already filtered to
  advertiseable unicast addresses); the client picks one candidate and the
  failure rules below decide how long that pick is kept.

### Failure fallback

A direct peer is kept only while it keeps handshaking. On any of these three
cases the client **deletes the `/32` direct peer and returns to hub-spoke
isolation** for that peer:

| Case | Detection | Action |
| --- | --- | --- |
| No handshake after creation | 15s without a handshake on the new direct peer | Delete the `/32` peer; 60s cooldown before retrying that peer. |
| Handshake expires | An established direct peer's handshake goes stale for 30s | Delete the `/32` peer; 60s cooldown before retrying that peer. |
| Authorization or candidates withdrawn | Snapshot no longer carries `direct_peers: true`, the peer's endpoints disappear, or any of the four switches is turned off | Delete the `/32` peer; no new direct peer until all four switches are on again and the snapshot carries endpoints again. |

Fallback means **back to the hub-spoke shape**: deleting the `/32` peer sends
A→B traffic to the server peer again. What happens there depends on
`server.coord.relay-pairs`: by default (默认关) the server's peer drop rules
still reject it, so A↔B is unreachable (isolation); if the pair is
whitelisted in `relay-pairs`, the server forwards it through the hub instead
(Hub relay below). Deleting the direct peer itself never creates a relay
allowance.

### Relation to the isolation promise, and no NAT traversal

- **Isolation is the default, direct is the exception.** The server's
  peer-to-peer drop rules still isolate hub-spoke traffic. A direct peer
  bypasses those rules by construction: the traffic never crosses the server,
  so the direct path is **invisible to server-side visibility and isolation
  auditing** — the server authorized it via the snapshot flag but sees none of
  the flows, cannot count or drop them, and its isolation rules do not apply
  to them. Only enable all four switches on networks where that loss of
  server visibility is acceptable.
- **No NAT traversal.** Direct setup has no hole punching or STUN: candidates
  are the nodes' own interface addresses, so this only works where the two
  nodes can already reach each other directly over UDP (typically the same
  LAN). Across NATs or the public internet, direct setup simply fails and the
  fallback above leaves plain hub-spoke isolation — unless the pair is
  whitelisted in the separate server-side Hub relay (below), which forwards
  through the server rather than traversing NAT for a direct peer.

## Hub relay

Hub relay is a separate, server-enforced opt-in exception to hub-spoke
isolation: for whitelisted node pairs the server forwards client-to-client
traffic through the hub (`woobeat-srv`) instead of dropping it in the nft
forward chain. It is the path traffic takes when no direct peer is in use
(or after a direct peer fails and is deleted) — but only for pairs the
operator listed. By default nothing changes: with no `relay-pairs`, the
generated rules and the isolation behaviour are exactly as before.

> 契约要点：服务端 `server.coord.relay-pairs` 是无序节点名对白名单列表（YAML: - [alice, bob]），默认空=关；仅服务端 nft forward 链生效，不下发快照、客户端零改动；改配置需重启 wooctl srv；节点名当前无活跃 peer 时该对不生成规则（fail-closed 保持隔离）；删除节点后同名重注册继承白名单（节点名继承；名字即授权，解绑需改配置重启）；relay 流量不经 egress masquerade（源地址保持隧道地址）；警告：`server.egress` 不得配成 `woobeat-srv`（会误改 relay 源地址）；审计计数器注释 `woobeat-relay:<family>:<from>-><to>` 可在 nft list 中按方向读取，nft 重载后计数归零。

```yaml
server:
  coord:
    relay-pairs:
      - [alice, bob]
```

- **Unordered node-name pairs, empty = off.** `[alice, bob]` and
  `[bob, alice]` are the same entry and allow traffic in both directions.
  An absent or empty `relay-pairs` (默认关) generates no relay rules.
- **Server-only; clients untouched.** Relay takes effect only in the
  server nft forward chain. It is not copied into snapshots, so clients
  need no configuration or code change (客户端零改动): traffic already
  addressed to the peer via the server peer (pool route) is simply
  forwarded by the server instead of dropped.
- **Restart to apply.** Changing `relay-pairs` requires restarting
  `wooctl srv` (改配置需重启 wooctl srv; 重启生效) — there is no config hot
  reload. Node registration/deletion still reconciles the generated rules
  against the current active peers via the normal snapshot-update path.
- **Fail-closed for inactive names.** If a node name currently has no
  active peer, that pair generates no rule and isolation is preserved, so
  a whitelist may be preconfigured before the nodes register.
- **The name is the authorization (节点名继承).** Matching is by node name
  only: after a node is deleted, a same-name re-registration inherits the
  whitelist (删除节点后同名重注册继承白名单；名字即授权). Deleting the node
  alone does not revoke the name — to unbind it, remove the pair from the
  config and restart `wooctl srv` (解绑需改配置重启).
- **No egress masquerade.** Relay packets stay on the tunnel interface
  (`woobeat-srv` in, `woobeat-srv` out) and never hit the egress
  masquerade, so the source address remains the sender's tunnel address
  (源地址保持隧道地址) and the peer can route replies back to the sender.
- **Audit counters.** Each direction carries an nft counter with comment
  `woobeat-relay:<family>:<from>-><to>` (e.g.
  `woobeat-relay:ip:alice->bob` as shown in `nft list table inet
  woobeat_srv`); read the per-direction `packets` value on that line
  (可在 nft list 中按方向读取). Counters reset to zero whenever the nft
  table is reloaded (nft 重载后计数归零), so retake a baseline after any
  reload or server restart before asserting a delta.

> **警告：`server.egress` 不得配成 `woobeat-srv`** (egress 警告) — the
> masquerade rule would then match relay packets and rewrite their source
> address (会误改 relay 源地址), breaking the return path. Use the real
> outbound interface name for `server.egress`.

## Admin API (operator)

Two endpoints on the same TLS listener let the operator list and remove registered
nodes. They are **disabled unless `server.coord.admin-token-file` is configured** —
with no admin token file set, both return `404`. With it set, requests authenticate
with the admin token as `Authorization: Bearer <token>`. The admin token is a
separate credential: it is not a bootstrap or node token, and bootstrap/node tokens
do not authorize these endpoints. A missing or wrong admin token gets `401`
`{"error":"unauthorized"}`. Full request/response shapes are in `docs/control-api.md`.

### `GET /v1/nodes` — list nodes

- Auth: admin token (Bearer). No request body.
- Response `200` carries the current snapshot `version` and the registered nodes
  (name, public key, allocated `/32` as `allowed_ip`, and `endpoints` when the node
  has reported candidates):

```json
{"nodes":[{"name":"alice","public_key":"<base64-public-key>","allowed_ip":"10.191.0.2/32","endpoints":["192.168.1.21:51820"]}],"version":7}
```

### `DELETE /v1/nodes/{name}` — delete a node

- Auth: admin token (Bearer). No request body; `{name}` is the registered node name.
- Deletes the node from the persisted registry (`coord.state-file`) and **advances
  the snapshot version**, so the next snapshot ETag differs and polling clients
  converge on the reduced peer set; the deleted node's token stops authenticating.
  Unknown name → `404` `{"error":"not found"}`.
- Response `200`:

```json
{"removed":true,"version":8}
```

This is the operator-side counterpart to registration: clients join with
`POST /v1/register` (`Protocol endpoints` above) and leave either by explicit
deletion here or by never returning — there is no self-deregister endpoint.

## Local status: `wooctl status`

`wooctl status` reports the tunnel recorded in the local state file (`wooctl up`
writes `/tmp/woobeat-state.json`; `wooctl srv` writes the server state) without
contacting the coordinator or the `serve` listener. It prints the mode, interface,
carrier, pid and listen port from state, plus per-peer WireGuard state where the
carrier exposes it:

- **kernel carrier** — peer handshake age and transfer counters (bytes received /
  sent) from the device.
- **userspace carrier** — handshake counters are not available from the device, so
  the handshake field is printed as `unavailable` instead of a fabricated value.

This complements the Admin API above: `GET /v1/nodes` answers "who is registered,
according to the coordinator", while `wooctl status` answers "what is running on
this host, according to local state" — including while the coordinator is
unreachable. See `docs/control-api.md` for the full status output description.

## Migrating from static YAML

1. Add the `coord:` block to the server config and the `coordinator:` block to each
   client config, keeping the existing static `peers` for now. Provision one
   bootstrap token per client in `coord.bootstrap-tokens-file` (`0600`).
2. Seed the coordinator from the existing static peers: import each peer's name,
   public key and existing `/32` so the assigned addresses, `<name>.woobeat` DNS
   answers and peer isolation stay unchanged. Use the same `pool` that covers those
   addresses.
3. Start each client once so it performs `POST /v1/register` and writes
   `node-token-file` and `cache-file`; verify the tunnel and DNS still work.
4. Remove the hand-copied server `peers` and client `peers` / `interface.addresses`
   entries; the coordinator snapshot now supplies peers and the allocated address.
   Keep the `coordinator` and `dns` sections.

Because the pool and tunnel CIDR match the old static range, no route change is needed
during migration.

## Boundaries (what this wave does not do)

- **Single-family pool**: `server.pool` is either an IPv4 or an IPv6 prefix (one
  family per deployment); allocations, the server address and snapshot
  `allowed_ip` values share that family. Dual-stack (two pools) is not
  supported, and IPv6 egress/NAT remains out of scope.
- **No hot route changes**: the tunnel-CIDR route installed at bring-up stays stable;
  snapshots do not add, delete or rewrite per-node routes.
- **Peer isolation stays by default**: the server's existing peer-to-peer drop rules
  still apply to hub-spoke traffic. The exceptions are opt-in only: the LAN
  direct connections above (all four switches on), which bypass the server
  entirely, and whitelisted `server.coord.relay-pairs` hub relay (server nft
  forward chain only, empty/默认关 by default). Failed direct peers fall back
  to isolation unless the pair is relay-whitelisted, in which case they fall
  back to hub relay.
- **No ACLs or expiry**: node tokens do not expire and there are no roles or per-node
  access rules; coordinator access is only the bootstrap/node token check.
- **No public exposure**: binding is limited to the intranet rules above.
