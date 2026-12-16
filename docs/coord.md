# Coordinator (intranet only)

The coordinator is an optional control plane hosted beside the egress node by
`labctl srv`. It replaces hand-copied peer entries with one-time registration and a
short-poll snapshot. The data plane is unchanged: clients still run stock WireGuard,
and the server still forwards and isolates peers the same way.

It is **intranet-only by construction**. The HTTP endpoints speak TLS on a literal
intranet interface address; there is no public exposure, no port-forwarding mode and no
fallback to a wildcard listener. See the hard binding rules below.

## Architecture

```text
intranet only (TLS, pinned certificate)                  public WireGuard UDP
+----------------+  POST /v1/register (bootstrap token, once)  +--------------------+
| labctl up      | -------------------------------------------> | labctl srv         |
|  (client node) |  GET /v1/snapshot (node token, ETag, 10s)     |  coord.listen :8443|
|  node.token    | <------------------------------------------- |  coord.state-file  |
|  cache-file    |  200 snapshot or 304 Not Modified             |  kernel/WG :51820  |
+----------------+                                               +---------+----------+
                                                                           | egress eth0
```

The coordinator allocates one /32 from `coord.pool` per registered node and hands the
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
  `coord.public-endpoint`, tunnel CIDR) with an `ETag` header.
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
- Public IP addresses, host names and any listener reachable through NAT or port
  forwarding are forbidden.
- Loopback (`127.0.0.1` / `::1`) is accepted only for local debugging on the same
  host; it is not a production binding and does not serve other nodes.
- The coordinator endpoint is TLS-only and separate from the WireGuard UDP port. Do
  not publish it on the public interface.

## TLS: self-signed certificate and fingerprint pinning

The coordinator serves a self-signed certificate; there is no CA enrollment step.

1. At startup `labctl srv` prints the certificate fingerprint as
   `cert-sha256: <64 lowercase hex digits>` (SHA-256 of the DER certificate).
2. Put that exact value in the client's `coordinator.tls-fingerprint`. The client
   accepts the TLS connection only when the presented certificate matches this pin;
   system CA trust and hostname validation are not used as a substitute.
3. When the certificate is replaced or regenerated, its fingerprint changes. Update
   every client's `tls-fingerprint` in the same change window as the server rollover;
   clients still pinned to the old value fail the connection loudly instead of
   trusting the new certificate.

The all-zero 64-hex value in `configs/coordinator.yaml.example` is a placeholder and
must be replaced with the value `labctl srv` prints.

## Server configuration

`configs/server.yaml.example` carries the block commented out at the end so the
server sample keeps its existing shape. Uncomment it to enable the coordinator:

```yaml
coord:
  listen: 192.168.1.10:8443
  bootstrap-tokens-file: /etc/woobeat/bootstrap.tokens
  state-file: /var/lib/woobeat/coord-state.json
  public-endpoint: 203.0.113.10:51820
  pool: 10.191.0.0/24
```

Fields:

- `coord.listen` — intranet IP literal plus port the coordinator listens on, subject
  to the binding rules above. This is the TLS control endpoint, not the WireGuard UDP
  port.
- `coord.bootstrap-tokens-file` — path to the pre-provisioned bootstrap tokens, one
  token per line. The file must be mode `0600`; every token works once and is
  invalidated after use.
- `coord.state-file` — persistence file for consumed bootstrap token hashes, issued
  node token hashes and name-to-`/32` allocations. It stores hashes only, never
  plaintext tokens, and must be mode `0600`. Keep it across restarts so one-time
  tokens stay spent.
- `coord.public-endpoint` — WireGuard `host:port` that registering clients are told
  to dial over UDP (usually the server's public address and `interface.listen-port`).
- `coord.pool` — IPv4 CIDR from which the coordinator allocates one `/32` per node.
  It must lie inside the tunnel CIDR served by the interface and must not overlap the
  server's own tunnel address.

Leaving out the `coord` block keeps the static-peer server behaviour; the two are
not silently interchangeable at runtime.

## Client configuration

`configs/coordinator.yaml.example` is the coordinator-enabled client template.
The `coordinator` section has six fields:

- `coordinator.url` — `https://<intranet-ip>:<port>`, matching the server's
  `coord.listen`. It must be the same pinned TLS endpoint, not a public URL.
- `coordinator.name` — stable node name. It becomes the peer name on the server and
  the DNS name `<name>.<server.dns-suffix>`; keep it unique and do not change it after
  registration.
- `coordinator.tls-fingerprint` — the `cert-sha256` value printed by `labctl srv`
  (64 lowercase hex digits), used for certificate pinning as described above.
- `coordinator.bootstrap-token-file` — path to the single-use bootstrap token
  provisioned by the admin (`0600`). It is read only for the first registration and
  is never rewritten by the client.
- `coordinator.node-token-file` — where the client persists the node token issued by
  `POST /v1/register` (`0600`, written atomically). It is reused on later starts;
  the client never logs it. The server stores only its hash.
- `coordinator.cache-file` — last successful snapshot plus its ETag (`0600`). Used
  for **cache cold start**: on process start the client applies this cached snapshot
  immediately so a previously registered node can come up while the coordinator is
  temporarily unreachable, then retries the 10s poll. If there is no cache yet, a cold
  start requires a successful register/snapshot before the tunnel can be configured.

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

- **IPv4-only pool**: `coord.pool` and allocations are IPv4; there is no IPv6 pool
  or IPv6 egress.
- **No hot route changes**: the tunnel-CIDR route installed at bring-up stays stable;
  snapshots do not add, delete or rewrite per-node routes.
- **Peer isolation stays**: the server's existing peer-to-peer drop rules still apply;
  the coordinator does not create a mesh or open peer-to-peer paths.
- **No ACLs or expiry**: node tokens do not expire and there are no roles or per-node
  access rules; coordinator access is only the bootstrap/node token check.
- **No public exposure**: binding is limited to the intranet rules above.
