# woobeat

Experimental WireGuard client backend for macOS and Linux, built to be read and modified: a Go
module that embeds [wireguard-go](https://git.zx2c4.com/wireguard-go) behind a YAML
config file, creates a `utun` interface, routes by destination CIDR (tunnel
CIDRs go through the tunnel, everything else stays direct), and exposes a local control
API skeleton.

No protocol is invented here. The data plane is the stock WireGuard protocol
implementation; censorship resistance is left to an outer carrier, measured rather than
assumed (`experiments/`).

## Architecture

```
configs/*.yaml ──▶ internal/config ──▶ internal/wg.Device ──▶ wireguard-go (UDP, MIT)
(YAML only)        (parse+validate)             │
                                                ├── TUN interface (needs root; platform layer)
                                                │     macOS: utun<N> · Linux: woobeat
                                                ├── internal/wg/routes/routes.go
                                                │     ifconfig / route add per CIDR    (macOS)
                                                └── internal/wg/routes/routes_ip.go
                                                      ip address / ip route per CIDR   (Linux)

                 internal/rules: tunnel CIDR set ──▶ Route | Direct (longest prefix)

                 internal/api: GET /healthz  (labctl serve, no root)
```

Data flow of one packet: the kernel hands the utun a packet the OS decided to send
through the interface (that decision is the route table installed at bring-up) →
wireguard-go encrypts and sends it over UDP to the peer endpoint → the reply is
decrypted and written back to the utun → the kernel delivers it to the socket that
asked. Anything without a route keeps following the default route, so "direct" traffic
is untouched by construction rather than by policy code.

Layout:

- `cmd/labctl` — CLI: `up`, `down`, `srv`, `serve`, `status` (plus `-h`/`--help`/`help`).
- `internal/config` — YAML parser: strict types, field-named errors, `allowed-ips` host aliases, `!command` secrets.
- `internal/wg` — embedded device, UAPI conversion, TUN bring-up (`tun_darwin.go` with
  `ifconfig`/`route`, `tun_linux.go` with `ip`), routes, state file.
- `internal/rules` — destination-CIDR decisions, per-app hook interface.
- `internal/api` — control API (`/healthz` implemented; draft in `docs/control-api.md`).
- `docs/rules.md` — matching semantics, platform status, platform limits.
- `experiments/` — notes with measured numbers, including the parts that are blocked.

## Running

Bringing a tunnel up needs root: the `utun` device, its address and the route
entries are all privileged.

```sh
go build -o labctl ./cmd/labctl
sudo ./labctl up -c configs/lab.yaml    # foreground; Ctrl-C removes routes and closes the interface
sudo ./labctl down                      # or tear down what the state file records
```

Non-root runs never fail silently: they print why and the exact command to run, then exit
`77` so a script can tell "needs sudo" apart from "broken".

### Linux

`internal/wg/tun_linux.go` implements the same `Tunnel` contract with iproute2:

| Step | macOS | Linux |
|---|---|---|
| create | `tun.CreateTUN("utun", mtu)` → `utun<N>` | `tun.CreateTUN("woobeat", mtu)` → `woobeat` (`Name()` is read back either way) |
| address | `ifconfig utun<N> inet <addr> <addr> netmask 0x…` | `ip address add <addr> dev woobeat` |
| up | trailing `up` on the ifconfig line | `ip link set dev woobeat up` |
| routes | `route -n add -net <cidr> -netmask <mask> -interface utun<N>` | `ip route add <cidr> dev woobeat` |

Cross-build the Linux binary (the e2e containers are linux/arm64):

```sh
GOOS=linux GOARCH=arm64 go build -o /tmp/labctl-linux-arm64 ./cmd/labctl
```

`exit 77` is not a macOS-only contract: a non-root Linux run fails the same check (no
`CAP_NET_ADMIN`), so it prints the sudo line and exits `77`; inside a root container the
check simply passes.

`labctl down` leftovers are implemented on Linux: `wg.CleanupLeftovers`
(`internal/wg/tun_linux.go`) removes the nft table, ip rules, routes and link recorded in
the state file (client and server sequences in `internal/wg/state.go`), and `cmd/labctl/down.go`
signals a live `up`/`srv` process first, then falls back to that cleanup for a killed
process. See `experiments/wave5-down-audit-2026-12-16.md`.

The control API needs no privileges:

```sh
./labctl serve -addr 127.0.0.1:9127
curl -s http://127.0.0.1:9127/healthz   # {"status":"ok"}
```

## Server mode (egress node, Linux only)

`labctl srv` turns a Linux host into a tunnel egress node: clients dial in
passively, reach the internet through the host's outbound interface, and
resolve tunnel names from the server itself. The platform contract — deployment shape, `up` vs `srv`, egress/NAT/`ip_forward` behaviour and the coordinator switch — is [docs/server.md](docs/server.md). Copy
`configs/server.yaml.example` to `configs/server.yaml` (0600, real keys),
then run it in the foreground:

```sh
sudo ./labctl srv -c configs/server.yaml    # foreground; Ctrl-C tears everything down
```

### How a server config differs from a client config

- Top-level `mode: server` selects egress-node behaviour; omitting it keeps the client semantics of `configs/sample.yaml.example`.
- The `server:` section replaces client routing/DNS settings: `egress` names the outbound interface to masquerade out of (change the sample's `eth0` to yours), `upstream-dns` lists `host:port` forwarders, and `dns-suffix` sets the authoritative zone (sample: `woobeat`).
- `interface.listen-port` is required and fixed (sample: `51820`): peers are passive and dial in, so a kernel-chosen port `0` would be unreachable.
- `interface.carrier: kernel` is the only supported server carrier.
- Each peer has no `endpoint` (the server never dials out) and must set `name` plus exactly one `allowed-ips` entry, a single `/32` — that prefix is the peer's tunnel IP.
- Top-level `rules:` and `dns:` sections are client-mode only and are rejected in server mode; server DNS comes from `server.upstream-dns` / `server.dns-suffix` above.

### DNS names and peer isolation

- `<peer>.woobeat` (e.g. `alice.woobeat` from `name: alice`) is answered authoritatively by the server at its tunnel IP port 53 (`10.191.0.1:53` in the sample), pointing at the peer's single `/32`. A name inside the suffix with no matching peer gets `NXDOMAIN`; names outside the suffix are forwarded to `server.upstream-dns`.
- Peers are isolated by an explicit drop rule (in the `woobeat_srv` nft table) between peer tunnel addresses: client-to-egress traffic and client-to-server tunnel-address traffic (including DNS) are unaffected.
- Resolvable does not mean reachable: `bob` can resolve `alice.woobeat`, but packets to it are dropped.

### Teardown and platform limits

- Ctrl-C / SIGTERM reverses bring-up in full: delete the `woobeat_srv` nft table (NAT, forward, and peer-drop rules), restore the original `net.ipv4.ip_forward` value recorded at bring-up, delete the tunnel interface, and delete the state file `/tmp/woobeat-server-state.json`.
- Server mode is Linux-only: on darwin it fails with an explanation instead of silently degrading to a userspace tunnel that cannot forward. A non-root run prints the sudo guidance and exits `77`, same as client mode — never a silent downgrade.
- Static peers stay the default; coordinator-backed registration and 10s snapshot polling are documented in [docs/coord.md](docs/coord.md) (intranet only). Not in this wave: IPv6 egress, hot-adding peers without a restart, and PSK rotation.

## Coordination (intranet only)

`labctl srv` can host an optional TLS coordinator that replaces hand-written peer
lists with one-time registration and a 10s snapshot poll. It binds only to a literal
intranet NIC address — wildcard, public and NAT-forwarded listeners are rejected.
See [docs/coord.md](docs/coord.md) for the protocol, pinning, config fields and
migration steps.

```sh
printf '%s\n' "$(openssl rand -hex 32)" | sudo tee /etc/woobeat/bootstrap.tokens >/dev/null && sudo chmod 0600 /etc/woobeat/bootstrap.tokens
sudo ./labctl srv -c configs/server.yaml           # coord.listen on the intranet; prints cert-sha256
sudo ./labctl up -c configs/coordinator.yaml       # after putting cert-sha256 in coordinator.tls-fingerprint
```

Configuration points: the server `coord:` block takes `listen`,
`bootstrap-tokens-file` (one single-use token per line, `0600`), `state-file`
(token hashes only), `public-endpoint` and `pool`. The client `coordinator:` block
takes `url`, `name`, `tls-fingerprint`, `bootstrap-token-file`,
`node-token-file` and `cache-file`; cold starts use the cached snapshot, polling is
every 10s with ETag/`304`, and static YAML fallback applies only when the
`coordinator` section is absent. `configs/coordinator.yaml.example` is the template.

## Config format

YAML is the only config format: `labctl up -c` accepts `.yaml`/`.yml` and nothing
else — a `.conf` file is refused with `unsupported config format .conf: use a .yaml
file`. The wg-quick compatibility that shipped first was removed outright (no
import path, no conversion tool), so migrate by rewriting the file once.
`configs/sample.yaml.example` is a template, and `configs/*.yaml` / `configs/*.yml`
are gitignored because they hold keys.

### allowed-ips host aliases

An `allowed-ips` entry may be a CIDR or a host name. Host names resolve once, at
parse time (system resolver, `/etc/hosts` included); every answer becomes a /32
prefix (IPv6: /128), sorted so the same file always parses to the same config.
The raw alias is kept in the parsed config for a future re-resolution loop that
does not exist yet — aliases resolve exactly once per `up`. Only names that
resolve before the tunnel exists (`/etc/hosts` or plain DNS) are reliable.

### MTU and jumbo frames

`interface.mtu` accepts `1280..9000` and defaults to `1420`, which stays safe on
standard 1500-byte internet and overlay paths. On private VPC or same-AZ links that
carry 9000-byte jumbo frames end-to-end, setting `mtu: 8920` (leaving 80 bytes for
WireGuard + outer IP/UDP headers so outer datagrams do not fragment — or `mtu: 9000`
when the underlay MTU is at least 9080) raises Linux container throughput by ~2.5x,
cuts per-MiB CPU in half, and eliminates TCP retransmits (see
`experiments/perf-round2-2026-12-11.md`).

### !command secrets

`interface.private-key` and `peers[].preshared-key` accept a `!command` tag whose
value runs under `sh -c` (no stdin, a fixed 30s timeout); its trimmed stdout is
validated like a literal key:

```yaml
private-key: !command "security find-generic-password -s woobeat -a private-key -w"
```

This grants whoever owns the config file the same code-execution ability as the
repository's own shell scripts — treat it at that trust level and keep configs
`0600`. On any other field `!command` is a hard error. A failed command is
reported with its exit status and a stderr summary only; its stdout is never
echoed, not even in error messages.

## Embedding wireguard-go vs bridging through a proxy

The chosen path is **embedding**: wireguard-go's `device.Device` takes a `tun.Device`,
so the client owns the interface and the crypto in one process, with no extra socket
hop and no userspace socks bridge to babysit. wireguard-go is vendored as a fork at
`third_party/wireguard-go` and wired in via `go.mod` `replace` (provenance and patch rules:
`third_party/wireguard-go/UPSTREAM.md`).

Evidence gathered this round:

- Handshake and data plane are proven hermetically, without root: two embedded devices
  talk over a real 127.0.0.1 UDP socket, an ICMP echo goes in one TUN and comes back out
  the other, and the client records a non-zero `last_handshake_time_sec`
  (`internal/wg/integration_test.go`).
- The exact privileged commands the macOS path issues are asserted by tests
  (`internal/wg/routes/routes_test.go`): `ifconfig utun<N> inet <addr> <addr> netmask 0xffffff00 up`
  plus `route -n add -net <cidr> -netmask <mask> -interface utun<N>` per tunnel CIDR that is
  not the interface's own subnet.
- The Linux command surface is pinned the same way (`internal/wg/routes/routes_ip_test.go`):
  `ip address add <cidr> dev <iface>`, `ip link set dev <iface> up`, and
  `ip route add|del <prefix> dev <iface>` per tunnel CIDR that is not the interface's own
  subnet.
- The privileged bring-up itself was **not executed on macOS** during the build run: `sudo` is not
  passwordless on this machine and the run was non-interactive. `experiments/e2e-2026-12-11.md`
  records the blocker and the exact command to finish it. Nothing about that step is
  claimed as verified.

The documented fallbacks, if embedding is blocked on a host, are **wireproxy**
(userspace WireGuard + SOCKS, ISC) or **tun2socks**. Both trade a socket hop and a
process for the privilege requirement. They are not implemented, and no evidence here
suggests they were needed — the blocker above is a build-run permission limit, not a
technical failure. **boringtun** (Rust, BSD-3-Clause) stays a recorded alternative for a
future evaluation; it is not built this round.

## Per-app routing

`internal/rules.AppMatcher` is the hook; the shipped implementation never matches, so
CIDR decides everything. macOS has no reliable process-level mechanism for a `utun`
(no supported "which process owns this packet" API; `pf` and routing hacks leak). Windows is
the only desktop platform with shipped per-app splitting, via WireSock or TunnlTo, and
Android's per-app is the platform `VpnService` list. Details and sources: `docs/rules.md`.

## Experiments

Measured on this machine, never copied from docs:

- `experiments/compare-2026-12-11.md` — raw WireGuard vs WireGuard over a vless + websocket
  + TLS carrier, 64KiB HTTP payload, 20 samples per path: A avg 1.8ms / p95 2.0ms,
  B avg 2.5ms / p95 2.7ms. Both legs are loopback, so this is carrier overhead, not a
  censorship-resistance result. The REALITY variant is written down but not run (needs a
  reachable public cover site).
- `experiments/e2e-2026-12-11.md` — the docker WireGuard node provisions and is ready; the
  privileged ping/teardown half is pending with the exact command.
- `experiments/e2e-linux-2026-12-11.md` — Linux TUN bring-up/handshake/ICMP/teardown
  verdict clean in an Ubuntu container (root, `/dev/net/tun`, kernel WireGuard).
- The 2026-12-18 m2 series (`experiments/m2*-2026-12-18.md`, e.g.
  `experiments/m2w4-e2e-2026-12-18.md`) and the M3 research notes
  (`experiments/m3-research-go-practice.md`, `experiments/m3-research-perf.md`,
  `experiments/m3-research-constraints.md`) — current audit/e2e evidence; the gate below
  describes the automated checks those notes prescribe.

Gate (the fact-standard local check; `just check` is a thin wrapper for it):

```sh
bash scripts/check.sh    # or: just check
```

`scripts/check.sh` runs, in order: `golangci-lint fmt --diff cmd internal experiments`
(the fmt gate), the hard `go run woobeat/scripts/nocomments` gate, host `go vet ./...`,
cross `go build ./...` and `go vet ./...` for `linux`, `darwin` and `windows`
(`GOARCH=amd64`; vet also checks test files), `go test ./... -count=1`,
`bash -n scripts/*.sh`, then host `golangci-lint run` and `GOOS=linux golangci-lint run`
(config: `.golangci.yml`). `golangci-lint` is required and pinned to v2.16.0: when it is
absent the gate fails hard and prints the install hint
`go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.16.0`.
`just check` is a thin wrapper for `scripts/check.sh`. CI (`.github/workflows/ci.yml`)
runs the test job on `ubuntu-latest`, the vet/build matrix over `linux`, `darwin` and
`windows` as a hard gate, and lint (including the fmt gate), with `govulncheck`
scheduled/dispatch-only. The full style and guardrail reference is in
[docs/style.md](docs/style.md).

## Roadmap

1. Run the privileged steps on a root-capable Linux host/container (the
   `scripts/server-*-e2e-linux.sh` e2e scripts) and fill in the pending numbers.
2. NSH frontend over the control API in `docs/control-api.md`; decide HTTP vs unix socket
   and land the token check with the first mutating endpoint.
3. Evaluate boringtun as a Rust data plane if the Go runtime becomes a constraint.
4. REALITY on a real node with a cover site, replacing the WSS-only comparison.

## License provenance

This repository is MIT. Components it links against or shells out to keep their own terms:

| Component | License | How it is used here |
|---|---|---|
| wireguard-go (`golang.zx2c4.com/wireguard`, pinned `v0.0.0-20261024220952-b3bc704ef0ee`) | MIT | linked into `labctl` as the entire data plane |
| wireguard-tools (`wg`, `wg-quick`) | GPL-2.0 | `wg genkey` runs inside the throwaway e2e container, never linked; the wg-quick config format is no longer used |
| gopkg.in/yaml.v3 (pinned `v3.0.1`) | MIT | pure-Go YAML parsing, used only in `internal/config/yaml.go` |
| sing-box | GPL-3.0-or-later | external experiment binary in `/tmp`, never linked, never committed — used only for the carrier comparison |
| boringtun | BSD-3-Clause | documented Rust alternative, not built |
| wireproxy | ISC | documented downgrade path if TUN bring-up is blocked |

GPL components stay quarantined: the core (`cmd/`, `internal/`) links only MIT code, and GPL
binaries live in the experiment layer or inside disposable containers. Nothing GPL is
vendored into this repository.
