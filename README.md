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

                 internal/api: GET /healthz  (wooctl serve, no root)
```

Data flow of one packet: the kernel hands the utun a packet the OS decided to send
through the interface (that decision is the route table installed at bring-up) →
wireguard-go encrypts and sends it over UDP to the peer endpoint → the reply is
decrypted and written back to the utun → the kernel delivers it to the socket that
asked. Anything without a route keeps following the default route, so "direct" traffic
is untouched by construction rather than by policy code.

Layout:

- `cmd/wooctl` — CLI: `up`, `down`, `srv`, `serve`, `status` (plus `-h`/`--help`/`help`).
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
go build -o wooctl ./cmd/wooctl
sudo ./wooctl up -c configs/lab.yaml    # foreground; Ctrl-C removes routes and closes the interface
sudo ./wooctl down                      # or tear down what the state file records
```

Non-root runs never fail silently: they print why and the exact command to run, then exit
`77` so a script can tell "needs sudo" apart from "broken". [Tutorial 1](#tutorial-1--build-and-your-first-tunnel) walks through the first tunnel step by step.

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
GOOS=linux GOARCH=arm64 go build -o /tmp/wooctl-linux-arm64 ./cmd/wooctl
```

`exit 77` is not a macOS-only contract: a non-root Linux run fails the same check (no
`CAP_NET_ADMIN`), so it prints the sudo line and exits `77`; inside a root container the
check simply passes.

`wooctl down` leftovers are implemented on Linux: `wg.CleanupLeftovers`
(`internal/wg/tun_linux.go`) removes the nft table, ip rules, routes and link recorded in
the state file (client and server sequences in `internal/wg/state.go`), and `cmd/wooctl/down.go`
signals a live `up`/`srv` process first, then falls back to that cleanup for a killed
process. See `experiments/wave5-down-audit-2026-12-16.md`.

The control API needs no privileges:

```sh
./wooctl serve -addr 127.0.0.1:9127
curl -s http://127.0.0.1:9127/healthz   # {"status":"ok"}
```

## Tutorial 1 — Build and your first tunnel

This brings up one client tunnel and proves that packets cross it. Steps marked **Requires sudo** change the routing table of the host they run on.

### Step 1: Check the Go version

`go.mod` declares Go 1.23.1. Install that version or newer, then confirm with `go version`.

### Step 2: Build wooctl and read its surface

```sh
go build -o wooctl ./cmd/wooctl
./wooctl --help
```

Output captured on the build host:

```
wooctl: experimental WireGuard backend (up|down|srv|serve|status)

  wooctl up    -c <file.yaml> bring the tunnel up (needs sudo) and stay in the foreground
  wooctl down                 tear down the tunnel recorded in the state file
  wooctl srv   -c <file.yaml> bring up the server egress tunnel (Linux kernel carrier only, needs sudo)
  wooctl serve [-addr ADDR]   run the local control API (default 127.0.0.1:9127)
  wooctl status               show tunnel status from the client/server state files

configs are YAML only (.yaml/.yml): interface.private-key and peers[].preshared-key
accept !command secrets (sh -c, fixed 30s timeout), and allowed-ips accepts host
aliases resolved at parse time; .conf files are no longer supported.
```

### Step 3: Generate a keypair

Each machine needs its own private key, and a peer's public key is derived from that peer's private key. Do not generate WireGuard keys with `openssl rand`.

With wireguard-tools, which the e2e scripts use:

```sh
wg genkey > private.key
wg pubkey < private.key > public.key
chmod 600 private.key
```

Without `wg`, which is common on macOS, save this program as `/tmp/keygen.go`. It uses the `wgtypes` package that the repository already depends on:

```go
package main

import (
	"fmt"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func main() {
	key, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		panic(err)
	}
	fmt.Println(key.String())
	fmt.Println(key.PublicKey().String())
}
```

Run it from the repository root, because the module lives there. It prints the private key on the first line and the public key on the second. Save them as `private.key` and `public.key`.

```sh
go run /tmp/keygen.go
```

### Step 4: Write the client config

Create `configs/lab.yaml`. The file is gitignored because it holds keys.

```yaml
interface:
  addresses: [10.191.0.2/24]
  private-key: <base64-private-key>
  mtu: 1420
peers:
  - public-key: <base64-public-key>
    endpoint: 127.0.0.1:55120
    allowed-ips: [10.191.0.0/24]
    keepalive: 25
```

Replace `<base64-private-key>` with the contents of `private.key`. Replace `<base64-public-key>` with the second machine's public key from Step 7. Then run `chmod 600 configs/lab.yaml`.

- `addresses`: this machine's tunnel address.
- `private-key`: this machine's private key. A `!command` tag keeps it out of the file (see Config essentials).
- `mtu`: tunnel MTU. 1420 is the default, and the range is 1280 to 9000.
- `peers[].public-key`: the peer's public key, never your own.
- `peers[].endpoint`: where the peer listens. The loopback address reaches the second wooctl in Step 7.
- `peers[].allowed-ips`: destinations that enter the tunnel. Other destinations keep the default route.
- `peers[].keepalive`: seconds between keepalives. 25 keeps NAT mappings open.
- Omitted: `listen-port` (the kernel picks a port), `carrier` (defaults to `auto`), and `dns` (no split-DNS forwarder).

### Step 5: Bring the tunnel up (Requires sudo)

Run it without root first. wooctl exits with code 77, which also proves that the YAML parsed:

```sh
./wooctl up -c configs/lab.yaml
```

Captured without root:

```
wooctl: up needs root: creating a utun interface, assigning its address and installing routes are privileged operations.
needs sudo: run  sudo ./wooctl up -c configs/lab.yaml
```

Then run it with root:

```sh
sudo ./wooctl up -c configs/lab.yaml
```

The command stays in the foreground. Ctrl-C removes the routes and closes the interface. If the process was killed, run `sudo ./wooctl down` to remove what the state file records. This build did not capture the success output, because it could not run the command with root.

### Step 6: Check the state

```sh
./wooctl status
```

With no tunnel, status exits with code 1:

```
wooctl: status: no state found (client /tmp/woobeat-state.json, server /tmp/woobeat-server-state.json)
```

With the tunnel up, status prints a `client:` section. The userspace carrier, which darwin uses, prints `handshake: unavailable (userspace)`. The device exposes no handshake counters in that mode, so status does not invent a value (`docs/coord.md`, "Local status"). Confirm the tunnel with a ping in Step 7.

### Step 7: Prove traffic crosses the tunnel (Requires sudo, Linux)

Start a second wooctl on UDP 55120 with its own key. Run it on another machine or in a separate Linux network namespace, because two wooctl processes on one host that share a tunnel subnet can conflict. `scripts/server-b2-userspace-direct-e2e-linux.sh` wires two peers this way and is the reference for the setup.

```yaml
interface:
  addresses: [10.191.0.1/24]
  private-key: <base64-private-key>
  listen-port: 55120
peers:
  - public-key: <base64-public-key>
    allowed-ips: [10.191.0.2/32]
```

Here `<base64-private-key>` is the second machine's private key, and `<base64-public-key>` is the first machine's public key. The second peer has no `endpoint`, because the first client dials it. Save this as `configs/peer-b.yaml` and start it with `sudo ./wooctl up -c configs/peer-b.yaml`.

From the first machine, ping the second peer's tunnel address:

```sh
ping -c 3 10.191.0.1
```

Three replies mean packets cross the tunnel in both directions. Then confirm that an address outside the tunnel still uses your normal interface:

```sh
ip route get 192.0.2.1      # Linux
route -n get 192.0.2.1       # macOS
```

The reported interface must not be `woobeat` or `utun<N>`.

**You should now have:** a built `wooctl`, a keypair, a client config at `configs/lab.yaml`, a tunnel that `wooctl status` reports, and ping replies from `10.191.0.1`.

## Tutorial 2 — Run your own egress server (Linux)

The egress server runs `wooctl srv` on Linux. Peers dial in, and the server forwards their traffic out of its own interface. `wooctl srv` does not run on darwin (`docs/server.md`). This tutorial uses an `ubuntu:24.04` container, the same setup the e2e scripts use.

### Step 1: Provision the host

Start the container with the flags the m2w2 e2e script uses:

```sh
docker run -d --name woobeat-srv --privileged --cgroupns=private --device /dev/net/tun ubuntu:24.04 sleep 1800
```

Install the packages and check that the kernel has WireGuard:

```sh
docker exec woobeat-srv sh -c 'apt-get update && apt-get install -y iproute2 wireguard-tools nftables curl dnsutils'
docker exec woobeat-srv sh -c 'ip link add wgprobe type wireguard && ip link del wgprobe'
```

From the repository root on your workstation, cross-build the binary and copy it in. Use `GOARCH=amd64` for an x86 host:

```sh
GOOS=linux GOARCH=arm64 go build -o /tmp/wooctl-linux-arm64 ./cmd/wooctl
docker cp /tmp/wooctl-linux-arm64 woobeat-srv:/root/wooctl
```

Open a shell in the container. The container runs as root, so the remaining server commands do not need `sudo`:

```sh
docker exec -it woobeat-srv sh
mkdir -p /root/configs && cd /root
```

### Step 2: Create the server keys and config

Generate the server key pair, as in Tutorial 1 Step 3:

```sh
wg genkey > server.key
wg pubkey < server.key > server.pub
chmod 600 server.key
```

Create `/root/configs/server.yaml`. Replace `<base64-private-key>` with the contents of `server.key`, and `<base64-public-key>` with the client's public key:

```yaml
mode: server
interface:
  addresses: [10.191.0.1/24]
  private-key: <base64-private-key>
  listen-port: 51820
  carrier: kernel
  mtu: 1420
server:
  egress: eth0
  upstream-dns: ["1.1.1.1:53"]
  dns-suffix: woobeat
peers:
  - name: alice
    public-key: <base64-public-key>
    allowed-ips: [10.191.0.2/32]
```

- `mode: server` selects egress behavior. Leaving it out gives client mode.
- `addresses`: the server's tunnel address. Clients reach DNS and egress here.
- `listen-port`: required and fixed. Peers dial in, so port 0 would leave them no port to dial.
- `carrier`: must be `kernel`, the only carrier for server mode.
- `server.egress`: the outbound interface that tunnel traffic is masqueraded through. `eth0` is the sample value. Find yours with `ip route show default`. Never use `woobeat-srv`, because masquerade would rewrite relay source addresses (`docs/coord.md`).
- `upstream-dns`: forwarders for names outside the suffix, as `host:port`.
- `dns-suffix`: the zone the server answers for. Peer `alice` resolves as `alice.woobeat`.
- `peers[]`: one entry per client. `name` is the DNS label. `allowed-ips` holds exactly one `/32`, the client's tunnel IP. Omit `endpoint`, because the server never dials out.

Restrict the file, since it holds a private key: `chmod 600 /root/configs/server.yaml`.

### Step 3: Start the server (Requires sudo outside a root container, Linux only)

```sh
./wooctl srv -c configs/server.yaml
```

The server stays in the foreground, holding the tunnel, the DNS listener and the forwarding rules until Ctrl-C. Leave it running, and open a second shell with `docker exec -it woobeat-srv sh` for the checks below.

### Step 4: Connect a client

On the client machine, save this as `configs/lab.yaml` and bring it up with `sudo ./wooctl up -c configs/lab.yaml`:

```yaml
interface:
  addresses: [10.191.0.2/24]
  private-key: <base64-private-key>
peers:
  - public-key: <base64-public-key>
    endpoint: 198.51.100.10:51820
    allowed-ips: [10.191.0.0/24]
    keepalive: 25
```

Replace the public key with the server's `server.pub`, and replace `198.51.100.10` with an address that reaches your server. The client address must match the `/32` listed for that client in the server config. Only destinations in `allowed-ips` enter the tunnel.

### Step 5: Verify (Linux only)

1. `./wooctl status` on the server shows `mode: server`, `carrier: kernel` and `listen-port: 51820`. A peer reads `handshake never` until its client connects.
2. From the client, ask the server for its own name: `dig +short @10.191.0.1 alice.woobeat A`. Expect `10.191.0.2`.
3. Check isolation with a second client `bob` at `10.191.0.3/32`. From alice, `dig +short @10.191.0.1 bob.woobeat A` returns `10.191.0.3`, but `ping -c 2 10.191.0.3` gets no replies. This is expected. The server drops traffic between peer addresses, so a name that resolves is not a reachable host.
4. Check egress yourself. The e2e scripts do not assert this step. Request an HTTP endpoint you control that echoes the caller's address, with `curl -fsS --max-time 5 http://<echo-host>/`. The reply should show the server's egress address, not the tunnel address.
5. Check teardown. Press Ctrl-C on the server, then run:

```sh
nft list table inet woobeat_srv         # fails: the table was deleted
cat /proc/sys/net/ipv4/ip_forward       # the value it had before srv started
test -e /tmp/woobeat-server-state.json  # exit 1: the state file was removed
```

**You should now have:** a Linux server running `wooctl srv`, a client that completes a handshake, DNS answers for `<name>.woobeat`, peer-to-peer drops, and a clean teardown.

## Tutorial 3 — Coordinator-managed peers

With the coordinator on, clients stop carrying hand-written peer lists. Each client registers once with a single-use bootstrap token. It then receives a node token and a `/32` from the server pool, and polls its snapshot every 10 seconds. The coordinator binds to an intranet address only (see "Coordination (intranet only)" above).

### Step 1: Mint bootstrap tokens (no root)

Create the file with mode `0600` before any token is written, then append one token per client:

```sh
install -m 0600 /dev/null bootstrap.tokens
printf '%s\n' "$(openssl rand -hex 32)" >> bootstrap.tokens
printf '%s\n' "$(openssl rand -hex 32)" >> bootstrap.tokens
ls -l bootstrap.tokens
```

Expect the mode `-rw-------` and two lines of 64 hex characters. Each token works once. Give each client one token in its own file with mode `0600`, for example with `head -1 bootstrap.tokens > bootstrap.token`.

### Step 2: Add the coord block to the server

Start from the Tutorial 2 server config. The coordinator allocates peers, so the static `peers` list can go. The complete config:

```yaml
mode: server
interface:
  addresses: [10.191.0.1/24]
  private-key: <base64-private-key>
  listen-port: 51820
  carrier: kernel
  mtu: 1420
server:
  egress: eth0
  upstream-dns: ["1.1.1.1:53"]
  dns-suffix: woobeat
  public-endpoint: 198.51.100.10:51820
  pool: 10.191.0.0/24
  coord:
    listen: 192.168.1.10:8443
    bootstrap-tokens-file: /etc/woobeat/bootstrap.tokens
    state-file: /var/lib/woobeat/coord-state.json
```

- `public-endpoint` and `pool` are `server:` keys, not `coord:` keys. `public-endpoint` is the `host:port` clients dial. `pool` is the tunnel address pool. It must sit inside the tunnel subnet and exclude the server's own address.
- `coord.listen`: an intranet IP literal and port. Wildcard, public and hostname listeners are rejected at load.
- `bootstrap-tokens-file`: the Step 1 file. wooctl refuses a file that group or others can read.
- `state-file`: hashes of spent tokens and name allocations, mode `0600`. Keep it across restarts, so spent tokens stay spent.
- Off by default: `admin-token-file` (the admin API then returns 404), `relay-pairs` and `direct-peers`.

### Step 3: Start the server and copy the pin (Requires sudo, Linux only)

```sh
sudo ./wooctl srv -c configs/server.yaml
```

At startup it prints `wooctl: coordinator https://<listen> (cert-sha256 <64 hex>)`. Copy the 64 hex characters. Clients pin the self-signed certificate to this SHA-256 of its public key. No CA is involved.

### Step 4: Configure a client

Write `configs/lab.yaml`. It has no `addresses` and no `peers`, because the snapshot supplies both:

```yaml
interface:
  private-key: <base64-private-key>
  listen-port: 0
  carrier: auto
  mtu: 1420
coordinator:
  url: https://192.168.1.10:8443
  name: alice
  tls-fingerprint: "<64-hex-cert-sha256>"
  bootstrap-token-file: /etc/woobeat/bootstrap.token
  node-token-file: /etc/woobeat/node.token
  cache-file: /etc/woobeat/snapshot.json
```

- `url`: the server's `coord.listen` address, with `https://`.
- `name`: a stable node name. It becomes the server's peer name and the DNS label `<name>.woobeat`. Do not change it after registration.
- `tls-fingerprint`: the 64-hex value from Step 3. Replace the placeholder and keep the quotes.
- `bootstrap-token-file`: read once, for the first registration.
- `node-token-file` and `cache-file`: written by the client. The cache lets the node start while the coordinator is down.

Leave the direct-peer switches at their default, off.

### Step 5: Register and poll (Requires sudo)

Put the client's Step 1 token at `/etc/woobeat/bootstrap.token` (mode `0600`), then run:

```sh
sudo ./wooctl up -c configs/lab.yaml
ls -l /etc/woobeat/
```

On the first start, wooctl sends the bootstrap token once in `POST /v1/register` and writes the node token and snapshot files. After that it polls `GET /v1/snapshot` every 10 seconds with the node token. An unchanged snapshot returns `304 Not Modified`. Expect `node.token` and `snapshot.json` at mode `-rw-------`. The client never rewrites the bootstrap token file.

### Step 6: Know the failure modes

- **Wrong pin.** The connection fails. The client does not fall back to a CA and does not trust a new certificate. Copy the current `cert-sha256` into every client whenever the certificate changes.
- **Coordinator down, cache present.** The client applies the cached snapshot and keeps polling.
- **Coordinator down, no cache.** A cold start cannot configure the tunnel until one registration or snapshot succeeds.
- **Static fallback.** Hand-written `peers` and `interface.addresses` apply only when the config has no `coordinator:` section. A config with one never falls back silently (`docs/coord.md`, "Migrating from static YAML").

**You should now have:** a server with the coord block and a printed `cert-sha256`, one registered client with node and cache files, and a tunnel that polls every 10 seconds.

## Config essentials (day 2)

These settings matter after the first tunnel works. Blocks that begin with `# fragment` are partial. The other YAML blocks parse as complete configs.

### allowed-ips host aliases

An `allowed-ips` entry can be a CIDR or a host name. Names resolve once per `up`, when the config is parsed, through the system resolver (including `/etc/hosts`). Each answer becomes a `/32` (IPv6: `/128`).

```yaml
# fragment
peers:
  - public-key: <base64-public-key>
    allowed-ips: [10.191.0.0/24, lab-gateway]
```

Only names that resolve before the tunnel exists are reliable: names in `/etc/hosts`, or names that plain DNS answers outside the tunnel.

### MTU

The default `mtu: 1420` is safe on 1500-byte paths. Raise it only when every hop carries jumbo frames. On a path with 9000-byte frames, `mtu: 8920` leaves 80 bytes for WireGuard and outer headers, so outer packets do not fragment. `mtu: 9000` needs an underlay MTU of at least 9080 bytes. The measurements are in `experiments/perf-round2-2026-12-11.md`.

```yaml
# fragment
interface:
  mtu: 8920
```

### Routing rules and split DNS

Rules are checked in order, and the first match wins. Dimensions inside one `match` are ANDed, and values inside one list are ORed. Traffic that matches no rule follows the `allowed-ips` of its peer.

```yaml
interface:
  addresses: [10.191.0.2/24]
  private-key: <base64-private-key>
peers:
  - public-key: <base64-public-key>
    endpoint: 127.0.0.1:55120
    allowed-ips: [10.191.0.0/24]
dns:
  listen: 127.0.0.53:53
  tunnel-upstream: [10.191.0.1:53]
  direct-upstream: [192.168.99.2:53]
  redirect: true
rules:
  - match:
      domain: [api.example.com, "*.corp.example"]
    action: tunnel
  - match:
      destination-cidr: [198.18.77.0/24]
      protocol: tcp
      port: [80, 443, "8000-8080"]
    action: direct
```

The `dns` section starts a local split-DNS listener. On Linux, `redirect: true` adds an nft rule that sends port 53 traffic to that listener, which keeps DNS from leaking around it. Replies are cached for the smallest TTL in the answer (`internal/dns/cache.go`).

### Secrets with !command

`interface.private-key` and `peers[].preshared-key` accept a `!command` tag. The command runs under `sh -c` with no stdin and a 30-second timeout. Its trimmed output is validated like a literal key.

```yaml
# fragment
interface:
  private-key: !command "security find-generic-password -s woobeat -a private-key -w"
```

Anyone who can edit the config can run that command, so keep the file at mode `0600` and avoid `!command` on shared machines. On any other field, `!command` is a hard error.

### Coordinator cache and state files

- Client: `coordinator.node-token-file` holds the node credential, and `coordinator.cache-file` holds the last snapshot and its ETag. Both are mode `0600`. Do not copy a node token between nodes.
- Server: `server.coord.state-file` holds token hashes and name allocations only (Tutorial 3, Step 2).

**You should now have:** host aliases, a jumbo-frame decision, a split-DNS and rules config, and secrets kept out of the file.

## Operations and troubleshooting

### Exit codes

| Code | Meaning |
|---|---|
| 0 | Success, including `--help` |
| 1 | Broken config or runtime failure. `status` exits 1 when no state exists. |
| 2 | Bad flags. `up -h` prints the flag usage and exits 2. |
| 77 | Needs root. The config parsed clean. |

Exit 77 means rerun with root. Exit 1 means fix the config. These are the two real parse errors captured on the build host:

- `interface.mtu (line 4): invalid MTU: 100 is outside 1280-9000`
- `peers: missing required section`

A `.conf` file exits 1 with `unsupported config format .conf: use a .yaml file`.

### Reading status

```sh
./wooctl status
```

- `mode` and `interface`: the tunnel's role and device name.
- `carrier` and `listen-port`: the carrier in use and the UDP port.
- `pid`: `alive` or `dead` for the recorded process. `unknown` means the state has no PID.
- `peer` lines (kernel carrier only): the handshake age, or `never`, plus transmit and receive byte counts.
- `handshake: unavailable (userspace)`: the userspace carrier has no handshake counters.

### Cleanup after down

```sh
sudo ./wooctl down
```

`down` removes the tunnel that the state file records. With no state, it prints `wooctl: down: already cleaned (no woobeat state found)` and exits 0. After a killed process, it removes leftovers: the nft table, ip rules, routes and link. On Linux, confirm with `ip link show woobeat`, which should fail. For a server, the checks in Tutorial 2, Step 5 apply.

### The handshake never completes

Check these in order:

- **Endpoint.** The client's `endpoint` is the peer's address and listen port. A firewall that drops UDP between the hosts blocks the handshake.
- **Keys.** Each side's `public-key` is the other side's public key. Keys from another pair do not match.
- **allowed-ips.** The server entry for a client holds that client's `/32`, and the client's address matches it.
- **MTU.** If small pings work and large transfers stall, lower `mtu` on both sides.
- **Coordinator pin.** In coordinator mode, `tls-fingerprint` must equal the printed `cert-sha256`.

Run `wooctl status` on both sides. `handshake never` on a peer line means no handshake has completed with that peer.

### Where the logs go

`up` and `srv` write to stdout and stderr, which are the terminal in the foreground. To keep a record, redirect both streams: `sudo ./wooctl up -c configs/lab.yaml > wooctl.log 2>&1 &`. The e2e scripts record their runs this way.

### After a pull

Tear the old process down, rebuild, and bring the tunnel up again:

```sh
sudo ./wooctl down
go build -o wooctl ./cmd/wooctl
sudo ./wooctl up -c configs/lab.yaml
```

**You should now have:** a way to tell needs-sudo exits from broken configs, a status check for handshakes, and a cleanup path for both clean stops and killed processes.

## Server mode (egress node, Linux only)

`wooctl srv` turns a Linux host into a tunnel egress node: clients dial in
passively, reach the internet through the host's outbound interface, and
resolve tunnel names from the server itself. The platform contract — deployment shape, `up` vs `srv`, egress/NAT/`ip_forward` behaviour and the coordinator switch — is [docs/server.md](docs/server.md). Copy
`configs/server.yaml.example` to `configs/server.yaml` (0600, real keys),
then run it in the foreground. [Tutorial 2](#tutorial-2--run-your-own-egress-server-linux) builds this setup step by step:

```sh
sudo ./wooctl srv -c configs/server.yaml    # foreground; Ctrl-C tears everything down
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

`wooctl srv` can host an optional TLS coordinator that replaces hand-written peer
lists with one-time registration and a 10s snapshot poll. It binds only to a literal
intranet NIC address — wildcard, public and NAT-forwarded listeners are rejected.
See [docs/coord.md](docs/coord.md) for the protocol, pinning, config fields and
migration steps. [Tutorial 3](#tutorial-3--coordinator-managed-peers) walks through the first registration.

```sh
printf '%s\n' "$(openssl rand -hex 32)" | sudo tee /etc/woobeat/bootstrap.tokens >/dev/null && sudo chmod 0600 /etc/woobeat/bootstrap.tokens
sudo ./wooctl srv -c configs/server.yaml           # coord.listen on the intranet; prints cert-sha256
sudo ./wooctl up -c configs/coordinator.yaml       # after putting cert-sha256 in coordinator.tls-fingerprint
```

Configuration points: the server `coord:` block takes `listen`,
`bootstrap-tokens-file` (one single-use token per line, `0600`), `state-file`
(token hashes only), `public-endpoint` and `pool`. The client `coordinator:` block
takes `url`, `name`, `tls-fingerprint`, `bootstrap-token-file`,
`node-token-file` and `cache-file`; cold starts use the cached snapshot, polling is
every 10s with ETag/`304`, and static YAML fallback applies only when the
`coordinator` section is absent. `configs/coordinator.yaml.example` is the template.

## Config format

YAML is the only config format: `wooctl up -c` accepts `.yaml`/`.yml` and nothing
else — a `.conf` file is refused with `unsupported config format .conf: use a .yaml
file`. The wg-quick compatibility that shipped first was removed outright (no
import path, no conversion tool), so migrate by rewriting the file once.
`configs/sample.yaml.example` is a template, and `configs/*.yaml` / `configs/*.yml`
are gitignored because they hold keys. Day-2 settings are covered in [Config essentials](#config-essentials-day-2).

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
| wireguard-go (`golang.zx2c4.com/wireguard`, pinned `v0.0.0-20261024220952-b3bc704ef0ee`) | MIT | linked into `wooctl` as the entire data plane |
| wireguard-tools (`wg`, `wg-quick`) | GPL-2.0 | `wg genkey` runs inside the throwaway e2e container, never linked; the wg-quick config format is no longer used |
| gopkg.in/yaml.v3 (pinned `v3.0.1`) | MIT | pure-Go YAML parsing, used only in `internal/config/yaml.go` |
| sing-box | GPL-3.0-or-later | external experiment binary in `/tmp`, never linked, never committed — used only for the carrier comparison |
| boringtun | BSD-3-Clause | documented Rust alternative, not built |
| wireproxy | ISC | documented downgrade path if TUN bring-up is blocked |

GPL components stay quarantined: the core (`cmd/`, `internal/`) links only MIT code, and GPL
binaries live in the experiment layer or inside disposable containers. Nothing GPL is
vendored into this repository.
