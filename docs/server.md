# Server mode (Linux only)

`wooctl srv` is the egress-node mode: passive peers dial in to a fixed WireGuard port, resolve tunnel names from the server itself, and reach the outside through the server host's egress interface (masqueraded). This is a Linux-only platform contract. On darwin, `wooctl srv` fails explicitly (see "Darwin behaviour") instead of silently degrading to a userspace tunnel that cannot forward. The decision record is `experiments/wave5-darwin-server-decision-2026-12-16.md`.

## Deployment shape

- **Host:** a Linux host (bare metal, VM or root-capable container) with either the kernel WireGuard carrier (`carrier: kernel`) or `/dev/net/tun` for the userspace wireguard-go carrier (`carrier: userspace`), plus the `ip` (`iproute2`) and `nft` (`nftables`) binaries and a writable `/proc/sys/net/ipv4/ip_forward`. Bring-up runs an upfront preflight check before touching kernel state and requires root; a non-root run prints the sudo command and exits `77`, same as client mode.
- **Process:** foreground. `sudo ./wooctl srv -c configs/server.yaml` holds the tunnel, the authoritative DNS listener and (optionally) the coordinator until Ctrl-C / SIGTERM, which reverses bring-up in full.
- **Config:** `configs/server.yaml.example` copied to a `0600` real file. `interface.listen-port` is required and fixed - peers are passive and dial in, so an ephemeral port `0` would be unreachable.
- **State:** `/tmp/woobeat-server-state.json` (`kind: server`) records the interface, egress, listen port, the original `ip_forward` value (only when bring-up changed it: original `0` rewritten to `1` and recorded as `ip_forward_orig: 0`; an original `1` is left alone and nothing is recorded, so teardown never undoes a switch somebody else enabled), the original IPv6 forwarding value (`ipv6_forward_orig`, recorded only when the config has IPv6 tunnel addresses and bring-up changed it the same way), and the NAT table name, so `wooctl down` can clean leftovers after a crashed `srv` process.

## up vs srv

|  | `wooctl up` (client) | `wooctl srv` (server) |
|---|---|---|
| Config selector | `mode` omitted or `client` | top-level `mode: server` (required) |
| Role | active initiator: dials out to its peers | passive egress node: peers dial in, server never dials out |
| Platforms | darwin + Linux | **Linux only** |
| Carrier | darwin: userspace wireguard-go only (explicit `carrier: kernel` is rejected); Linux: `auto`/`kernel`/`userspace` | explicit `carrier: kernel` or `carrier: userspace` (`auto` is rejected) |
| Config sections | `dns:` / `rules:` are client-only | `server:` section (`egress`, `upstream-dns`, `dns-suffix`); top-level `dns:`/`rules:` are rejected |
| Peers | may carry dialled `endpoint`s | no `endpoint`; `name` plus exactly one `allowed-ips` `/32` (the peer's tunnel IP) |
| Routes / forwarding | installs route entries for tunnel CIDRs via its own interface | installs no client routes; forwards peer traffic out `server.egress` |
| DNS | split-DNS forwarder / tunnel upstream per client config | authoritative `<peer>.<dns-suffix>` at the server tunnel IP port 53, other names forwarded to `server.upstream-dns` |
| Privileged footprint | utun/kernel interface + address + routes | kernel interface + `ip_forward` (+ IPv6 forwarding when the config has IPv6 tunnel addresses) + the `woobeat_srv` nft table + DNS listener |

## Egress, NAT and ip_forward

Underlying bring-up is `internal/wg/server_linux.go`; a failure at any step rolls the earlier steps back.

1. **Carrier bring-up** (`kernel` via netlink or `userspace` via `/dev/net/tun` + wireguard-go) creates interface `woobeat-srv` with the server address and static peers (or the coordinator snapshot) applied.
2. **ip_forward** - reads `/proc/sys/net/ipv4/ip_forward`: value `0` writes `1` and records the original `0` in state; value `1` leaves it alone and records nothing (teardown must not undo a switch somebody else enabled); any other value is an error with the interface rolled back.
3. **IPv6 forwarding** - only when `interface.addresses` contains an IPv6 address: reads `/proc/sys/net/ipv6/conf/all/forwarding` with the same semantics as `ip_forward` (`0` writes `1` and records the original `0` as `ipv6_forward_orig` in state; `1` leaves it alone and records nothing; any other value is an error and bring-up rolls back, including the `ip_forward` change). Configs without an IPv6 tunnel address never touch this sysctl.
4. **nftables** - one dedicated table `table inet woobeat_srv`, deleted as a unit at teardown: `input` accepts UDP/TCP port 53 arriving on the tunnel interface (authoritative DNS ingress); `forward` drops between peer tunnel addresses (peer isolation: a peer can resolve `<other>.woobeat` but packets to it are dropped) then accepts tunnel-interface to egress forwarding; `postrouting` masquerades out `server.egress`, so replies return to the server host rather than to unroutable tunnel addresses.
5. **Authoritative DNS** on `<first tunnel address>:53` (zone `server.dns-suffix`, records and allowed sources derived from peers).

Teardown (signal handler, or `wooctl down` leftover cleanup) reverses this: stop DNS, delete the whole `woobeat_srv` table, restore `ip_forward` and IPv6 forwarding (`/proc/sys/net/ipv6/conf/all/forwarding`) only when bring-up recorded an original value for them (original `1` case: nothing recorded, nothing restored), delete the interface, remove the state file. IPv6 egress (NAT/masquerade out `server.egress` for IPv6) is not in the current scope; tunnel IPv6 forwarding above is separate from egress NAT.

## Coordinator switch

The coordinator is an optional switch **inside** the server config (`server.coord:`, see [docs/coord.md](coord.md)); it is not a separate darwin service, and enabling it does not make `srv` work anywhere it did not before.

| `server.coord` | Behaviour |
|---|---|
| absent (default) | Static `peers:` only. No coordinator listener; peer changes need a restart. |
| present | `srv` additionally hosts the TLS coordinator on the literal intranet `coord.listen` address, allocates one host address per node from `server.pool` (`/32` for an IPv4 pool, `/128` for an IPv6 pool), and applies each new snapshot live via `ServerTunnel.UpdatePeers` (carrier, then nft, then DNS). |
| `server.coord.relay-pairs` | Hub relay whitelist of unordered node-name pairs (`- [alice, bob]`): empty/absent by default (默认关, off, no relay rules); when set, the server nft forward chain forwards between those pairs. Server-only (not sent in snapshots; clients unchanged). Changes require restarting `wooctl srv` (重启生效). See [docs/coord.md](coord.md) "Hub relay". |

Because the coordinator is hosted by `srv`, it is Linux-hosted too. Darwin client nodes are unaffected: they consume the coordinator through `wooctl up` (`coordinator:` client block, certificate pinning, cached snapshot fallback - all in [docs/coord.md](coord.md)).

## Darwin behaviour

Darwin is a client platform (`up` on a userspace-carrier utun). A root run of `srv` on darwin stops at bring-up with:

```text
server mode needs Linux + kernel carrier only: server bring-up is Linux-only (kernel carrier + nft NAT + ip_forward); darwin srv is unsupported — run the server on Linux, see docs/server.md
```

No interface, route or forwarding state is created, and there is no silent fallback to a userspace "server" that would accept handshakes but could not forward traffic. (A non-root darwin `srv` run reports the usual sudo guidance and exits `77` before reaching this check.)

## Userspace server on hosts without kernel WireGuard

Linux VMs and cloud-computer guests built without `CONFIG_WIREGUARD` (no kernel WireGuard module, e.g. custom kibovm kernels) can still run `wooctl srv` by setting `interface.carrier: userspace` in `server.yaml`.

### Prerequisites probe

```bash
ls -l /dev/net/tun                         # must exist and be accessible
sudo command -v ip nft                     # iproute2 + nftables required
cat /proc/sys/net/ipv4/ip_forward          # must be readable/writable (0 or 1)
```

`wooctl srv` checks `ip`, `nft`, and `/dev/net/tun` upfront before modifying any kernel state.

### Portable static binary usage

Build self-contained `CGO_ENABLED=0` binaries (no Go toolchain or glibc version dependency on the target host):

```bash
just dist                                  # builds linux/amd64, linux/arm64, darwin/arm64, darwin/amd64 (+ universal on macOS) + SHA256SUMS into dist/
```

Copy `dist/wooctl-linux-amd64` (or `linux-arm64`) and a `0600` `server.yaml` onto the target host and run:

```bash
./wooctl-linux-amd64 version
sudo ./wooctl-linux-amd64 srv -c server.yaml
```

### Caveats & teardown

- **Throughput:** userspace wireguard-go has lower peak throughput and higher CPU overhead than kernel WireGuard. Use `carrier: kernel` on VPS/bare-metal hosts where the kernel module is available; use `carrier: userspace` on module-less kernels.
- **No systemd:** on init-less guests, run in foreground or under `setsid`/`tmux` and stop with `SIGINT`/`SIGTERM` or `sudo ./wooctl down`. Clean teardown deletes `woobeat-srv`, removes `table inet woobeat_srv`, restores `ip_forward` if changed, and removes `/tmp/woobeat-server-state.json`.
- **Client emergency recovery (`wooctl reset`):** if a client's DNS or routes are left behind after a crash or missing state file, preview with `./wooctl reset --dry-run` and recover with `sudo ./wooctl reset` (accepts `--service <name>` on macOS).
