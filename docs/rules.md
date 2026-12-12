# Split routing rules

How `labctl` decides whether a destination goes through the tunnel or stays direct,
and where the per-app hook stands.

## Semantics

- **Rule source** — the tunnel CIDR set is the union of every `[Peer] AllowedIPs` entry in
  the client config. That is the only input: no DNS lookups, no domain rules, no
  host-by-host exceptions this round.
- **Decision** — `Match(dst)` returns `Route` when the destination falls inside a tunnel
  CIDR and `Direct` otherwise. A destination that matches nothing is **direct**, the
  same default as a kernel routing table with no route for that prefix.
- **Longest prefix wins** — overlapping CIDRs resolve like a route table: with
  `10.0.0.0/8` and `10.191.0.128/25` in the set, `10.191.0.200` resolves to the
  `/25` (`MatchPrefix` returns it). Rules are deduplicated and host bits masked off
  at construction.
- **IPv6** — `fd00:191::/64` style prefixes work the same way; IPv4-mapped destinations
  are unmapped before matching.

## What the kernel actually carries

On macOS the decision becomes a route, not a filter: `labctl up` installs one
`route add -net <cidr> -interface utunN` per tunnel CIDR (see `internal/wg/routes.go`).
The interface address from `[Interface] Address` produces a connected route for its own
subnet automatically, so only the *other* tunnel CIDRs need an explicit route.
Anything without a route keeps following the default route, i.e. it stays direct
— both the decision and the enforcement agree by construction.

## Per-app hook

`AppMatcher` is an interface with a no-op implementation (`NoopAppMatcher`). Nothing
calls it yet: the CIDR path decides every packet. That is deliberate — see below.

## Platform status for desktop per-app

- **Windows** — the only desktop platform with reliable, shipped process-level
  splitting: **WireSock Secure Connect** (tunneled/non-tunneled apps by process
  name or exe path, tunneled apps win when both lists match) and **TunnlTo**
  (process/IP whitelists, needs a kernel driver).
- **macOS** — no reliable process-level mechanism. `pf` and routing-table hacks
  leak and misfire; there is no supported API that asks "which process owns this
  packet" for a `utun` device. The research note behind this repo
  (`~/.notebook/project/gjuoun/woobeat/research/wireguard-mesh-research.md`,
  §"第三方补 per-app") records the same conclusion: macOS/Linux have no official or
  mature project doing it.
- **Android** — per-app exists, but it is the platform's `VpnService` allow/disallow
  list (system UI, DPC-controllable), not something a client implements.
- **Cross-platform rule engines** — sing-box exposes `process_name` /
  `process_path` / `package_name` matchers. It is the escape hatch if per-app is
  required on macOS, at the cost of pulling GPL-3.0 code into the data path —
  which is why it stays an external experiment binary here, not a dependency.

Net effect this round: per-app is an interface plus this documentation, not a
feature. On macOS the honest answer is "route by destination only"; anyone
needing process-level splitting on Windows should be pointed at WireSock or
TunnlTo rather than at a from-scratch reimplementation.

## Other platforms

macOS and Linux have a bring-up this round: `internal/wg/tun_darwin.go` creates the
interface with wireguard-go's `tun.CreateTUN` and configures it with `ifconfig` /
`route`; `internal/wg/tun_linux.go` does the same through `/dev/net/tun` and `ip`. On the
remaining platforms `internal/wg/tun_other.go` returns "implemented for macOS and Linux
only in this round", so a Windows build compiles and fails loudly instead of half-working.

What a port needs:

| Platform | Interface | Address | Routes | Notes |
|---|---|---|---|---|
| macOS (done) | `utun<N>` via `tun.CreateTUN("utun", mtu)` | `ifconfig utun<N> inet <addr> <addr> netmask <hex>` | `route -n add -net <cidr> -netmask <mask> -interface utun<N>` | `ifconfig` also creates the connected route for the interface subnet, so that CIDR is skipped |
| Linux (done) | `/dev/net/tun` (`tun.CreateTUN("woobeat", mtu)`) | `ip address add <cidr> dev <iface>` | `ip route add <cidr> dev <iface>` | needs `CAP_NET_ADMIN`/root; `ip address add` also creates the connected route, so that CIDR is skipped; `ip rule` is the lever for policy routing |
| Windows | Wintun (`golang.zx2c4.com/wintun`) | adapter address via `netsh`/WinAPI | `route add` / WFP | only platform with a viable per-app story, via WireSock/TunnlTo, not via `utun`-style routing |

## Linux implementation status (this round)

- Interface creation, address assignment and per-CIDR routes: implemented in
  `internal/wg/tun_linux.go`, with the exact command lines asserted by
  `internal/wg/routes_ip_test.go`.
- Non-root Linux runs return `ErrNeedsRoot` and exit `77`, same contract as macOS; in a
  root container the check passes and no sudo prompt is involved.
- `labctl down`'s leftovers branch is still macOS-only (`route delete`). The supported
  Linux teardown is SIGINT/SIGTERM to the `up` process, which deletes the routes, stops
  the device and closes the TUN; the interface disappears with its last fd.
- The privileged bring-up is exercised in a disposable Ubuntu 24.04 container during
  this round; the measured result lives under `experiments/`.

## macOS implementation status (this round)

- Interface creation, address assignment and per-CIDR routes: implemented, with the exact
  command lines asserted by `internal/wg/routes_test.go`.
- Privileged bring-up end-to-end: **not yet executed** — see
  `experiments/e2e-2026-12-11.md`. The blocker is non-passwordless `sudo` in the build
  environment, not a design failure.
- Split routing decision logic: implemented and covered by `internal/rules` tests
  (longest prefix, default direct, IPv6, no-match).

