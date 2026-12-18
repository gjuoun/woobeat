# Multi-dimensional routing rules

How `labctl` decides whether traffic traverses the WireGuard tunnel or stays direct across
`domain`, `app`, `destination-cidr`, `port`, and `protocol`, how Linux enforces rules in
the kernel fast path with zero userspace data-plane copies, and where macOS boundaries stand.

## Rule semantics (`internal/config` + `internal/rules`)

- **Ordered first-match-wins** — top-level `rules:` are evaluated strictly from top to bottom.
  Putting a `domain` rule ahead of an `app` rule allows overriding a browser's default action
  for specific domains (e.g., `api.example.com` and `*.corp.example` via tunnel while the rest
  of `chrome` / `firefox` / `Safari` stays direct).
- **Dimensions inside one rule are ANDed; values in a list are ORed** — a rule specifying
  `destination-cidr: [198.18.77.0/24]`, `protocol: tcp`, and `port: [80, 443, "8000-8080"]`
  matches only TCP traffic to that subnet on those ports.
- **Fallback** — packets matching no explicit rule fall back to the union of `peers[].allowed-ips`
  (longest-prefix CIDR match → `tunnel`; no match → `direct`). For full-tunnel + exceptions,
  set `allowed-ips: [0.0.0.0/0]`; for app-only tunneling, set `allowed-ips: [0.0.0.0/0]`
  (WireGuard cryptokey permission) and terminate `rules:` with `destination-cidr: [0.0.0.0/0]`
  → `action: direct`.
- **Strict validation** — unknown keys, duplicate keys, invalid domains/ports/actions/carriers,
  and `!command` outside `interface.private-key` / `peers[].preshared-key` are hard parse errors.
  Using `domain` rules without a top-level `dns:` section (or missing the matching direction's
  upstream) fails at parse time rather than silently leaking DNS.

## Linux fast-path enforcement (`carrier: kernel` + `nftables` + `ip rule` + `cgroupv2`)

Data-plane traffic never copies into userspace (`wireguard.ko` via `wgctrl` + `netlink`):

- **Policy routing (`ip rule` + `table 51820`)**:
  - `pref 5180`: `fwmark 0x51820 lookup main` — WireGuard outer encrypted UDP packets
    (`FirewallMark = 0x51820`) and traffic explicitly marked `direct` never loop back into the tunnel.
  - `pref 5181`: `fwmark 0x51821 lookup 51820` — traffic explicitly marked `tunnel` exits via `woobeat`.
  - `pref 5182` / `pref 5183`: `fwmark 0x51822` (direct DNS upstream) → `main`, `fwmark 0x51823`
    (tunnel DNS upstream) → `table 51820`.
  - `pref 5184` / `pref 5185` (only when `0.0.0.0/0` is in `allowed-ips`): `lookup main suppress_prefixlength 0`
    followed by `lookup 51820`, keeping local/connected subnets direct while tunneling default traffic.
- **nftables `table inet woobeat`** (`type route hook output priority mangle`):
  - Renders every rule in declaration order with atomic `counter accept` rules so first-match-wins
    is enforced directly by netfilter.
  - **Domain rules**: each rule with `domain:` owns an IPv4 timeout set (`@domain_r<idx>_<action>`)
    and its IPv6 twin set (`@domain_r<idx>_<action>6`). The local split-DNS forwarder (`internal/dns`)
    routes each DNS query strictly to `tunnel-upstream` (marked `0x51823`) or `direct-upstream`
    (marked `0x51822`) and **synchronously** inserts resolved A records into the IPv4 set and AAAA
    records into the IPv6 set (both with TTL timeout) **before** sending the DNS reply to the client,
    eliminating first-packet races.
  - **App rules**: Step 1 container capability probing confirmed `cgroupv2` (`nft socket cgroupv2 level 1`)
    is available (`ebpf` `BPF_PROG_TYPE_CGROUP_SOCK` rejected with `errno=22`). `labctl` creates
    `/sys/fs/cgroup/woobeat-app-<app>` for each referenced process name and runs a lightweight `/proc`
    watcher (plus direct cgroup placement via `cgroup.procs` / systemd slices).
  - **DNS leak prevention (`dns.redirect: true`)**: a `nat output` (`dstnat`) chain redirects all
    non-loopback UDP/TCP port 53 traffic (excluding marks `0x51822` / `0x51823`) to the local
    split-DNS listener, catching applications that bypass `/etc/resolv.conf`.
  - **Postrouting SNAT safety net**: only rewrites source IP when policy re-routing moves a flow
    across interfaces (`woobeat` vs physical NIC), preserving pure L3 end-to-end TCP semantics
    (no userspace TCP termination).
- **Teardown**: `Close()` (and `labctl down` leftovers cleanup) atomically deletes
  `table inet woobeat`, all `pref 5180..5185` `ip rule` entries, `table 51820`, app cgroup
  directories, the local DNS listener, and the `woobeat` netlink interface.

## macOS staged parity & explicit platform boundaries

- **Shared schema & engine**: macOS parses the exact same YAML schema and compiles `internal/rules.Engine`.
- **Carrier**: macOS supports `carrier: userspace` (embedded `wireguard-go` + `coalescingTUN(batch=2, win=0)`).
  Specifying `carrier: kernel` returns an explicit `ErrUnsupportedCarrier` error at bring-up.
- **Per-app rules (`app:`)**: **not implemented on macOS**. Reliable per-app filtering on macOS
  requires a signed Apple Network Extension (`NEFilterDataProvider` / `NETransparentProxyProvider`)
  with developer entitlements; `lsof`/`pf` userland polling suffers short-connection races and leaks.
  Running a config containing `app:` rules on darwin fails loudly with
  `app rules are unsupported on darwin without Network Extension` rather than silently leaking direct.
- **Domain rules**: when `dns:` is configured on darwin (without `app:` rules), `labctl` starts the
  split-DNS forwarder and installs dynamic `/32` host routes for tunnel-matched answers, cleaned up on `Close()`.

## Known protocol limits & privacy policy

- **DoH / DoT**: DNS-over-HTTPS (TCP/443) and DNS-over-TLS (TCP/853) bypass port-53 transparent
  redirection (`dns.redirect: true`). Clients requiring strict domain-based splitting must disable
  browser-internal DoH or route the DoH resolver IP explicitly.
- **QUIC / HTTP3 & ECH**: this implementation deliberately avoids TLS ClientHello SNI sniffing on the
  data plane because SNI inspection breaks under Encrypted Client Hello (ECH), fails on QUIC/HTTP3
  encrypted Initial packets, and conflicts with zero-copy kernel forwarding.
- **Privacy minimization**: `internal/dns` tracks only aggregate atomic counters (`TunnelQueries`,
  `DirectQueries`, `CacheHits`, `Errors`) and does **not** log plaintext queried domain names in
  default info/error logs.

## Evidence

- Linux container E2E verification (app forward, app reverse, exact + wildcard domain split,
  rogue port-53 DNS leak test with dual `tcpdump` + `dnsmasq`, clean teardown):
  `experiments/rules-e2e-2026-12-12.md`.