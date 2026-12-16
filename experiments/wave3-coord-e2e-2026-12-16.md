# Coordinator (server-coord) E2E results - Wave3 acceptance (2026-12-16)

Verification script: \`~/.notebook/project/gjuoun/woobeat/plan/scripts/server-coord-e2e-linux.sh\`
Skeleton: \`~/.notebook/project/gjuoun/woobeat/plan/scripts/server-e2e-linux.sh\` (Wave1, read-only reference; same container/topology/key policy)
Raw final run output: \`/tmp/jun/server-coord-e2e/run5.out\` (212 lines、脚本 exit 0); script live log \`/tmp/jun/server-coord-e2e/server-coord-e2e-linux.log\`

## Runtime & topology

- Runtime: **\`docker\`** daemon (OrbStack context), server **\`Docker version 29.8.2, build 7fc2dff\`**. Daemon was already up; the script's \`orb start\` fallback was not needed.
- Container: disposable \`ubuntu:24.04\` (\`woobeat-server-coord-e2e\`, \`--cap-add NET_ADMIN --cap-add SYS_ADMIN --cgroupns=private --device /dev/net/tun --sysctl net.ipv4.ip_forward=1 --sysctl net.ipv4.conf.all.route_localnet=1\`), removed by the EXIT trap (verified absent after the run).
- Kernel/tools (from run log): \`Linux 7.2.12-orbstack-00394-gbecdd6130068 aarch64\`; wireguard probe \`ip link add wgprobe type wireguard && ip link del wgprobe\` passed; \`iproute2-6.1.0\`, \`wireguard-tools v1.0.20210914\`, \`DiG 9.18.39-0ubuntu0.24.04.9-Ubuntu\`, \`python3 3.12.3\`.
- Netns (root=a, wgsrv=labctl srv, clientb=b, upstream=echo 198.18.77.10:8080) with the Wave1 veth pairs \`veth-srv(192.168.99.2)/veth0(192.168.99.1)\` and \`veth-echo/veth-up(192.168.100.1)\` (upstream default route back via root, root table-100 iif rule so A-local traffic still follows the tunnel route), plus one addition: \`veth-cb(192.168.98.2)/veth-cbr(192.168.98.1)\` roots clientb to the root netns. Without it B has no path to the coordinator or to the WireGuard endpoint at 192.168.99.2 and cannot register (Wave1's B was static and needed no control-plane path).
- Keys and the two one-time bootstrap tokens are generated **inside the container only**, under \`umask 077\` in \`/root/e2e\` (mode 0600); tokens are never printed by the script.
- Server config (\`cfg-server.yaml\`, mode server, no static peers): interface \`10.191.0.1/24\`, kernel carrier, mtu 1420, \`listen-port 51820\`; \`server.egress=veth-srv\`, \`dns-suffix=woobeat\`, \`upstream-dns=[192.168.99.2:53]\` (dnsmasq stub in wgsrv answering \`forward.example\`), \`public-endpoint=192.168.99.2:51820\`, \`pool=10.191.0.0/24\`; \`coord.listen=192.168.99.2:8443\` (intranet veth address, no \`0.0.0.0\`), \`bootstrap-tokens-file=/root/e2e/bootstrap.tokens\`, \`state-file=/root/e2e/coord-state.json\`.
- Client A (root netns, \`labctl up\`): interface only \`private-key\` (\`!command cat cliA.key\`), carrier kernel, mtu 1420 - no static \`addresses\` or \`peers\`; \`coordinator.url=https://192.168.99.2:8443\`, \`name=alice\`, \`bootstrap-token-file=/root/e2e/tokA\`, \`node-token-file=/root/e2e/nodeA.token\`, \`cache-file=/root/e2e/cacheA.json\`, and \`tls-fingerprint\` extracted from \`srv.log\` (\`coord_state_version_after_restart\` fingerprints cycle per container run; run5: \`5e0393f222e440296fc35a8549ea36b38b25d687f30cdd63658e054781094b06\`); \`dns.listen=127.0.0.53:53\` with **no** static upstream (snapshot fills \`tunnel-upstream\`); plus one rule (see "Product fix 3"): \`match.destination-cidr: [198.18.77.0/24] -> tunnel\`.
- Client B (clientb netns, \`labctl up\`): same shape, \`name=bob\`, \`cliB.key/tokB/nodeB.token/cacheB.json\`, **no** \`dns:\` section.

## Assertion commands & raw outputs (final run, run5)

### 1. register

Command sequence: start \`labctl srv\` in wgsrv -> wait for \`labctl: interface woobeat-srv up\` -> extract fingerprint from the coordinator line -> generate A config with that fingerprint -> start A -> wait handshake (\`ping -c 1 -W 1 10.191.0.1\` loop) -> \`ping -c 3 -W 2 10.191.0.1\` -> read \`cacheA.json\` with the in-container \`python3\` tool -> \`srv.log\` cert line -> \`ip netns exec wgsrv wg show woobeat-srv peers\`.

\`\`\`text
6:labctl: coordinator https://192.168.99.2:8443 (cert-sha256 5e0393f222e440296fc35a8549ea36b38b25d687f30cdd63658e054781094b06)
cacheA alice allowed_ip=10.191.0.2
=== wg show woobeat-srv peers (wgsrv) ===
uFO9NppbYxHJaSx0myEOJvXQr1zc2Ef164LeTkQTezE=
assert_register=ok
\`\`\`

- A is the first pool allocation (\`10.191.0.2\`, i.e. \`10.191.0.2/32\`; the snapshot stores the bare IP, \`10.191.0.2\`, shown above as returned by python3), the coordinator cert line is printed, and the server's interface lists A's public key as a peer.

### 2. hotjoin

Command sequence: record \`cacheA.json\` version (1) -> ping A->\`10.191.0.1\` ok -> start B in \`clientb\` (server and A not restarted) -> \`cacheB.json\` bob \`allowed_ip\` -> poll \`cacheA.json\` every **10 s** for bob, cap **40 s** (client poll step) -> version before/after -> ping again.

\`\`\`text
cacheA_version_before_hotjoin=1
cacheB bob allowed_ip=10.191.0.3
hotjoin_poll_elapsed_s=10 (cap 40 s, poll step 10 s)
cacheA_version_after_hotjoin=2 (version before=1)
=== cacheA.json peers after hotjoin ===
[
 {
  "name": "alice",
  "public_key": "uFO9NppbYxHJaSx0myEOJvXQr1zc2Ef164LeTkQTezE=",
  "allowed_ip": "10.191.0.2"
 },
 {
  "name": "bob",
  "public_key": "+hPGCeWv6IHbVY+nZbofzH+KTb6Yh65m4uiPNDyZHSg=",
  "allowed_ip": "10.191.0.3"
 }
]
=== ping 10.191.0.1 (client A after hotjoin) ===
assert_hotjoin=ok
\`\`\`

- B got the second pool allocation (\`10.191.0.3\`, i.e. \`/32\`) without restarting the server or A; A picked bob up on the next 10s poll (10 s elapsed of the 40 s cap), version **1 -> 2**, and the A->server ping stayed ok across the join.

### 3. dns + TCP

Query tool: **\`dig\`** (container \`dnsutils\`).

\`\`\`text
=== dns (dig) ===
direct alice.woobeat=10.191.0.2 bob.woobeat=10.191.0.3
direct carol.woobeat_status=status: NXDOMAIN
local 127.0.0.53 alice.woobeat=10.191.0.2 bob.woobeat=10.191.0.3
tcp_echo_from_A={"path": "egress-nat", "remote": "192.168.99.2", "host": "198.18.77.10:8080"}
assert_dns=ok
\`\`\`

- Server authoritative (@\`10.191.0.1\`): \`alice.woobeat -> 10.191.0.2\`, \`bob.woobeat -> 10.191.0.3\`, \`carol.woobeat -> NXDOMAIN\`.
- A's local split DNS (@\`127.0.0.53\`): \`alice.woobeat -> 10.191.0.2\` and, after hotjoin, \`bob.woobeat -> 10.191.0.3\` (hot-updated local records; full output: \`status: NOERROR, ANSWER: 1, bob.woobeat. 60 IN A 10.191.0.3\`).
- TCP: \`curl --noproxy "*" http://198.18.77.10:8080/\` from A returns echo \`remote=192.168.99.2\` (server-egress masquerade out \`veth-srv\`).

### 4. isolation

\`\`\`text
=== isolation ping 10.191.0.3 (A -> B) ===
PING 10.191.0.3 (10.191.0.3) 56(84) bytes of data.

--- 10.191.0.3 ping statistics ---
2 packets transmitted, 0 received, 100% packet loss, time 1074ms
=== nft table inet woobeat_srv (wgsrv) ===
\t\tiifname "woobeat-srv" ip saddr 10.191.0.2 ip daddr 10.191.0.3 counter packets 2 bytes 168 drop
assert_isolation=ok
\`\`\`

- A->B times out and the post-hotjoin server nft has the peer-isolation drop rule with \`counter packets 2 > 0\` (\`10.191.0.2 -> 10.191.0.3\`).

### 5. restart

\`\`\`text
coord_state_version_before_restart=2
server exited after SIGINT (pid ...)
=== ip addr show woobeat (client A, after restart) ===
10: woobeat: <POINTOPOINT,NOARP,UP,LOWER_UP> mtu 1420 qdisc noqueue state UNKNOWN group default qlen 1000
    link/none 
    inet 10.191.0.2/24 brd 10.191.0.255 scope global woobeat
       valid_lft forever preferred_lft forever
coord_state_version_after_restart=2 (before=2)
bob.woobeat after restart=10.191.0.3
assert_restart=ok
\`\`\`

- Only the server process was SIGINTed and restarted with the same config. A re-handshakes (\`ping 10.191.0.1\` recovers), A's tunnel address is unchanged (\`10.191.0.2/24\`), the coord state version is **2 -> 2** (no rollback; a pure restart bumps nothing), the spent bootstrap tokens stayed spent (the second server start adds no new nodes: \`2 peers\`), and \`bob.woobeat\` still resolves to \`10.191.0.3\`.

### 6. teardown

\`\`\`text
clientB exited after SIGINT (pid 2743)
clientA exited after SIGINT (pid 2673)
server exited after SIGINT (pid 2904)
... (cliA.log shows "run: ip route add 198.18.77.0/24 dev woobeat" and teardown "run: ip rule del pref ... / ip route flush table 51820 / ip route del 198.18.77.0/24 dev woobeat")
labctl: teardown requested
labctl: interface woobeat down     (B and A)
labctl: interface woobeat-srv down   (server, restarted instance)
teardown_checks=links_absent nft_absent state_absent procs_absent
\`\`\`

- SIGINT order B, A, server; all log \`interface ... down\`. Asserted: no \`woobeat\` link in root/clientb, no \`woobeat-srv\` in wgsrv, no \`table inet woobeat_srv\`, neither \`/tmp/woobeat-state.json\` nor \`/tmp/woobeat-server-state.json\` exists, and no \`labctl\` process remains. The container itself is removed by the trap.

## 收口行

\`\`\`text
server-coord-e2e: PASS register=ok hotjoin=ok dns=ok isolation=ok restart=ok teardown=clean
\`\`\`

Script exit code 0. Exactly one \`PASS\` line in the final run output, no \`FAIL:\` lines.

## Product fixes exposed by this acceptance

Three minimal fixes were required for the spec'd configuration to work end-to-end. \`go test ./...\` is green after each one (final: all 7 packages ok).

1. **Coordinator client \`dns:\` without upstream rejected at parse time.** \`parseYAMLTopDNS\` rejected a \`dns:\` block with no \`tunnel-upstream\`/\`direct-upstream\`, but client A's spec uses exactly that ("不写 upstream,靠快照填充") and \`applySnapshotToConfig\` fills \`tunnel-upstream\` from the snapshot later. Fix (\`internal/config/yaml.go\`): the "at least one upstream" check moved to end-of-parse and is skipped when a \`coordinator:\` section is present; static configs keep the exact same rejection/line. Tests: \`TestParseYAMLCoordinatorDNSWithoutUpstreamAllowed\`, \`TestParseYAMLStaticDNSWithoutUpstreamRejected\`. (First formal run stopped here: \`labctl up\` failed config load for A.)
2. **Hotjoin snapshot never applied to the local split-DNS table: \`peer allowed-ips changed ([] -> [10.191.0.0/24]); restart required\`.** Bring-up skips the interface subnet when building \`Tunnel.routes\` (kernel installs it as the connected route), but \`Tunnel.UpdatePeers\` compared the desired pool \`10.191.0.0/24\` against the empty route list and aborted before \`UpdateLocalRecords\` ran, so \`bob.woobeat\` stayed NXDOMAIN on 127.0.0.53 despite the server DNS answering. Fix (\`internal/wg/carrier.go\` \`excludeLocalPrefix\`, applied in both \`tun_linux.go\` and \`tun_darwin.go\`): exclude the interface-subnet prefix when comparing desired vs installed routes; a genuine new /32 is still rejected ("restart required" preserved). Test: \`TestTunnelUpdatePeersIgnoresLocalSubnet\`.
3. **Coordinator snapshot peer's \`allowed-ips\` is pool-only, so a \`destination-cidr\` tunnel rule had no WireGuard cryptokey route and egress was unreachable.** With the rule added, \`curl\` fails instantly ("Failed to connect ... Couldn't connect to server", exit 7) despite the route/policy being correct. Fix (\`cmd/labctl/coordinator.go\`): \`tunnelDestinationCIDRs\` collects destination CIDRs from the client's \`tunnel\` rules and \`serverPeerFromSnapshotWithRoutes\` widens the snapshot server peer with them at both bring-up (\`applySnapshotToConfig\`) and the poll path (\`cmd/labctl/up.go\`), mirroring the static sample shape (rule + peer allowed-ips). Test: \`TestApplySnapshotWidensServerPeerWithTunnelDestinationCIDRs\`.

## ### Notes - 未覆盖项 (如实说明)

- **IPv6 / full-tunnel / app rules / domain rules / DNS \`redirect\`**: not exercised this run. Client A uses a destination-CIDR rule only (the egress route the snapshot cannot supply, product fix 3); no domain or app rules are present.
- **Bootstrap-token reuse / spent-token-after-restart enforcement**: indirectly covered (the second server start loaded the same tokens file and created no new nodes, \`2 peers\`), but no explicit "reuse a spent token -> refused" (401) assertion was made.
- **Node-token auth failures / TLS fingerprint mismatch / wildcard-listen rejection / coord endpoint security**: not asserted here (\`docs/coord.md\` binding rules). Client configs use the intranet veth address only; the fingerprint is pinned and matched (registration would fail otherwise).
- **Pool exhaustion, node removal/re-registration, cold-start from cache**: not exercised (only graceful register -> hotjoin -> restart -> teardown of alice/bob).
- **\`forward.example\` upstream forwarding**: the dnsmasq stub is up (\`192.168.99.2:53\` listening) but no forwarded query is asserted in this lane (Wave1 covered it).
- **\`ip_forward\` restore (0->1->0 branch)** and **\`wg_transfer\` byte-count evidence** are not re-asserted here (Wave1). Here "teardown = clean" covers links/nft/state/processes only.

## Run history (attempts)

| Run | Stop point | Disposition |
|---|---|---|
| 1 | \`FAIL: local bob.woobeat = , want 10.191.0.3\` | register/hotjoin ok; product fix 2 (below) |
| 2 | same, + diagnostics | root-caused to \`peer allowed-ips changed ([] -> [10.191.0.0/24])\` in cliA.log |
| 3 | \`curl: (28) Connection timed out\` (TCP egress) | added destination-cidr rule -> product fix 3 |
| 4 | \`curl: (7) Failed to connect ... after 0 ms\` | snapshot peer pool-only cryptokey -> product fix 3 |
| 5 | **exit 0, PASS line** | accepted |

(Attempt 1-2 stop was product fix 1 for the dns-no-upstream config; fixes 1-3 are listed above in order applied across runs.)
