# Wave5 E2 userspace-client direct E2E results - 2026-12-16

Verification script: `~/.notebook/project/gjuoun/woobeat/plan/scripts/server-b2-userspace-direct-e2e-linux.sh` (synced copy: workspace `scripts/server-b2-userspace-direct-e2e-linux.sh`).

Variant of `server-b2-direct-e2e-linux.sh`: same four-netns topology, both clients use `carrier: userspace`, server stays `carrier: kernel`. Container runs privileged with `--device /dev/net/tun`; TUN was present and usable inside the container:

```text
tun_device=crw-rw-rw- 1 root root 10, 200 Dec 18 01:19 /dev/net/tun
```

Final run output: `/tmp/jun/server-b2-userspace-e2e/run-final.out` (exit 0; closing PASS line appears exactly once). Container `woobeat-server-b2-userspace-e2e` removed by EXIT trap.

## Formal runs

- run1: FAIL - direct ping 3 transmitted, 2 received (33% loss); server isolation counter stayed flat at 4 across the pings.
- run2: FAIL - direct ping 3 transmitted, 1 received (66% loss); same symptom (first direct ping passes, subsequent ones vanish without incrementing the server drop counter). Diagnosed as product bug 1 below.
- after fix run: PASS, same closing line (run completed in background after the tool wrapper's 60s codemode limit).
- final formal run: PASS, exit 0, closing line once: `server-b2-userspace-e2e: PASS direct=ok fallback=ok switch-off=ok isolation=ok teardown=clean`.

## Product fix exposed by acceptance

1. **internal/wg/carrier_userspace.go** (+ unit test in `internal/wg/carrier_peer_update_test.go`): wireguard-go `IpcGet` renders `public_key` as lowercase hex, while `config.Key.String()` and the kernel carrier report base64. `userspaceCarrier.Status` copied the hex into `PeerStats.PublicKey`, so `cmd/labctl/up.go` built the handshake map with hex keys while `directTracker` entries were keyed by base64 `config.Key.String()`. Every userspace direct peer therefore looked like it never handshaked and was removed by the 15s no-handshake watchdog right after the first successful ping. Minimal fix: normalize the IpcGet hex key to base64 in `Status` (`normalizeUserspacePublicKey`, unchanged on malformed values). No other product files changed.

## Raw evidence (final run)

### userspace `labctl status` (root netns, client A)

```text
=== labctl status (root netns, userspace client A) ===
client:
  mode: client
  interface: woobeat
  carrier: userspace
  pid: 2722 (alive)
  listen-port: unknown
  handshake: unavailable (userspace)
server:
  mode: server
  interface: woobeat-srv
  carrier: kernel
  pid: 2654 (alive)
  listen-port: 51820
  peers: unavailable (file does not exist)
assert_status_userspace=ok
```

### 1. direct

- Established direct probe at t=13s: `cacheA_bob_eps=[10.191.0.3:51832,192.168.98.2:51832]`, `direct_probe ping_rc=0 srv_counter_before=4 after=4`.
- Direct ping A->B: `3 packets transmitted, 3 received, 0% packet loss`; server `woobeat_srv` isolation drop counter `4 -> 4` (`srv_drop_counter_direct_delta=0`).
- DNS stayed intact: `dig bob.woobeat direct=10.191.0.3 local=10.191.0.3`; server tunnel IP ping 2/2; `assert_direct=ok`.

### 2. fallback

- B inbound UDP 51832 blocked with nft table `b2block`.
- Watchdog removal observed at t=29s: probes before then showed `delta=0` (ping failed, server counter flat); at t=29s `fallback_probe ping_failed=1 srv_counter_before=4 after=5 delta=1`, logged `direct_path_after_fallback=removed`.
- Fallback ping A->B failed 100% loss; server counter `5 -> 7` (`fallback_counter_before=5 after=7 delta=2`); `assert_fallback=ok`.

### 3. rebuild + switch-off

- After unblocking B, direct path rebuilt at elapsed=54s: `rebuild_probe ping_rc=0 srv_counter_before=19 after=19`, `direct_rebuild_after_cooldown=ok elapsed=54s`.
- B restarted with `direct-peers: false` (still `carrier: userspace`).
- Direct path removal observed at t=32s: `switchoff_probe ping_failed=1 srv_counter_before=19 after=20 delta=1`, logged `direct_path_after_switchoff=removed`.
- Switch-off ping A->B failed 100% loss; server counter `20 -> 22` (`switchoff_counter_before=20 after=22 delta=2`); server tunnel IP ping 2/2; `bob.woobeat after switch-off=10.191.0.3`; `assert_switch_off=ok`, `assert_isolation=ok`.

### 4. teardown

```text
teardown_checks=links_absent nft_absent state_absent procs_absent
server-b2-userspace-e2e: PASS direct=ok fallback=ok switch-off=ok isolation=ok teardown=clean
```

SIGINT exited all three labctl processes; client/server down lines present; no leftover links/nft tables/state files/processes; container removed.

## Closing line

```text
server-b2-userspace-e2e: PASS direct=ok fallback=ok switch-off=ok isolation=ok teardown=clean
```

## Verification

- `go test ./... -count=1`: all packages ok.
- `GOOS=linux go vet ./...`: ok.
- No woobeat containers left (`docker ps -a` empty for woobeat); no `.bak` files.

## Uncovered

- Userspace client peer tables are not externally inspectable (no kernel wg device; `labctl status` intentionally reports `handshake: unavailable (userspace)`). Direct/fallback/switch-off peer presence is therefore asserted behaviorally via end-to-end ping plus the server `woobeat_srv` isolation drop counter, not by dumping a userspace peer listing.
- Server remains kernel-only as specified; userspace server / NAT traversal / hub relay for direct pairs are out of scope.
- Switch-off still exercises the stale-handshake removal path because the client `direct-peers: false` switch is not carried in the coordinator snapshot; desired-disappearance removal remains unit-test covered.
