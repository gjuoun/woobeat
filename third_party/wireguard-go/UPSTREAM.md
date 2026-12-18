# UPSTREAM — vendored wireguard-go fork

- **Module path:** `golang.zx2c4.com/wireguard`
- **Pinned upstream version:** `v0.0.0-20261024220952-b3bc704ef0ee`
- **Source:** Go module cache copy of `$(go env GOMODCACHE)/golang.zx2c4.com/wireguard@v0.0.0-20261024220952-b3bc704ef0ee`
  (upstream repo: https://git.zx2c4.com/wireguard-go, mirror: https://github.com/WireGuard/wireguard-go).
  Copied verbatim; no upstream source file is modified.
- **Copy date:** 2026-12-18
- **License:** MIT (see `LICENSE` in this directory)
- **Wiring:** the root `go.mod` keeps `require golang.zx2c4.com/wireguard v0.0.0-20261024220952-b3bc704ef0ee` and adds
  `replace golang.zx2c4.com/wireguard => ./third_party/wireguard-go`.

## Local patch list

Every local patch to this fork must be listed here.

| File | Purpose | Lane | Upstreamable |
|---|---|---|---|
| `device/send.go` | Parallelize encryption inside one outbound container across `RoutineEncryption` workers and let the sequential sender merge already-encrypted containers into one `SendBuffers` call | B | Candidate (recommend two upstream PRs: parallel encryption is protocol-neutral; sender merge is a perf change) — a per-container atomic work cursor plus token refcount keeps the existing mutex-as-completion barrier, nonce order, and send order; sender uses non-blocking `TryLock` and preserves FIFO order up to `maxBatchSize` |
| `device/send_parallel_test.go` | Fork unit tests for parallel encryption degree, packet/nonce order, whole-container completion barrier, sender merge/cap/pending, and Close cleanup | B | Fork-only test (can accompany the upstream patches) |
| `tun/tun_linux.go` | `Read` reads vnetHdr directly into caller headroom when `offset >= virtioNetHdrLen` (in-place parse for non-GSO and GSO segment 0; `readBuff` fallback when headroom is absent/short). | C | yes — candidate upstream |
| `tun/offload_linux.go` | `handleVirtioRead`/`gsoSplit` handle in-place buffers (skip self-copy of first segment), fold pseudo-header addresses/protocol once per GSO packet, copy headers once, and preserve original TCP flags across segments; later segments copy a pristine stack header template so an in-place first segment's checksum writes never leak into other segments. | C | yes — candidate upstream |
| `tun/checksum.go` | Split `pseudoHeaderChecksumBase`/`pseudoHeaderChecksumNoFoldLen` so `gsoSplit` folds src/dst/protocol once and only totalLen per segment; checksum semantics unchanged. | C | yes — candidate upstream |
| `device/pools.go` | `WaitPool` keeps a small GC-resilient reserve batch (32 objects) to avoid re-allocating 64KiB message buffers after every GC while leaving the `sync.Pool` Get/Put fast path unchanged. | C | yes — candidate upstream |
| `tun/tun_linux_test.go` | Linux tests for direct in-place `NativeTun.Read` and byte-equality of staging vs in-place `handleVirtioRead` GSO splits. | C | yes — tests for the tun patches |
| `tun/checksum_test.go` | Tests for reused pseudo-header base across lengths and zero-alloc assertions for checksum helpers. | C | yes — tests for the checksum patch |
| `device/pools_test.go` | Test that `WaitPool` reserve serves a Get after GC without new allocations. | C | yes — test for the pool patch |
| `device/send.go` (chunk/spin) | Group token work into contiguous chunks (three tokens for containers over 10 elements) and let encryption workers 1–4 briefly spin up to 10 ms (with `runtime.Gosched`) for the next token to cut channel wakeup latency; container mutex barrier, nonce order and FIFO send order unchanged. | W2 | Candidate — incremental on the parallel-encryption patch |
| `conn/conn.go` | Extract `prettyName(uintptr)` from `ReceiveFunc.PrettyName` so `LeaseReceiveFunc.PrettyName` shares the same short-name logic. | A | yes — tiny refactor accompanying the lease interface |
| `conn/receive_lease.go` (new) | Optional `ReceiveLeaseBind` / `LeaseReceiveFunc` / `ReceiveLease` / `ReceiveView` interfaces for bind-owned, zero-copy RX buffers: GRO subviews share one backing allocation, `ReleaseView(i)` must be concurrent-safe and is called exactly once per view, and the bind reclaims memory only after all views are released. `Bind` / `ReceiveFunc` signatures and semantics are unchanged. | A | Candidate — protocol-neutral optional interface; device wiring accompanies |
| `device/receive.go` | Add `RoutineReceiveIncomingLease` for binds implementing `conn.ReceiveLeaseBind`, release leased views at every drop/handshake/decrypt/consumer/flush exit, use the lease `view` slice for TUN writes, and keep the non-lease path unchanged. Adds `lease`/`leaseIndex`/`view` to pooled elements and releases handshake views in one helper. | A | Candidate (with conn interface) — fields live on existing pooled elements so no per-packet allocation; decrypt/handshake workers report to a Close waitgroup |
| `device/device.go` | Detect `conn.ReceiveLeaseBind` after `Open` in `BindUpdate` (fallback to ordinary `ReceiveFunc` when nil/empty/mismatched) and wait for decryption/handshake workers in `Close` so queued lease views drain before Close returns. | A | Candidate (with conn interface) |
| `device/peer.go` | Add `Peer.enqueueInbound` serialized with `Peer.Stop` so batches cannot be queued after the nil stop sentinel; drain the inbound queue after the sequential receiver stops. | A | Candidate — fixes stranded-container lifetime and makes leased view release deterministic on Stop/Close |
| `device/channels.go` | `flushInboundQueue` releases elements through `releaseInboundBuffer` (message buffer or leased view). | A | Candidate (with conn interface) |
| `device/receive_lease_test.go` (new) | Fork tests with an in-memory lease fake bind for drop/malformed/unknown-key paths, GRO shared-backing views, concurrent/repeated release tracking, and old-endpoint unregister on endpoint replacement. | A | Fork-only tests |
| `conn/conn.go` (EndpointUnregisterer) | Optional `EndpointUnregisterer` interface so the device can unregister an endpoint replaced by UAPI configuration or roaming. | A/W3 | Candidate — tiny optional interface |
| `device/peer.go` (endpoint unregister) | Capture the previous endpoint in `SetEndpointFromPacket`, replace under the endpoint lock, then unregister the old endpoint through the bind optional interface (after unlocking). | A/W3 | Candidate — closes endpoint-registry growth on roaming/reconfiguration |
| `device/uapi.go` | Capture the previous endpoint when applying UAPI `endpoint`, replace it, then unregister the old endpoint through `Peer.unregisterOldEndpoint`. | A/W3 | Candidate — same reason |

## Maintenance rules

1. **Only the table above justifies a diff from upstream.** Never edit upstream files
   casually; the baseline copy must stay byte-identical to the module-cache module except
   for this `UPSTREAM.md` file.
2. **Each patch is a minimal hunk inside its listed file**, with one row in the table:
   file path relative to this directory, purpose, originating lane, and whether it is a
   candidate for an upstream PR.
3. **Re-sync procedure:** copy the new pinned module version verbatim from the Go module
   cache into this directory (chmod `u+w`), update the version/source/date header above,
   then replay every row in the patch table in order. Do not carry unreferenced hunks.
4. **Run the fork smoke tests and `bash scripts/check.sh`** after any patch or re-sync.
5. **Keep patches isolated to `third_party/wireguard-go`**; callers in `internal/` stay
   compatible with the stock API unless a lane explicitly adds an optional interface.
6. **No new dependencies** in this fork beyond its pinned `go.mod` unless a patch table
   row records why and the root `go.mod`/`go.sum` are updated accordingly.
