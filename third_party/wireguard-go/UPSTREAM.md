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
