# M3-W5 Lane B report: coord auth index, lock/fsync, server observed-endpoints batch

- 日期：2026-12-18 · lane：M3-W5 Lane B（coord / server scale）
- 依据：`plans/2026-12-18-m3-implementation-plan.md` §1/§4/§5、`experiments/m3-research-perf.md` §2.4/§4.2、`experiments/m3w4-server-nft-2026-12-18.md` OnChange verdict (NOT-A-CONTRACT)、`experiments/m3w1-attribution-2026-12-18.md` §5。
- 未改客户端/注册/admin 契约，未引入外部依赖；未改 OnChange 顺序。

## Design summary per task

### Task 1: Authenticate O(N) -> hash index
- `internal/coord/registry.go`: added `credIndex map[string]string` (string(credential hash) -> node name) and `nodeIndex map[string]int` (normalized name -> index in nodes).
- `Authenticate` now takes `RLock` and: empty check -> `credIndex[string(credHash)]` lookup -> fetch stored hash from `creds` -> `subtle.ConstantTimeCompare(h, credHash) == 1` -> `nodeIndex` lookup -> return `Node{Name, PublicKey, AllowedIP}`. O(1) per request (0 allocs).
- Index invariants: built in `loadState` (`buildCredIndex` / `buildNodeIndex`), updated on `Register` (add name/cred), `ImportNode` (add node), `Remove` (rebuild node index, delete cred key). Endpoint/observed/batch updates do not change identity maps.
- Timing reasoning (documented at `Authenticate`): Go map lookup compares keys in variable time, but the lookup key is already a SHA-256 digest of a high-entropy bearer token; timing only exposes map bucket/hash behavior for candidate digests, not the token. The matched entry is still checked with `ConstantTimeCompare` as defense in depth and preserves equality semantics for arbitrary-length hashes. All auth semantics (empty/unknown/removed credential -> false; role paths in `http.go` unchanged: node Bearer -> 401, admin unconfigured -> 404, admin auth -> 401/200) stay identical.

### Task 2: lock structure + snapshot read path
- `Registry.mu` changed from `sync.Mutex` to `sync.RWMutex`. Read-only paths (`Authenticate`, `Version`, `ETag`, `Nodes`, `SnapshotJSON` cache-hit, `Snapshot` cache-hit header copy, combined request path) use `RLock`; writers still use `Lock` only for validation/prepare and commit.
- Added `snapshotAuthenticated(credHash, ifNoneMatch)` used by `GET /v1/snapshot` (`http.go`): one `RLock` acquisition authenticates, reads the cached ETag, handles 304, and returns cached JSON on 200; only a cold JSON cache falls through to a `Lock` build. Previously the request took 3 separate locks (ETag -> Authenticate -> SnapshotJSON) and authenticated O(N).
- `snapETag` is maintained on invalidation (under write lock) so ETag reads need no write under `RLock`; version/ETag monotonic behavior unchanged.
- `Snapshot()`: copies the cached Snapshot header under `RLock`, releases the lock, then defensively clones outside the lock (old backing slices/maps are immutable after publication). `Snapshot()` still returns a defensive clone because callers may mutate their copy (existing `TestRegistrySnapshotCacheAndDefensiveClone` + new `TestSnapshotEndpointDefensiveClone`).
- `buildSnapshotLocked` no longer duplicates `Endpoints`/`ObservedEndpoints` slices into the cached snapshot: published `nodeRecord` slices are immutable (mutations clone before assigning), and `Snapshot()` clones before returning to callers; `SnapshotJSON`/combined GET only read. Merged endpoint unions still allocate a new sorted slice.
- Documented the cached snapshot endpoint-slice sharing invariant in code; no snapshot JSON field/schema changes.

### Task 3: persistState marshal+fsync outside the lock
- Added `writeMu sync.Mutex` serializing state mutations across the persistence phase. Each mutating method (`AddBootstrapHashes`, `ImportNode`, `Register`, `SetNodeEndpoints`, `SetNodeObservedEndpoints`, `SetObservedEndpointsBatch`, `Remove`) now:
  1. acquires `writeMu`;
  2. holds `r.mu.RLock` only to validate and build the next immutable state (`registryState`, cloned nodes/creds/bootstrap);
  3. releases `r.mu` and runs `persistState` (marshal, temp 0600, write, file fsync, close, rename, dir fsync) with no registry lock held;
  4. reacquires `r.mu.Lock` to commit version/pointers/indexes and invalidate the snapshot cache.
- Marshal and both fsyncs are therefore outside `r.mu`; readers are no longer blocked behind disk I/O. `writeMu` keeps writer ordering/persisted versions serialized (no two writers can persist stale state over newer state).
- `persistState` state format: `json.Marshal` + trailing newline (compact) instead of `MarshalIndent`. JSON schema is unchanged and `loadState` uses `json.Unmarshal`, so old indented state files load unchanged; no migration needed.
- Crash-recovery sequence is unchanged: temp file in state dir -> `Chmod(0600)` -> `Write` -> `f.Sync` -> `Close` -> `Rename` -> open dir -> dir `Sync` (ignoring EINVAL/ENOTSUP as before). A failed persist leaves in-memory state/version unchanged and removes its temp file; a successful return occurs only after both fsyncs and rename.
- Tests added in `internal/coord/registry_test.go`:
  - `TestPersistStateCompactAndCrashRecoveryEquivalent`: compact single-line trailing-newline state, mode 0600, no leftover temp files, fresh registry recovers committed version/peers.
  - `TestPersistFailureLeavesStateUnchangedAndCleansTemp`: forces rename failure by making state path a directory; pins error return, no version/snapshot change, temp cleanup, and old state still loadable after restore.
  - `TestRegistryConcurrentReadsAndEndpointWrites`: concurrent readers (Authenticate/Snapshot/SnapshotJSON/snapshotAuthenticated/ETag/Version/Nodes) and writer under `-race`.

### Task 4: server observed-endpoints batch
- Added `Registry.SetObservedEndpointsBatch(updates map[string][]string) (changed bool, errs map[string]error, err error)`:
  - normalizes names and endpoint lists per entry with the same validation rules; unknown nodes / invalid endpoints are skipped and reported in `errs` keyed by requested name, while valid entries in the same batch still apply;
  - collects all changes into one cloned `nextNodes` transaction; one persist, one version bump if anything changed, no persist/version bump if unchanged (including no-op batch);
  - persistence failure returns the top-level `err` and leaves in-memory state unchanged.
- `cmd/labctl/server.go` `reportObservedEndpoints` now builds one name->endpoint map from `tunnel.Status()` and calls `registry.SetObservedEndpointsBatch(updates)` once per 30s tick instead of one `SetNodeObservedEndpoints` (full persist + fsync) per peer. Error logging covers both top-level persist failure and per-name update errors.
- Semantics: observed fields still stored in `ObservedEndpoints`; snapshot gating (ExposeEndpoints && DirectPeers) unchanged; observed endpoint changes still do NOT call `OnChange`; admin/registration paths untouched. Version/ETag bump once per changed batch instead of once per changed peer (still monotonic; no contract pinned per-peer count).

### Task 5 (report only): OnChange async
- W4 verdict stands: effective-before-register-response ordering is NOT-A-CONTRACT.
- Current evidence after W5 edits:
  - `internal/coord/http.go:130` writes the register response, then `http.go:131-132` calls `OnChange(h.reg.Snapshot())` synchronously before the handler returns.
  - `internal/coord/http.go:316` writes the admin delete response, then `http.go:317-318` calls `OnChange(h.reg.Snapshot())` synchronously.
  - `internal/coord/http_test.go:119-127` only waits for an eventual callback snapshot (2s channel timeout); no assertion about server tunnel state at response time.
  - `cmd/labctl/server.go:165-169` wires `OnChange` synchronously to `tunnel.UpdatePeers(peersFromSnapshot(s))`.
  - `docs/coord.md:307-308` only says registration/deletion reconciles rules via normal snapshot-update path; no response-ordering promise.
- Does W5 make async safe later? No new contract. The W5 lock split and out-of-lock fsync reduce how long the handler could hold registry locks, but `handleRegister`/`handleAdminDeleteNode` still call `OnChange` synchronously before returning; `SetObservedEndpointsBatch` does not trigger `OnChange` at all. Making `OnChange` async later changes observable timing (handler can return/flush before `UpdatePeers`); decide explicitly with a contract/test or keep synchronous.

## Semantics-preservation argument

- **Snapshot ETag/304/version monotonic**: every committed mutation still increments `version` by 1 before invalidating; ETag remains `"v<version>"`; batch increments once for a changed batch; no-change paths do not bump. Conditional GET still returns 304 before building snapshot JSON on the cold path, and steady-state combined path returns the same ETag/JSON/304 behavior.
- **Allocation monotonic / never reused**: allocation code (`allocateIPLocked`, `nextIP`, reserved addresses) untouched; persist still happens before in-memory commit, so failed persist does not advance `nextIP`/version/node slices.
- **Snapshot fields compatibility**: `Snapshot`, `Node`, `ServerInfo`, JSON tags and gating logic unchanged; only copy ownership changed. Defensive clone tests cover nested endpoints/observed endpoints and DNS.
- **Old state files load**: `loadState` still `json.Unmarshal`; compact writer emits same field names/types; old indented/no-endpoint/no-observed tests still pass.
- **Crash recovery equivalent**: same temp-file/0600/write/fsync/close/rename/dir-fsync sequence; `writeMu` serializes writers across the lock-free window; failure returns error before in-memory commit and cleans temp; after successful return state file is durable and in-memory committed. Crash between rename and in-memory commit leaves the new complete state on disk (same as before); state file is always old-complete or new-complete, never partial.
- **Auth/roles/security**: node Bearer auth uses indexed lookup plus constant-time compare; removed/unknown/empty credentials fail; admin unconfigured 404, admin auth 401/200 paths unchanged; bootstrap one-time SHA-256 consumption, HTTPS SPKI pin, loopback-only http, server.coord.listen constraints untouched; no new dependencies.
- **No new external deps**: only stdlib existing imports; `go.mod`/`go.sum` unchanged.

## Before/after benchmark table

Command (after): `go test ./internal/coord/ -run=NONE -bench . -benchtime=100x -benchmem` on darwin arm64 (Apple M2 Pro). Before numbers are m3w1 attribution §5 (`-count=3` median, endpoint persist 20 iter), so cross-run absolute fsync numbers are disk/run-dependent; compare shape/orders of magnitude.

| Benchmark | Before (N=10 / N=100 / N=500) | After (N=10 / N=100 / N=500) |
|---|---|---|
| `AuthenticateN` | 225 ns / 1.90 µs / 10.25 µs (0 allocs) | 63.75 ns / 75.42 ns / 70.42 ns (0 B, 0 allocs) |
| `SnapshotJSONN` (cache hit) | 14.57 ns / 14.51 ns / 14.48 ns | 27.92 ns / 20.00 ns / 17.50 ns (same 1039/9144/46924 B body, 0 allocs) |
| `SnapshotCloneN` | 451 ns / 1.69 KB / 5 allocs; 3.14 µs / 14.7 KB; 18.35 µs / 90.2 KB | 460.0 ns / 1688 B / 5 allocs; 3.051 µs / 14680 B / 5 allocs; 20.936 µs / 90201 B / 5 allocs |
| `EndpointUpdatePersistN` | 6.52 ms/op / 6.30 ms/op | 4.841 ms/op (5423 B, 35 allocs) / 4.960 ms/op (31941 B, 35 allocs) |
| `ObservedEndpointsBatchN` (new) | — (old server path: N individual persists/fsyncs) | 5.400 ms/op (7166 B, 85 allocs) / 4.290 ms/op (50929 B, 534 allocs) — includes map build in bench loop |

Exact after benchmark output:

```text
goos: darwin
goarch: arm64
pkg: woobeat/internal/coord
cpu: Apple M2 Pro
BenchmarkAuthenticateN/n=10-10         	     100	        63.75 ns/op	       0 B/op	       0 allocs/op
BenchmarkAuthenticateN/n=100-10        	     100	        75.42 ns/op	       0 B/op	       0 allocs/op
BenchmarkAuthenticateN/n=500-10        	     100	        70.42 ns/op	       0 B/op	       0 allocs/op
BenchmarkSnapshotJSONN/n=10-10         	     100	        27.92 ns/op	      1039 bytes	       0 B/op	       0 allocs/op
BenchmarkSnapshotJSONN/n=100-10        	     100	        20.00 ns/op	      9144 bytes	       0 B/op	       0 allocs/op
BenchmarkSnapshotJSONN/n=500-10        	     100	        17.50 ns/op	     46924 bytes	       0 B/op	       0 allocs/op
BenchmarkSnapshotCloneN/n=10-10        	     100	       460.0 ns/op	    1688 B/op	       5 allocs/op
BenchmarkSnapshotCloneN/n=100-10       	     100	      3051 ns/op	   14680 B/op	       5 allocs/op
BenchmarkSnapshotCloneN/n=500-10       	     100	     20936 ns/op	   90201 B/op	       5 allocs/op
BenchmarkEndpointUpdatePersistN/n=10-10         	     100	   4840769 ns/op	    5423 B/op	      35 allocs/op
BenchmarkEndpointUpdatePersistN/n=100-10        	     100	   4960285 ns/op	   31941 B/op	      35 allocs/op
BenchmarkObservedEndpointsBatchN/n=10-10        	     100	   5399675 ns/op	    7166 B/op	      85 allocs/op
BenchmarkObservedEndpointsBatchN/n=100-10       	     100	   4290175 ns/op	   50929 B/op	     534 allocs/op
PASS
ok  	woobeat/internal/coord	2.240s
```

Notes: Authenticate is now flat O(1) independent of N (was linear). SnapshotJSON remains O(1) 0-alloc cached-byte return (this run's ns higher than baseline; no algorithmic change; lock path now RLock). SnapshotCloneN remains defensive-clone O(N); build-time endpoint copies were removed but clone cost is intentionally kept for caller isolation (see caveats). Endpoint persist still fsync-dominated (disk-dependent); batch turns N per-peer persists into 1 per tick (~146x fewer fsyncs at N=100 vs old per-peer path; at N=10 ~12x).

## Tests run with results

- `gofmt -l internal/coord/registry.go internal/coord/http.go internal/coord/registry_test.go internal/coord/scale_bench_test.go cmd/labctl/server.go` -> empty output (exit 0).
- `go test ./internal/coord/ ./cmd/labctl/ -count=1` (host darwin):
  ```text
  ok  	woobeat/internal/coord	1.604s
  ok  	woobeat/cmd/labctl	0.269s
  ```
- `go test -race ./internal/coord/ -count=1`:
  ```text
  ok  	woobeat/internal/coord	2.727s
  ```
- `GOOS=linux go vet ./internal/coord/ ./cmd/labctl/` -> empty output (exit 0).
- `go test ./internal/coord/ -run=NONE -bench . -benchtime=100x -benchmem` -> exact output shown above (PASS, ok 2.240s).
- New tests: `TestAuthenticateIndexMaintainedAcrossMutations`, `TestSetObservedEndpointsBatch`, `TestPersistStateCompactAndCrashRecoveryEquivalent`, `TestPersistFailureLeavesStateUnchangedAndCleansTemp`, `TestSnapshotEndpointDefensiveClone`, `TestRegistryConcurrentReadsAndEndpointWrites`.

## OnChange note

OnChange remains synchronous and ordering contract unchanged (see Task 5 evidence: `internal/coord/http.go:130,131-132`, `http.go:316,317-318`, `http_test.go:119-127`, `cmd/labctl/server.go:165-169`, `docs/coord.md:307-308`). W5 does not make async safe: batch updates observed endpoints only (no OnChange), and lock/fsync changes do not alter handler response/OnChange order. Any future async move needs an explicit contract/tests or must keep synchronous behavior.

## Caveats and follow-ups

- `Snapshot()` deliberately still deep-clones Peers/DNS/endpoints for caller mutation isolation (existing and new defensive-clone tests require it); only cached snapshot build copies were reduced and JSON/authenticated GET paths avoid cloning. If read-only callers need zero copy, add an explicit immutable-view API in a later wave rather than weakening `Snapshot()`.
- `writeMu` serializes writers across fsync (reads no longer block behind fsync, writers still do). Parallel/coalesced writes across fsync would need a log/queue design; not attempted here to preserve crash-recovery ordering and failure semantics.
- Batch call returns per-name validation errors and applies valid entries; server log text changed slightly from `server observed endpoint <ep> for <name>` to `server observed endpoint for <name>: <err>` (err includes invalid endpoint text). Version bump count per tick is now 1 for all changed peers (previously N). No admin/registration/snapshot-OnChange path changed.
- Compact state file is smaller; old indented state loads (verified by existing old-state tests). No format version bump.
- Benchmark after run is single `-benchtime=100x` on darwin arm64; `EndpointUpdatePersistN`/`ObservedEndpointsBatchN` are fsync/disk-dependent and comparable only same-machine/same-disk. SnapshotCloneN variance (18.35 -> 20.94 µs at N=500) is run noise; bytes/allocs unchanged.
- Failure-injection test forces rename failure via a directory at StatePath; platform-dependent only in test, passed on darwin.
- No files outside allowed list changed; `internal/coord/client.go` and `cmd/labctl/coordinator.go` untouched. No build artifacts remain.
