# M3-W4 Lane A report: server nft near-linear isolation + atomic reload

- Date: 2026-12-18
- Scope: internal/wg/server.go, internal/wg/server_linux.go, internal/wg/server_test.go, internal/wg/server_update_linux_test.go (apply seam only). No bench file change needed (server_bench_test.go already had N=10/100/500 sub-benchmarks).
- Host note: this host is darwin; linux-tagged tests (server_update_linux_test.go) did not run here (GOOS=linux go vet only). Cross-platform TestServer tests ran on darwin.

## Design summary

### Task 1: shared collect model

- serverNFTModel via collectServerNFTModel (server.go:174): egress string, per-peer normalized (masked, 4-in-6 unmapped, deduped, sorted) v4/v6 prefix lists, resolved relay rules. One collect feeds both signature and renderer.
- serverNftSignatureForModel (server.go:628) derives the signature from the model; serverNftScriptForModel renders from the same model. Wrappers serverNftScriptForPeers/serverNftSignature keep their signatures.
- UpdatePeers (server_linux.go:187) collects once, derives signature, passes the model into the apply hook; no re-collect. BringUpServer (server_linux.go:107) same. applyServerNFT (conf.Peers wrapper) kept.
- Apply seam changed: applyServerNFTForPeersFn now takes (model serverNFTModel, audit io.Writer); server_update_linux_test.go updated (7 assignments). applyServerNFTForPeers retained as thin wrapper.
- Signature contract preserved: changes iff egress, any per-peer address set, or any resolved relay rule changes. Unresolved relay pairs contribute nothing (TestServerNftSignatureTracksResolvedRelay passes unchanged).

### Task 2: near-linear isolation with named sets

- Table inet woobeat_srv gains wb_peers_v4 / wb_peers_v6 (type ipv4_addr/ipv6_addr, flags interval, merged non-overlapping union elements) and per-peer wb_peer_i_v4 / wb_peer_i_v6 (only when non-empty): own prefixes minus every other peer prefix via prefixSubtractOne/prefixSubtract/prefixSplitExcluding (server.go:324). Partial overlaps split into halves recursively (e.g. /24 minus /25 leaves the other /25, then minus /26 leaves two /26 pieces).
- Regular chain peer_isolation; forward order: relay accepts (byte-identical lines), then jump peer_isolation, then established/related + egress accepts unchanged.
- peer_isolation: per peer/family with non-empty exclusive set, a return rule with both saddr and daddr in wb_peer_i; then per family (all-peers set non-empty) one counter drop with both in wb_peers. No oifname condition, as legacy.
- Deviation found by real-nft probe: nft interval sets REJECT overlapping elements (conflicting intervals specified). Fix: unionServerPrefixes + mergeServerPrefixes (server.go:228) merge overlapping/adjacent blocks into a disjoint cover (same address set); exclusive lists merged the same way at emission. Semantics unchanged.

## Semantics-preservation argument

Legacy definition (referencePeerIsolationDrop, independent of rendering): drop(src to dst) iff exists peer i claiming src and peer j != i claiming dst. Equivalent allow iff src claimed by no peer, OR dst claimed by no peer, OR src and dst both claimed only by the same peer i (both in exclusive(i) = own_i minus union of others).

- Relay accepts run first in forward (byte-identical), so whitelisted pairs accept before isolation, as legacy.
- Jump reaches peer_isolation only from iifname woobeat-srv, matching the legacy iifname condition. Return for i fires iff src and dst both in exclusive(i): return exits peer_isolation, resuming forward after the jump (legacy own-peer fall-through). No return -> final per-family drop fires iff both in the all-peers union.
- Cases: (a) src or dst unclaimed: no return, no drop (drop needs both in union). (b) both claimed only by i: return(i) -> allow. (c) src by i, dst by j != i (or dst by i and another): no return can fire (dst in exclusive(i) requires dst claimed only by i; src in exclusive(k) requires src claimed only by k), both in union -> drop. (d) Overlapping prefixes: exclusive is per-address set difference; prefix subtraction only represents it without overlap (merged cover). Example peer0 10.0.0.0/24, peer1 10.0.0.128/25: exclusive(peer0) excludes the /25 part. (e) Duplicate address: in neither exclusive set; peer-to-peer traffic reaches final drop (both in union) -> drop, matching legacy. (f) Single peer: return(i) precedes drop; own-to-outside not in union -> allow. No isolation, as legacy.
- Exclusive-everywhere (both endpoints) is the return condition because return must fire exactly for case (b): both endpoints claimed solely by the same peer.

Equivalence test rewritten to interpret the new structure (parseServerNFTIsolation: set definitions, relay accepts, jump, returns, final drops) against the unchanged reference over all legacy cases (disjoint mixed families, overlapping prefixes, duplicate address, single peer) plus a new relay-present case (alice-bob accepts modeled; carol still isolated). All pass. Bug found by this test during development: prefixSplitExcluding checked Bits before disjointness, dropping equal-bit disjoint pieces (10.0.0.0 to 10.0.0.0 wrongly dropped). Fixed disjoint-first; test guards it.

## Before/after size + time

Method: script-bytes = direct len(rendered script) via bench ReportMetric; B/op and allocs/op = benchmem. Baseline = m3w1 attribution (same code, count=3 median) plus same-run legacy renderer bench. Host: darwin/arm64 Apple M2 Pro, go1.27.1, benchtime=100x final run.

| N | script bytes before | script bytes after | ns/op before (W1) | ns/op after | B/op after | allocs/op after |
|---|---|---|---|---|---|---|
| 10 | 2698 | 2859 | 8.62us | 10.6us | 11440 | 161 |
| 100 | 165868 | 21489 | 395.96us | 236us | 110993 | 1389 |
| 500 | 4.17MB | 105924 | 8.27ms | 3.10ms | 676667 | 7777 |

- Script bytes linear: 2859 / 21489 / 105924 (~212B/peer at N=500: one exclusive set + one return line per peer). N=100 is 7.7x smaller than legacy 165868B; TestServerNftScriptScalesRules asserts len < legacy/4 and < 30000 absolute.
- Signature after (collect once, no exclusive computation): N=10 1.5us/52 allocs, N=100 12.9us/502, N=500 67us/2502 (sig bytes 164/1694/8784 unchanged). Old update path collected twice (signature collect + render collect); new path collects once total.
- N=10 render ns within noise of baseline; N=100/500 clearly faster than W1 baseline and same-run legacy renderer (N=100 legacy same-run: 1.78ms/op, 4458693 B/op).
- Render CPU includes an O(peers x total-prefixes) disjoint-check scan in prefixSubtractOne (checks only, no copies). An indexed variant was tried and reverted (regressed N=10/100). Output size and allocation traffic are linear; worst-case check count with heavily overlapping prefixes is higher - flagged, not hidden.

## Atomicity probe (Task 3)

Environment: docker run --rm --privileged -v /tmp/nftprobe2:/probe ubuntu:24.04 bash /probe/probe2.sh (nftables v1.0.9). Scripts generated by the actual renderer (temporary generator test, removed after use).

- Syntax: nft -c, nft -f load, nft list all OK for generated overlap/relay/empty/single scripts (after merged-elements fix; before it, overlap failed with conflicting intervals specified).
- (a) Marker table via nft -f: OK.
- (b) delete + INVALID in ONE nft -f - invocation: EXIT=1, table STILL_PRESENT unchanged (wb_peer_0_v6 present). Verdict: rollback confirmed; delete+create in one file is one transaction.
- (c) delete + valid new script in one invocation: EXIT=0, new content present (relay comments + jump).
- (d) Missing table: combined EXIT=1 (No such file or directory; did you mean table woobeat_srv), created nothing; create-only fallback FALLBACK_OK.

Implementation: applyServerNFTForModel (server_linux.go:287) runs the combined script first; on nftTableMissing(stderr) retries create-only. countServerNFTRules counts chain rule lines plus one per named-set definition.

## OnChange investigation (Task 4, report only)

Verdict: NOT-A-CONTRACT.

- internal/coord/http.go:130-133: handleRegister writes the response (writeJSON line 130) BEFORE OnChange (lines 131-133). handleAdminDeleteNode same: writeJSON line 318, OnChange lines 319-321.
- internal/coord/http_test.go:119-127: asserts only that OnChange eventually fires with a snapshot containing the node (channel, 2s timeout, after recorder completes). No assertion about tunnel state when the client receives the response.
- cmd/labctl/server.go:165-169 wires OnChange synchronously to tunnel.UpdatePeers (de facto synchronous in handler goroutine today), but no test/doc makes effective-before-response a contract.
- docs/coord.md:307-308: registration/deletion reconciles rules via the normal snapshot-update path; no ordering-before-response statement (searched effective/before/response).
- experiments/m3-research-perf.md 4.1 phrases it conditionally (confirm from tests/docs first, do not silently break); it does not establish a contract.

Caveat: OnChange currently runs synchronously before handler return, so async/coalescing in a later wave changes observable timing (register latency drops; an immediate-use race could briefly miss server rules). Decide explicitly in the coord/labctl wave. No coord/labctl files changed here.

## Tests run

- gofmt -l on changed files: empty.
- go test ./internal/wg/ -run TestServer -count=1: PASS (darwin).
- go test ./internal/wg/ -count=1: PASS (whole package).
- GOOS=linux go vet ./internal/wg/: PASS. Linux-tagged tests do not run on darwin (stated, not implied).
- Benchmarks: go test ./internal/wg/ -run=NONE -bench ServerNftScriptForPeers -benchtime=100x -benchmem (plus ServerNftSignature). Existing bench already covered N=10/100/500; name kept working.
- nft probe (privileged ubuntu:24.04, nftables v1.0.9): check/load/list OK x4 scripts; (b) rollback, (c) swap, (d) fallback all proven.

## Caveats and follow-ups

- Exclusive-set CPU: disjoint-check scan is O(total prefixes) per peer worst case (allocation-light). Revisit with an interval index if peer/prefix counts grow; current shapes measure fine.
- prefixSplitExcluding on adversarial nesting expands exclusive sets (observed: fd00::/64 minus /80+/96 -> 16 pieces). Bounded and correct; pathological nesting inflates pieces. Acceptable for tunnel shapes, noted honestly.
- nft floor: interval sets + jump/return validated on nftables 1.0.9. Older nft would fail load; atomic load leaves the old table intact (fail-closed improvement over delete-then-load).
- E2E drop counters: final drops keep counter drop (one per family), relay keeps counters/comments. Scripts summing drop counters now sum 1-2 counters instead of N; orchestrator to confirm e2e expectations at integration (outside allowed files).
- OnChange async: see verdict; belongs to coord/labctl wave.
- No build artifacts left (probe generator removed; no .test/coverage files). server_bench_test.go unchanged.
