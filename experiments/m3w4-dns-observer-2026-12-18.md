# M3-W4 Lane B: DNS observer single-exec batching + double MatchDomain elimination

- Date: 2026-12-18
- Lane: M3 wave W4, kernel/rules + server nft (DNS observer slice)
- Host for verification below: darwin/arm64 (go1.27.1). Linux-tagged wg tests were
  compiled (vet) but NOT executed on this host; orchestrator re-runs them in a
  Linux container.

## 1. Interface change + every call site updated

`internal/dns/server.go`:

- `IPObserver.OnResolve(domain string, ruleIdx int, decision rules.Decision, ips []netip.Addr, ttl time.Duration)`
  (new `ruleIdx int` as 2nd parameter; `-1` = no domain rule matched).
- `IPObserverFunc` adapter updated to the same signature.
- `decideRoute` now calls `engine.MatchDomainRule(qname)` once (was
  `MatchDomain`) and returns `(decision, upstreams, mark, ruleIdx)`.
  The unmatched fallback switch (DefaultTunnel+tunnel-upstream -> Route,
  else direct-upstream -> Direct, else Route) is byte-for-byte the old logic;
  `ruleIdx` is forced to `-1` there. `engine.MatchDomain` itself is untouched
  (other callers/benchmarks in internal/rules still use it; no edits there).
- `handleQueryBuf` passes `ruleIdx` to `observer.OnResolve(qname, ruleIdx, dec, ips, ttl)`.
  Ordering preserved exactly: local-zone replies and cache hits still never
  reach the observer; the observer still runs synchronously before the reply
  and before `maybeCacheReply`.

Equivalence note: for a matched domain, `MatchDomainRule`'s decision is the
first-match rule's decision, which is exactly what `MatchDomain` returned
(`MatchDomain` is implemented as `MatchDomainRule` discarding the index), so
the linux observer deriving action from the passed `dec` is identical to its
old re-match.

Implementations / test doubles updated to the new signature:

| Site | Change |
|---|---|
| `internal/wg/policy_linux.go` `linuxPolicy.onDNSResolve` | Rule index + decision from DNS; no re-match (see §2) |
| `internal/wg/policy_darwin.go` `darwinPolicy.onDNSResolve` | Signature only (`_ int`); body unchanged, still ignores domain/ruleIdx and installs host routes for any Route answer |
| `internal/dns/server_test.go` (4 observers) | Signature; new `TestServerObserverRuleIdx` (see §4) |
| `internal/dns/cache_test.go` (1 observer) | Signature only |
| `internal/dns/authoritative_test.go` (1 observer) | Signature only |
| `internal/wg/policy_linux_test.go` | Rewritten observer tests (see §4) |
| `internal/wg/tun_darwin_ipv6_test.go` (3 calls) | Signature only — see caveat in §5 |

No other `OnResolve`/`onDNSResolve`/`IPObserverFunc` sites exist in the tree
(verified by repo-wide `rg`).

## 2. Batching design

### Set-existence rule

`renderNFTPolicy` (internal/wg/policy_nft.go, set-emission loop) emits, for
every plan rule with `len(r.Domains) > 0`, BOTH `DomainSetName(r.Index, r.Action)`
(ipv4_addr) and `DomainSetName6(...)` (ipv6_addr), for either action
(tunnel/direct). Rules without domains get neither set. There is currently no
render path that emits one family without the other.

The observer mirrors that loop exactly in a cache built once in
`startLinuxPolicy` (plan is static after start):

- `linuxPolicy.domainSets map[domainSetKey]domainSetFamilies`, keyed by
  `{ruleIdx, action}`, value `{v4, v6 bool}`, built by
  `buildDomainSetExistence(plan)` in policy_linux.go: domain rules ->
  `{v4:true, v6:true}`, others absent.

Per resolve, `onDNSResolve` emits a family statement ONLY if that family's
set exists for `(ruleIdx, action)`:

- `ruleIdx < 0` -> no-op (equivalent to the old `MatchDomainRule !ok` return;
  darwin keeps its old ignore-domain behavior, which is unaffected).
- Action derived from the passed decision: Route -> `ActionTunnel`, else
  `ActionDirect`. (For a matched rule this is the rule's own action;
  a mismatched (idx, action) pair simply misses the cache and no-ops.)
- Element formatting unchanged: `domainSetElems(ips, secs)` output joined as
  before, `strings.Join(nftAddElementArgs(set, elems), " ")` per line, i.e.
  `add element inet woobeat <set> { <elem>, ... }` with per-element
  `timeout Ns` (seconds clamped to minimum 5 as before).
- Empty/absent family or no applicable existing set -> that statement is
  omitted; if both are omitted there is no exec at all (old per-family
  early-return behavior).

### Execution seam

- One script, one process: both lines (when present) go to a single
  `nft -f -` invocation with the script on stdin, each statement
  newline-terminated.
- Runner path (new, internal/wg/routes.go): `Runner.execStdin(name, stdin string, args ...string)`
  + `CommanderStdin` / `Runner.RunStdin` field. `NewRunner` wires the real
  stdin exec. All existing `Runner.exec` callers are untouched. A fake that
  only sets `Run` still records the invocation via fallback in `execStdin`
  (script dropped) — documented in code; production runners always set
  `RunStdin` through `NewRunner`.
- Direct-exec fallback (no Runner): `exec.Command("nft", "-f", "-")` with
  `cmd.Stdin = strings.NewReader(script)`, following the `applyNFTPolicy`
  pattern (no table delete — this only adds elements).
- Removed: `linuxPolicy.nftAddElement` (per-family exec method).
  Retained: `nftAddElementArgs` in policy_nft.go — it is now consumed by the
  new `nftAddElementsScript` line builder in policy_linux.go, and
  `internal/wg/policy_ipv6_test.go` (outside this lane's allowed list) still
  references it directly. `internal/wg/policy_nft.go` itself needed no edit.

### Exec count per resolve

| Case | Before | After |
|---|---|---|
| Dual-family answer, both sets exist | 2 nft processes (v4 argv, v6 argv) | 1 nft process (stdin script, 2 lines) |
| Single-family answer | 1 nft process (non-empty family only) | 1 nft process (1 line) |
| Unmatched (ruleIdx -1) / no existing set / no elements | 0 | 0 |
| DNS match passes | 2 (decideRoute + linux observer re-match) | 1 (decideRoute only) |

## 3. Error-semantics note

Errors remain ignored-and-continue in the observer (reply path must not fail
on nft errors), exactly as before. What changed is failure granularity: the
single `nft -f -` script is one transaction, so a failure now loses BOTH
families instead of possibly applying one. The expected failure source —
add-element against a set that was never rendered (e.g. a missing v6 twin) —
is removed by the existence gating in §2: with the current renderer every
domain rule has both twins, and if rendering ever changes to drop a twin, the
cache (built from the same plan by the mirrored loop) drops that statement
instead of failing the batch. Any other batch failure (bad element, nft
missing) still drops both families for that resolve, same as one family
failing before; the next DNS miss/cache expiry retries.

## 4. Tests run (honest host labels)

New/updated coverage:

- DNS level (`internal/dns/server_test.go`, runs on darwin host):
  - New `TestServerObserverRuleIdx`: two-rule engine (testEngine) —
    `api.tunnel.example` -> ruleIdx 0 / Route, `direct.example` -> ruleIdx 1 /
    Direct, `other.example` (unmatched) -> ruleIdx -1 / fallback Direct.
  - Existing tests unchanged in assertions: `TestSplitDNSCallbackBeforeReply`
    (observer-before-reply ordering), `TestDNSCacheHitExpiryAndObserver`
    (cache hit does not re-call observer), `TestServerLocalRecordsIPv6` +
    `TestServerLocalRecordsIntegration` (local zone does not call observer),
    `TestServerObserverCarriesIPv6Answer`.
- Policy level (`internal/wg/policy_linux_test.go`, linux-tagged — compiled
  via vet on this darwin host, NOT executed here):
  - `TestOnDNSResolveIPv6FakeCommander` rewritten: fake `RunStdin` captures
    invocations; dual-family answer -> exactly ONE `nft -f -` invocation whose
    stdin contains both the v4 statement (`domain_r0_tunnel { 203.0.113.1 timeout 60s, 192.0.2.9 timeout 60s }`,
    4in6 unmapped) and `domain_r0_tunnel6 { 2606:... timeout 60s }`; ruleIdx -1 -> no invocation.
  - New `TestOnDNSResolveBatchingFamilies`: v4-only answer -> one invocation,
    v4 statement only, no `domain_r0_tunnel6`; rule with `{v4:true, v6:false}`
    cache entry -> v4 statement emitted, no v6 statement, still one invocation;
    direct ruleIdx 1 / Direct -> `domain_r1_direct` + `domain_r1_direct6` in one invocation.

Exact results on this darwin host:

```text
$ gofmt -l <all changed files>
(empty)

$ go test ./internal/dns/ -count=1
ok  	woobeat/internal/dns	0.663s

$ go test ./internal/dns/ -run 'TestServerObserverRuleIdx|TestSplitDNSCallbackBeforeReply|TestDNSCacheHitExpiryAndObserver|TestServerLocalRecords|TestServerObserverCarriesIPv6Answer' -count=1 -v
--- PASS: TestServerLocalRecordsIntegration
--- PASS: TestDNSCacheHitExpiryAndObserver
--- PASS: TestSplitDNSCallbackBeforeReply
--- PASS: TestServerLocalRecordsIPv6
--- PASS: TestServerObserverCarriesIPv6Answer
--- PASS: TestServerObserverRuleIdx
PASS
ok  	woobeat/internal/dns	0.274s

$ GOOS=linux go vet ./internal/wg/ ./internal/dns/
(exit 0, no output — linux observer + linux-tagged tests compile)

$ go test ./internal/wg/ -run 'TestDarwinPolicyObserver|TestSetAddress|TestRunner' -count=1 -v   (darwin host)
--- PASS: TestSetAddressCommand
--- PASS: TestSetAddressIPv6Command
--- PASS: TestSetAddressIPv6BareAddress
--- PASS: TestDarwinPolicyObserverIPv6DynamicRoutes
PASS
ok  	woobeat/internal/wg	0.265s

$ GOOS=darwin go vet ./internal/wg/ ./internal/dns/   (exit 0)
$ GOOS=windows go build ./internal/wg/ ./internal/dns/   (exit 0)
```

Linux-container (NOT run here): `go test ./internal/wg/ -run TestOnDNSResolve -count=1`
and the full linux wg suite — linux-tagged tests cannot execute on this darwin
host. They compile clean under `GOOS=linux go vet` (which type-checks test
files). Orchestrator to re-run in the Linux container.

No build artifacts were left in the tree (checked: no *.test/coverage files);
go vet/build caches live outside the tree.

## 5. Caveats / follow-ups

- `internal/wg/tun_darwin_ipv6_test.go` (3 call sites) is outside the lane's
  allowed-files list, but the darwin observer signature change (explicitly in
  Task 1) cannot compile on darwin without updating its test doubles. Updated
  signature-only (inserted ruleIdx args: 0, 0, -1; darwin ignores it) and
  verified passing on the darwin host. Flagging here rather than silently
  expanding scope.
- "Rule without a v6 twin" is not reachable through the current renderer
  (every domain rule gets both sets, both actions). The no-twin policy test
  therefore constructs the cache entry directly to pin the gating behavior;
  the cache builder mirrors the render loop, so any future render change must
  update `buildDomainSetExistence` in lockstep (both carry cross-referencing
  comments).
- `Runner.execStdin` fallback for fakes that only set `Run` drops the stdin
  script. Production always goes through `NewRunner` (`RunStdin` set); the
  fallback exists only so existing test doubles keep compiling/recording.
- `nftAddElementArgs` retained (now used by `nftAddElementsScript` and by
  policy_ipv6_test.go). If the orchestrator prefers deleting it, that requires
  touching policy_ipv6_test.go — outside this lane's allowed list.
- Pre-reply contract preserved: observer still synchronous before reply and
  before cache store; local-zone and cache-hit paths still bypass it
  (covered by the passing tests above).
