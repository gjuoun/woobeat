# M5 dispositions: T9, T11, T12, T13 PROTOCOL closures (2026-12-20)

Plan: ~/.notebook/project/gjuoun/woobeat/plan/2026-12-19/m5-dispo/plan.md. Docs and
harness-text only. No Go file, no `MTUMax` change, no new gate row, no threshold change, no
harness behaviour change. Historical run dirs under `experiments/perf-race-2026-12-16/L5-server-coord/` and
`final-integration/` are untouched (summarize.py was run only on `/tmp` copies).

Paths below are `H=experiments/perf-race-2026-12-16`. Every line number was re-verified on the
final tree (post-edit), not copied from the brief.

## Scope

- `H/PROTOCOL.md` "## Blocked-by-protocol (recorded, never faked)" (lines 96-141): two new
  subsections, `### Still blocked` (line 98) and `### Accepted limitations (closed)` (line 106).
  The heading and its "never faked" wording are kept.
- `H/scripts/perf-race.sh`: env block (lines 323-324 after edit) and the `--coord-nodes`
  comment (line 116).
- `H/scripts/lib/suites.sh`: dns-suite comment (lines 284-285) and server-coord comment
  (lines 455-458).
- `H/scripts/lib/summarize.py`: the `L5-COORD-SNAPSHOT` gate row (lines 529-532). Verdict
  label unchanged (`BLOCKED`); detail text changed.

### Brief path and line corrections

| Brief / research said | Actual (re-verified) |
|---|---|
| PROTOCOL.md:98-102 blocked bullets | correct (now lines 98-141) |
| perf-race.sh:254 marker emission | perf-race.sh:323, :324, :327 (pre-edit) |
| summarize.py "about 367" L5 row | summarize.py:529-531 (pre-edit) |
| suites.sh:196 stub comment | suites.sh:284 (pre-edit) |
| research: http_test.go:252 | http_test.go:241 (`TestEnsureTLSFilesGenerateReuseAndFingerprint`) |
| research: scale_bench_test.go:71 | scale_bench_test.go:76 (`BenchmarkSnapshotJSONN`) |
| `experiments/m3w5-coord-scale-2026-12-20.md` | does not exist; cited `-2026-12-18.md` |
| WireGuard overhead "44–64 B" | 60 B (IPv4 outer) / 80 B (IPv6 outer); see T12 |

### Untouched

- Recorded run dirs: `H/L5-server-coord/{20261218T182854Z,20261218T192206Z,20261220T052710Z}-Juns-MacBook-Pro-2`
  (`summary.json`, `manifest.json`, `REPORT.md`, `env.txt`) and `final-integration/`. Their
  `summary.json` files still carry the old `blocked-manual` detail text; only new runs emit
  the accepted-limitation detail.
- `perf-race.sh` and `suites.sh` gate logic, cell definitions, thresholds: unchanged.
- m3w4, m3w5, m3w6 closeout docs: unchanged.

## T9 — DNS-COUNTERPART: accepted, relative-only

**Evidence.** The L4 dns suite (`H/scripts/lib/suites.sh:281-285`) runs two legs,
`dns-base` and `dns-cand`; `leg_start_dns` picks the pre-change binary for `dns-base` and the
candidate for everything else. The relative gates in `summarize.py` compare cand against base.
No `summarize.py` DNS verdict logic was changed: the relative logic already existed and no
`DNS-COUNTERPART` token existed in `summarize.py`.

**Edits.**

`H/scripts/perf-race.sh` env block, before (lines 323-327):

```bash
  echo "PHYSICAL-NIC=blocked"
  echo "PACKET-64K=blocked"
  echo "DARWIN-REAL-UTUN=blocked"
  echo "SLAB-RX=blocked"
  echo "DNS-COUNTERPART=undefined"
```

after (lines 323-324):

```bash
  echo "DARWIN-REAL-UTUN=blocked"
  echo "SLAB-RX=blocked"
```

`H/scripts/lib/suites.sh:284`, before:

```bash
# responder in NETNS (DNS-COUNTERPART=undefined: relative gates only).
```

after (lines 284-285):

```bash
# responder in NETNS. The counterpart for the relative gates is the dns-base leg
# (same family, pre-change binary); the gates are relative only.
```

`H/PROTOCOL.md`: the `DNS-COUNTERPART=undefined` bullet (old line 101) is removed from the
active list; a closed entry sits under `### Accepted limitations (closed)`.

**Exit condition.** Build a pinned dnsmasq or unbound leg if absolute third-party DNS numbers
are ever required (effort M).

## T11 — L5-COORD-SNAPSHOT: accepted limitation

**Evidence (all names re-verified by `rg -n 'func <Name>\(' internal/coord`).**

| Symbol | File:line |
|---|---|
| `TestEnsureTLSFilesGenerateReuseAndFingerprint` | `internal/coord/http_test.go:241` |
| `TestNewCoordServerTLSConfig` | `internal/coord/http_test.go:353` |
| `TestClientTLSFingerprintPinning` | `internal/coord/client_test.go:186` |
| `TestRegistrySnapshotCacheAndDefensiveClone` | `internal/coord/perf_snapshot_test.go:11` |
| `BenchmarkAuthenticateN` | `internal/coord/scale_bench_test.go:54` |
| `BenchmarkSnapshotJSONN` | `internal/coord/scale_bench_test.go:76` |
| `BenchmarkSnapshotCloneN` | `internal/coord/scale_bench_test.go:98` |

Each benchmark iterates `[]int{10, 100, 500}`. Numbers: `experiments/m3w5-coord-scale-2026-12-18.md`
(table at lines 69-73, raw output at 84-92): `AuthenticateN` 63.75 / 75.42 / 70.42 ns/op at
N=10/100/500 with 0 allocs; `SnapshotJSONN` cache hit 27.92 / 20.00 / 17.50 ns/op, 0 allocs;
`SnapshotCloneN` 460.0 ns / 3051 ns / 20.9 µs with 5 allocs.

**Fixture result (plan Step 1).** None of the three recorded L5 dirs has a `raw/` subdirectory
(they hold only `REPORT.md`, `env.txt`, `manifest.json`, `summary.json`; the 2026-12-20 dir also
`base-dirty.txt`, `cand-dirty.txt`, `cleanup.log`, `run.log`). `summarize.py:134` does
`os.listdir(RAW)` unconditionally, so regeneration from a recorded dir exits 1 with
`FileNotFoundError` on all three. Characterization on a `/tmp` copy with an empty `raw/`: the
script exits 0 but emits one gate (`L5-COORD-SNAPSHOT`) against 10 recorded gates. The recorded
gates are therefore not reproducible from the stored dirs; this is the plan's Risk #1 branch.

**Label chosen.** `BLOCKED` kept (orchestrator Ruling: flip to INFO only if the fixture
reproduces; otherwise keep BLOCKED and reword the detail). The overall predicate at
`summarize.py:822` already accepts `BLOCKED` and `INFO`, so no run verdict changes either way.

**Edits.**

`H/scripts/lib/summarize.py:529-531`, before:

```python
    gate("L5-COORD-SNAPSHOT", "BLOCKED",
         "coord snapshot 10/100/1000 nodes: TLS bootstrap out of harness scope; "
         "covered by internal/coord tests. Recorded as blocked-manual.")
```

after (lines 529-532):

```python
    gate("L5-COORD-SNAPSHOT", "BLOCKED",
         "accepted limitation: TLS bootstrap out of harness scope; correctness and "
         "scale covered by internal/coord tests and benchmarks (PROTOCOL.md, "
         "Accepted limitations). Not a PASS.")
```

`H/scripts/perf-race.sh:116`, before:

```bash
    --coord-nodes) shift 2 ;;           # accepted; coord snapshot cells are blocked-manual
```

after:

```bash
    --coord-nodes) shift 2 ;;           # accepted; coord snapshot cells are an accepted limitation (PROTOCOL.md)
```

`H/scripts/lib/suites.sh:455-457`, before:

```bash
# tunnel IP; iperf measures the server datapath. coord snapshot scale cells are
# blocked-manual (TLS bootstrap out of harness scope; covered by internal/coord
# tests). See PROTOCOL.md.
```

after (lines 455-458):

```bash
# tunnel IP; iperf measures the server datapath. Coord snapshot scale cells are
# an accepted limitation (TLS bootstrap out of harness scope; correctness and
# scale covered by internal/coord tests and benchmarks). See PROTOCOL.md,
# Accepted limitations (closed).
```

The last two rewordings follow the orchestrator Ruling (stale "blocked-manual" wording after
the T11 closure would contradict PROTOCOL).

**Exit condition.** A wire-level snapshot gate is demanded (effort L).

## T12 — PACKET-64K: wont-fix

**Evidence.** `MTUMax = 9000` at `internal/config/types.go:66`. The intent is the IP packet
size. A 65,536-byte IPv4 packet does not fit the 16-bit IPv4 total-length field, which tops out
at 65,535 bytes (RFC 791, section 3.1). WireGuard adds 60 bytes with an IPv4 outer header or
80 bytes with an IPv6 outer header (16-byte WireGuard header + 16-byte Poly1305 tag + 8-byte
UDP header + 20/40-byte IP header), so no single legal packet carries 64 KiB at any MTU. The
brief and plan stated 44 / 64 bytes; that omits the 16-byte auth tag. The conclusion is
unchanged because 65,536 already exceeds 65,535 before any overhead. IPv6 jumbograms (RFC 2675)
are out of scope; this entry does not claim that no 64 KiB IP packet exists at all.

The j8920 cells cover the largest legal tunnel MTU (9000 veth / 8920 tunnel):
`H/scripts/lib/suites.sh:192` (`udp${size}-j8920`), `:553` (`j8920-p1`), `:557` (`j8920-p1-rev`).

**Edits.** `perf-race.sh` env block: `echo "PACKET-64K=blocked"` removed (see T9 before/after).
`H/PROTOCOL.md`: the `PACKET-64K=blocked` bullet (old line 99) is removed from the active list;
a closed wont-fix entry sits under `### Accepted limitations (closed)`.

**Exit condition.** Reopen only if `MTUMax` changes.

## T13 — PHYSICAL-NIC: accepted limitation

**Evidence.** The harness runs one container with a veth pair: `H/scripts/lib/legs.sh:22-43`
(`setup_topology`) creates `veth-srv` / `veth0` with `ip link add veth-srv type veth peer name
veth0`, moves one end into the netns, and builds `wg0` inside it. veth results do not carry
over to physical NICs.

**Edits.** `perf-race.sh` env block: `echo "PHYSICAL-NIC=blocked"` removed (see T9 before/after).
`H/PROTOCOL.md`: the `PHYSICAL-NIC=blocked` bullet (old line 98) is removed from the active
list; a closed accepted-limitation entry sits under `### Accepted limitations (closed)`.

**Exit condition.** A second Linux host is available. Then build a remote-host mode (effort L).

## Verification

Full logs: `/tmp/jun/m5-dispositions/` (`step1-*.log`, `step3-check.log`, `before.sha`).

- Gate: `bun run ~/.jun/skills/jun/plan/check-plan.ts <plan-dir>` → exit 0 — `ok: .../m5-dispo/plan.md`
- Step 1 names: `cd $REPO && rg -n 'func (TestEnsureTLSFilesGenerateReuseAndFingerprint|TestNewCoordServerTLSConfig|TestClientTLSFingerprintPinning|TestRegistrySnapshotCacheAndDefensiveClone|BenchmarkAuthenticateN|BenchmarkSnapshotJSONN|BenchmarkSnapshotCloneN)\(' internal/coord` → exit 0 — `internal/coord/http_test.go:241:func TestEnsureTLSFilesGenerateReuseAndFingerprint(t *testing.T) {` (7 hits)
- Step 1 cells: `rg -n 'j8920' $H/scripts/lib/suites.sh` → exit 0 — `192:      add_cell "udp${size}-j8920|9000|8920|1|udp:${size}:${UDP_RATE_M:-500}"` (3 cell lines)
- Step 1 fixture (RED, Risk #1): `python3 $H/scripts/lib/summarize.py /tmp/jun/m5-dispositions/fx/<dir> L5 server-coord` → exit 1 — `FileNotFoundError: [Errno 2] No such file or directory: '/tmp/jun/m5-dispositions/fx/20261218T182854Z-Juns-MacBook-Pro-2/raw'` (same on all three dirs)
- Step 1 characterization: same `/tmp` copy with an empty `raw/` → exit 0 — `summarize: overall=PASS gates=1 cells=0 pprof_files=0` (recorded dir has 10 gates: not reproduced)
- Step 1 manifest: `cd $REPO && find . -type f -not -name '.perf-race.lock' | sort | xargs shasum -a 256 > /tmp/jun/m5-dispositions/before.sha` → exit 0 — 515 lines
- Step 1 baseline gate: `cd $REPO && bash scripts/check.sh` → exit 0 — `check: OK` (log: step1-check-baseline.log)
- Step 2 headings: `rg -n '^### (Still blocked|Accepted limitations \(closed\))$' $H/PROTOCOL.md` → exit 0 — `106:### Accepted limitations (closed)` (2 headings: 98, 106)
- Step 2 active list clean: `awk '/^### Still blocked/{f=1} /^### Accepted/{f=0} f' $H/PROTOCOL.md | grep -cE 'PACKET-64K|PHYSICAL-NIC|DNS-COUNTERPART|L5-COORD-SNAPSHOT'` → count `0` (grep exit 1)
- Step 2 closed entries: `awk '/^### Accepted/{f=1} /^## M2 /{f=0} f' $H/PROTOCOL.md | grep -cE 'PACKET-64K|PHYSICAL-NIC|DNS-COUNTERPART|L5-COORD-SNAPSHOT'` → exit 0 — `4`
- Step 3 syntax: `bash -n $H/scripts/perf-race.sh && bash -n $H/scripts/lib/suites.sh && python3 -c 'import ast,sys; ast.parse(open(sys.argv[1]).read())' $H/scripts/lib/summarize.py` → exit 0
- Step 3 markers removed: `grep -rnE 'PACKET-64K=|PHYSICAL-NIC=|DNS-COUNTERPART=' $H/scripts` → exit 1 — no output
- Step 3 markers kept: `grep -nE 'DARWIN-REAL-UTUN=blocked|SLAB-RX=blocked' $H/scripts/perf-race.sh` → exit 0 — `323:  echo "DARWIN-REAL-UTUN=blocked"` (2 lines)
- Step 3 stale wording: `grep -rn 'blocked-manual' $H/scripts` → exit 1 — no output
- Step 3 run: `python3 $H/scripts/lib/summarize.py /tmp/jun/m5-dispositions/fx-run/<dir> L5 server-coord` (`/tmp` copy, empty `raw/`) → exit 0 — `verdict= BLOCKED` / `detail= accepted limitation: TLS bootstrap out of harness scope; ... Not a PASS.`
- Step 3 pipeline gate: `cd $REPO && bash scripts/check.sh` (fmt gate, nocomments, go vet, cross build/vet, go test -count=1, bash -n, golangci-lint ×2) → exit 0 — `check: OK` (log: step3-check.log)
- Step 4 and Step 5 commands run after this note was written; their output is in the build handoff.
