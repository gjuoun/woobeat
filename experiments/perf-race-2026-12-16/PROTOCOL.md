# perf-race 2026-12-16 — bench protocol (P6 section 2 contract)

Unique entry point: `scripts/perf-race.sh`. All perf evidence lands under
`experiments/perf-race-2026-12-16/<LANE-DIR>/<run-id>/`. `/tmp/jun/...` paths
are rejected by the script (`check_evidence_root`).

## CLI

```
scripts/perf-race.sh --lane <L1|L2|L3|L4|L5|final> --suite <suite> --repo <path> [options]
scripts/perf-race.sh --check-env          # environment self-check only, no perf numbers
```

Suites: `kernel-policy` (L1), `userspace-bind` (L2), `userspace-tun` (L3),
`dns` (L4), `server-coord` (L5), `final`, `m3-knobs` (DIAGNOSTIC /
attribution only), `netem` (DIAGNOSTIC only). Options: `--base-dir` / `--base-bin` (baseline;
omitted = pure A/A), `--mtu`, `--streams`, `--rules`, `--legs`,
`--udp-sizes`, `--udp-rate-m`, `--cache`, `--proto`, `--peers`,
`--native-fwmark` (default `0x51820`), `--pprof`, `--pprof-addr`,
`--evidence-root`.

Exit codes: 0 pass · 1 gate FAIL / run error · 2 usage · 3 internal · 4 blocked
env · **9 bench lock contended**.

## Serialisation

`flock -n` on `experiments/perf-race-2026-12-16/.perf-race.lock` (python
fcntl fallback on macOS). Contended = exit 9. All five lanes queue on this one
lock; never run two benches on the same machine.

## Same-round rules (P6 2.1)

- one round = same container boot, same server, same MTU/params, every leg once.
- legs are cyclic Latin-square rotated; rounds = N legs (>=3). Between legs:
  full interface/process rebuild + 2s cooldown. Each leg: 5s warmup discarded,
  then 3x10s iperf3 (-J raw JSON per rep kept), leg value = rep median. Only
  **same-round ratios** may be compared; absolute values from different runs
  are never merged.
- A/A control leg (`aa-*`) is part of the rotation in userspace/dns/srv
  suites. Noise floor per cell: `max(|AA-median|, 1%)`. Candidate delta not
  exceeding it => INCONCLUSIVE, never PASS.
- ping: idle before load (round 1) and loaded during the last iperf rep;
  >=200 samples each; p50/p95/p99 + loss reported.
- checkpoints: MTU 1420/veth 1500 x TCP -P1/-P4; Jumbo 8920/veth 9000 x -P1
  only; UDP fixed-size 64/512/1400B cells (`--udp-sizes`) at `--udp-rate-m`.

## CPU accounting (mandatory, fixes P3 4.3)

- **primary**: container cgroup v2 `/sys/fs/cgroup/cpu.stat`
  `usage_usec/user_usec/system_usec` deltas over each iperf window ->
  `cpu_s_per_GiB_{total,user,system}`, `cpu_pct_one_core`,
  `cpu_pct_all_cpus`. Missing/unreadable => `CPU_SCOPE=blocked`; never fall
  back to `/proc/stat`.
- process CPU (userspace legs only): `/proc/<pid>/stat` utime(14)/stime(15)
  summed over **all** `pgrep -x` matches; kernel legs record `n/a`.
- `/proc/stat` is diagnostic only, fields split
  (user nice system idle iowait irq softirq steal). The old
  `total-idle-iowait` labelled "CPU s/MiB sys" convention is dead; those old
  numbers must not be reused.

## fwmark parity

Native kernel leg runs `wg set wgcli ... fwmark 0x51820` to match
`FirewallMarkDirect`. The script **records** marks per leg
(`raw/fwmark-*.txt` via `wg show all dump` + per-interface fwmark) and
names them in the manifest; it never edits woobeat config.

## Per-leg snapshots

`nft list ruleset`, `ip rule show` + `ip route show table all`,
`conntrack -L/-S`, fwmark dump, labctl up-log — one set per cell/leg/round.
native and rules-off legs must show no pre-seeded rules (else EVIDENCE-INCOMPLETE=FAIL).

## Gate table (P6 2.2)

| gate | rule |
|---|---|
| G-KERNEL-95 | same-round koff/knat TCP MiB/s >= 95.0 per primary cell |
| G-RULES-5 | same-round (koff - konN)/koff <= 5.0, rules 10/100, 1420 & 8920 |
| G-USERS-95 | same-round wu/knat >= 95.0 @1420, latin-square only |
| G-USERS-JUMBO-95 | same-round wu/knat >= 95.0 @8920, **independent verdict**; current baseline 67.16% = FAIL (run 20261220T032228Z-Juns-MacBook-Pro-2); never averaged with 1420, never masked by kernel results |
| G-AA | candidate delta must exceed max(|AA|,1%) else INCONCLUSIVE |
| REF-473 | 473.27 MiB/s = REFERENCE_ONLY, never a gate |
| L4-QPS | saturation cells only: median completed-qps cand/base >= 1.05 AND > AA floor (computed in the same saturation mode) AND p95 regress <= 5%; cells where both sides complete the full offered rate are CAPPED/INCONCLUSIVE (not saturated), never FAIL, never improvement evidence |
| L4-LATENCY | fixed offered-load cells: median p50 or p95 regression > 5% = FAIL; hit cells where both sides >= 99% of offered = CAPPED/INCONCLUSIVE (not saturated); miss cells always report PASS/FAIL. Independent of L4-QPS. |
| L5-NFT-RULES-ACHIEVED | pinned base only (`base_sha=7774661d186a04c89d97d23c66811ce9de069746`): median cand/base drop-rule count <= 0.1 at N=100 peers and base count == N (100) in every round; a base count != N is FAIL with reason `base-not-pre-opt` (peers1/peers10 INFO) |
| L5-NFT-RULES-REGRESSION | previous-wave base only: every round at N=100 peers cand - base <= max(0, max |aa - base|) (AA noise); ratio cand/base is informational only, non-regression never improvement (peers1/peers10 INFO) |
| L5-THROUGHPUT | no regression beyond AA floor at N=1/10/100 |

L5 bases never share a verdict table: `L5-NFT-RULES-ACHIEVED` is judged only against the pinned pre-optimization base (`--base-role pinned`), and `L5-NFT-RULES-REGRESSION` only against the previous-wave base (`--base-role previous-wave`), which is non-regression only. The legacy `L5-NFT-RULES` label is historical: it is emitted only for run dirs whose `env.txt` has no `base_role`.

## L4 saturation definition

Saturation is the highest offered rate where at least one side completes fewer queries than offered with `errors=0` and `timeouts=0`. `--saturate` (unbounded back-to-back, no pacing sleep) is the saturation probe mode; fixed offered-load cells (`--dns-qps`, default 1500, env `DNS_QPS` honored) are the latency-at-offered-load cells. DNS lane options: `--dns-qps`/`--dns-saturate`/`--dns-workers`/`--dns-tcp-keepalive`; saturation cells append the `-sat` suffix to `<proto>-miss-r<N>` cell ids (hit cells stay offered-load only). No other gate threshold changes.

## Blocked-by-protocol (recorded, never faked)

### Still blocked

- `DARWIN-REAL-UTUN=blocked (script-ready)` — root-gated diagnostic script
  `experiments/perf-race-2026-12-16/scripts/darwin-real-utun.sh` (`--dry-run` verified:
  exit 0, before==after route snapshot, zero state change; unprivileged path exits 77
  at `sudo -n true`; evidence
  `experiments/perf-race-2026-12-16/darwin-real-utun/20261220T132505Z-Juns-MacBook-Pro-2/`,
  note `experiments/m5-t10-darwin-2026-12-20.md`). Exit: run script under interactive
  sudo (`sudo bash experiments/perf-race-2026-12-16/scripts/darwin-real-utun.sh`).
- `SLAB-RX=blocked` — needs a wireguard-go API change. Status line in
  `experiments/m5-t2-jumbo-spike-2026-12-20.md`: lease RX landed
  (`TestReceiveIncomingLease*` green); per-MTU slab pool absent. The T2 spike did
  not touch SLAB-RX; its NO-GO is not evidence for or against it.

### Accepted limitations (closed)

Closed 2026-12-20 (M5 dispositions T9/T11/T12/T13; evidence and edits in
`experiments/m5-dispositions-2026-12-20.md`). Each entry gives status, rationale,
evidence, and exit condition. None of these is a PASS claim.

- `DNS-COUNTERPART` — **status:** accepted, relative-only (T9).
  **Rationale:** the counterpart for the L4 relative gates is the `dns-base` leg
  (same family, pre-change binary). The docs make no absolute third-party DNS
  performance claim. `summarize.py` verdict logic is unchanged.
  **Exit:** build a pinned dnsmasq or unbound leg if absolute numbers are ever
  required (effort M).
- `L5-COORD-SNAPSHOT` — **status:** accepted limitation (T11).
  **Rationale:** TLS bootstrap is outside harness scope.
  **Evidence:** correctness and scale are covered by
  `TestEnsureTLSFilesGenerateReuseAndFingerprint`, `TestNewCoordServerTLSConfig`,
  `TestClientTLSFingerprintPinning`, `TestRegistrySnapshotCacheAndDefensiveClone`,
  and the `BenchmarkAuthenticateN`, `BenchmarkSnapshotJSONN`, and
  `BenchmarkSnapshotCloneN` benchmarks at N=10/100/500 (`internal/coord`).
  Numbers are in `experiments/m3w5-coord-scale-2026-12-18.md`. The
  `summarize.py` gate row keeps its `BLOCKED` label with an accepted-limitation
  detail; it is not a PASS.
  **Exit:** a wire-level snapshot gate is demanded (effort L).
- `PACKET-64K` — **status:** wont-fix (T12).
  **Rationale:** `MTUMax = 9000` (`internal/config/types.go:66`); the intent is
  the IP packet size. A 65,536-byte IPv4 packet does not fit the 16-bit IPv4
  total-length field, which tops out at 65,535 bytes (RFC 791, section 3.1).
  WireGuard adds 60 bytes (IPv4 outer) or 80 bytes (IPv6 outer), so no single
  legal packet carries 64 KiB at any MTU. IPv6 jumbograms (RFC 2675) are out of
  scope. The j8920 cells cover the largest legal tunnel MTU
  (`scripts/lib/suites.sh`: `j8920-p1`, `j8920-p1-rev`, `udp<size>-j8920`).
  **Exit:** reopen only if MTUMax changes.
- `PHYSICAL-NIC` — **status:** accepted limitation (T13).
  **Rationale:** the harness runs one container with a veth pair
  (`scripts/lib/legs.sh:22-43`), so veth results do not carry over to physical
  NICs.
  **Exit:** a second Linux host is available. Then build a remote-host mode
  (effort L).

## M2 harness additions (2026-12-18, M2-P0)

Entry point unchanged (`scripts/perf-race.sh`). Lane suites share
`suite_userspace_common` (`legs: wu-base wu knat aa-wu-base`):

```bash
bash experiments/perf-race-2026-12-16/scripts/perf-race.sh \
  --lane L2 --suite userspace-bind --repo "$CAND_WORKTREE" \
  --base-dir "$BASE_WORKTREE" --mtu 1420,8920 --streams p1,p4 \
  --evidence-root experiments/perf-race-2026-12-16
# L3: --lane L3 --suite userspace-tun (same suite_userspace_common)
```

- **Explicit baseline (M2 acceptance mandatory)**: orchestrator MUST pass
  `--base-dir` (or `--base-bin`) for M2 lane/final gate evidence. Omitting it
  preserves the legacy pure A/A copy (`base=cand`) but now prints an explicit
  stderr warning `base=cand (A/A only)` and records
  `base_mode=base=cand (A/A only)` in `env.txt`; such runs are A/A controls
  only, never candidate-vs-baseline gates.
- **Reverse legs (diagnostic only, audit §5-2)**: `PERF_REVERSE=1` adds
  `*-rev` cells. `run_iperf` passes `-R`, records `reverse=1` in
  `raw/cpu-<tag>.txt` and logs `iperf <tag> done (reverse=1)`. Reverse cells
  are excluded from every 95%/lane gate; default off, forward behavior unchanged.
- **UDP 8920 variants (diagnostic only, audit §5-3)**: default UDP cells remain
  `udp<size>|1500|1420`. `PERF_UDP_JUMBO=1` adds
  `udp<size>-j8920|9000|8920` cells, excluded from the default gates.
- **Snapshots (audit §5-4/§5-5)**: per-leg `leg_snapshots` also writes:
  `raw/offload-<tag>.txt` (`ss -u -i`, `netstat -s`, `/proc/net/snmp*`;
  missing tools recorded `unavailable`), `raw/offload-gro-<tag>.txt`
  (verbatim `UDP_GRO`/`UDP_SEGMENT` related lines, else `none`),
  `raw/status-<tag>.txt` (raw `labctl-cand/base status`),
  `raw/overflow-<tag>.txt` (grep `overflow|rxqueue|rx_queue` from status;
  records `overflow/rxqueue: n/a` until L2/L3 expose the getter).
- **Evidence root unchanged**:
  `experiments/perf-race-2026-12-16/<LANE-DIR>/<run-id>/`; M1 evidence is
  never overwritten. Bench execution stays orchestrator-serial under
  `.perf-race.lock`.

## M3 harness additions (2026-12-18, W1 lane H)

### pprof / stats attribution mode (opt-in, default off)

pprof/stats capture is **attribution-only** and must be run separately from
gate runs. HTTP profiling and per-request stats sampling add CPU/GC/syscall
overhead to the measured process, so throughput numbers from a pprof-mode run
are **never gate evidence** (no 95% / lane verdicts from pprof runs; do not
mix them with gate-run numbers; re-run without `--pprof` for gates).

- Enable: `--pprof` or `PERF_PPROF=1` (default off). Address:
  `--pprof-addr 127.0.0.1:<port>` or `PERF_PPROF_ADDR` (default
  `127.0.0.1:6060`). CPU profile length: `PERF_PPROF_SECS` (default
  `IPERF_SECS`, so it matches the iperf window and never runs longer).
- Injection: for labctl legs (`koff`/`kon`/`wu`/`wu-base`, and
  `aa-*` forms) `leg_start` passes `-e WOOBEAT_PPROF_ADDR=<addr>` to
  `docker exec -d`. `knat` is native kernel WireGuard (`wgcli`), has no
  labctl process, and gets a `pprof/knat/na-<tag>.txt` note (`pprof=n/a`).
  (dns/server-coord leg start paths are unchanged in this lane.)
- Capture (container `python3 /root/h/httpget.py`, with curl/wget fallback
  because the image does not guarantee curl; helpers are copied to `/root/h/`):
  - before warmup and after the last iperf rep of each leg turn:
    `GET /debug/woobeat/stats` -> `pprof/<leg>/stats-{pre,post}-<tag>.json`;
    `/debug/pprof/goroutine?debug=1` ->
    `goroutine-{pre,post}-<tag>.txt`;
    `/debug/pprof/heap` and `/debug/pprof/allocs` ->
    `heap-*.pprof` / `allocs-*.pprof` plus `*-top.txt` rendered on the
    host with `go tool pprof -top -nodecount=40` (missing `go` records
    `go tool pprof: unavailable`; text is still kept).
  - during the final iperf rep of each leg turn:
    `GET /debug/pprof/profile?seconds=$PPROF_SECS` ->
    `pprof/<leg>/cpu-<tag>.pprof` + `cpu-<tag>-top.txt`.
  - endpoints that do not answer are recorded as `unavailable: GET ...`
    (never fail the run); artifacts live under `<run-dir>/pprof/<leg>/`
    (raw diagnostic subdirectory, not a gate input).
- `summary.json` / `manifest.json` record `pprof.enabled`,
  `pprof.addr`, the full `pprof.files` list, and `stats_counters`
  (selected keys matching `drain|overflow|rx_?queue|gro|gso` extracted from
  `stats-*.json`).
- Stats schema: see `docs/observability.md` (W1 obs lane product contract;
  `WOOBEAT_PPROF_ADDR=127.0.0.1:<port>` enables pprof+stats, default off).
  The harness stores stats JSON verbatim and only pulls drain/overflow/
  rxqueue/GRO/GSO keys for attribution.
- Read a profile: `go tool pprof -top pprof/<leg>/cpu-<tag>.pprof`
  (also `heap-*`, `allocs-*`); `go tool pprof -http=:8080 <profile>` for
  the browser view. Goroutine text is already human-readable
  (`goroutine-*.txt`).

### env knob matrix suite (`--suite m3-knobs`, DIAGNOSTIC)

`--suite m3-knobs` is an attribution/diagnostic suite, **not a product gate**.
It runs the same-round Latin-square protocol over:

- `WOOBEAT_TUN_DRAIN` in `16,64,128`
- `WOOBEAT_UDP_GRO` in `0,1`
- `WOOBEAT_UDP_GSO` in `0,1`

for each MTU/stream cell (default `--mtu 1420,8920 --streams p1,p4` yields
`m1420-p1`, `m1420-p4`, `m8920-p1`; 8920-p4 stays skipped unless
`PERF_JUMBO_P4=1`). Cell ids encode the knobs as
`m<mtu>-p<streams>-kd<drain>-gro<gro>-gso<gso>` (default 36 cells); default
legs are `wu-base wu knat aa-wu-base` with `--legs` override. Knob env
flags are injected on woobeat userspace legs only; `knat` is the unaffected
native reference.

```bash
bash experiments/perf-race-2026-12-16/scripts/perf-race.sh \
  --lane L3 --suite m3-knobs --repo "$CAND_WORKTREE" \
  --base-dir "$BASE_WORKTREE" --evidence-root experiments/perf-race-2026-12-16 \
  [--pprof] [--mtu 1420,8920] [--streams p1,p4] [--legs wu,knat]
```

- Explicit baseline requirement and A/A warning still apply
  (`--base-dir` or `--base-bin`; omitted keeps
  `base=cand (A/A only)` warning + `env.txt base_mode` marker).
- `summarize.py` emits **no 95%/lane/L4/L5 gates** for this suite:
  `gates=[]`, `overall=DIAGNOSTIC`, `gate_mode=diagnostic`, exit 0.
  `REPORT.md` gets the DIAGNOSTIC attribution table (`cell x leg`
  medians, min/max, cpu_s/GiB, relative to `kd16-gro0-gso0` per param/leg)
  and `summary.json` stores rows under `attribution`. Existing suites'
  gate logic/thresholds are unchanged.
- Per-leg snapshots are the same M2 set plus drain:
  `raw/offload-<tag>.txt`, `raw/offload-gro-<tag>.txt`,
  `raw/status-<tag>.txt`, `raw/overflow-<tag>.txt`, and
  `raw/drain-<tag>.txt` (grep of `labctl status`; when `--pprof` is on,
  also drain keys from `/debug/woobeat/stats` JSON). Missing tools/fields
  record `unavailable`/`n/a` and never fail the run.

## M5-T8 netem diagnostic (DIAGNOSTIC only)

`--lane L3 --suite netem` applies a `sch_netem` qdisc as a **DIAGNOSTIC**
impairment path: never gate evidence, no gate rows (`overall=DIAGNOSTIC`,
`gate_mode=diagnostic`, `gates=[]`).

- **Placement**: `veth0` only (client egress, client netns); `veth-srv`, the
  `wgsrv` netns and the `woobeat` tun device are never impaired.
- **Per leg turn**: applied after the tunnel is up (`wait_tunnel` in
  `leg_start`) and cleared before `leg_stop`. Each turn writes
  `raw/netem-<cell>-<leg>-r<N>.txt` with three `tc qdisc show dev veth0`
  sections: `# default-before`, `# applied`, `# restored`.
- **Cell token**: `netem:<delay_ms>:<loss_pct>` joins the `+`-separated
  extra field of a cell (`run_leg_turn`); both values 0 is a no-op.
  `netem_apply` runs `tc qdisc replace dev veth0 root netem` with
  `delay <d>ms` when d>0 and `loss <l>%` when l>0; `netem_clear` runs
  `tc qdisc del dev veth0 root` only when a qdisc was applied.
- **Suite**: `netem` (L3, legs `wu knat aa-wu`) adds one cell per arm in
  `PERF_NETEM_ARMS` (default `ctrl,delay10,loss1`): `ctrl` has no token,
  `delay10` is `netem:10:0`, `loss1` is `netem:0:1`; cell ids are
  `m<mtu>-p<streams>-netem-<arm>`; an unknown arm is a usage error.
  `env.txt` records `netem_arms=`, `netem_<cell>=delay_ms=<d> loss_pct=<l>`
  and the post-run `netem_post=<tc qdisc show dev veth0>`.
- **`--check-env`**: prints one warning-level `netem=available` or
  `netem=unavailable` line (never increments `fails`).
- **Cleanup guarantee**: per-turn `netem_clear` before `leg_stop`; the EXIT
  trap calls `netem_clear` before leftover cleanup and container removal and
  logs `netem_cleanup=cleared|none` plus the final `tc qdisc show dev veth0`
  in `cleanup.log`; `INT`/`TERM` exit 130 so the EXIT trap runs on
  interrupt. Container removal also destroys `veth0` with its qdisc.
