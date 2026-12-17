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
`dns` (L4), `server-coord` (L5), `final`. Options: `--base-dir` /
`--base-bin` (baseline; omitted = pure A/A), `--mtu`, `--streams`,
`--rules`, `--legs`, `--udp-sizes`, `--udp-rate-m`, `--cache`,
`--proto`, `--peers`, `--native-fwmark` (default `0x51820`),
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
| G-USERS-JUMBO-95 | same-round wu/knat >= 95.0 @8920, **independent verdict**; current baseline 34.54% = FAIL; never averaged with 1420, never masked by kernel results |
| G-AA | candidate delta must exceed max(|AA|,1%) else INCONCLUSIVE |
| REF-473 | 473.27 MiB/s = REFERENCE_ONLY, never a gate |
| L4-QPS | cand/base qps >= 1.05 AND > AA floor AND p95 regress <= 5% |
| L5-NFT-RULES | cand/base drop-rule count <= 0.1 at N=100 peers |
| L5-THROUGHPUT | no regression beyond AA floor at N=1/10/100 |

## Blocked-by-protocol (recorded, never faked)

- `PHYSICAL-NIC=blocked` — no second Linux host; veth results do not extrapolate.
- `PACKET-64K=blocked` — MTUMax=9000; 64KiB has no legal path.
- `DARWIN-REAL-UTUN=blocked`, `SLAB-RX=blocked` (needs wireguard-go API change),
  `DNS-COUNTERPART=undefined`, `CACHE-OFF=blocked` (no config toggle),
  `L5-COORD-SNAPSHOT=blocked-manual`.
