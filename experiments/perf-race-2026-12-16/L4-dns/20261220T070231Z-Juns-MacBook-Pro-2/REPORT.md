# perf-race report

- run_id: 20261220T070231Z-Juns-MacBook-Pro-2  lane=L4 suite=dns
- command: perf-race.sh --lane L4 --suite dns --repo /Users/junguo/.layerfs/home/sandbox/host/workspaces/m5-t6-tcpmiss
- cand=unrecorded base=/Users/junguo/.layerfs/home/sandbox/host/workspaces/m5-t6-tcpmiss
- kernel=7.2.12-orbstack-00394-gbecdd6130068 clk_tck=100 nproc=10
- native fwmark required: 0x51820 (evidence: 18 fwmark-*.txt files)
- pprof capture: disabled (addr=127.0.0.1:6060; files=0)

## Gates

| gate | verdict | detail |
|---|---|---|
| G-AA[tcp-hit-r0] | INFO | {"floor_pct": 1.0, "aa_mode": "offered-load"} |
| L4-QPS[tcp-hit-r0] | CAPPED | {"median_delta_pct": 0.09, "floor_pct": 1.0, "p95_regress_pct": 2.76, "offered_qps": {"dns-base": 1500.0, "dns-cand": 1500.0}, "capped": true, "aa_mode": "offer |
| L4-LATENCY[tcp-hit-r0] | CAPPED | {"p50_regress_pct": -5.08, "p95_regress_pct": 2.76, "offered_qps": {"dns-base": 1500.0, "dns-cand": 1500.0}, "capped": true, "aa_mode": "offered-load", "note":  |
| G-AA[tcp-miss-r0] | INFO | {"floor_pct": 1.0, "aa_mode": "offered-load"} |
| L4-QPS[tcp-miss-r0] | CAPPED | {"median_delta_pct": 0.05, "floor_pct": 1.0, "p95_regress_pct": -0.32, "offered_qps": {"dns-base": 1500.0, "dns-cand": 1500.0}, "capped": true, "aa_mode": "offe |
| L4-LATENCY[tcp-miss-r0] | PASS | {"p50_regress_pct": -0.88, "p95_regress_pct": -0.32, "offered_qps": {"dns-base": 1500.0, "dns-cand": 1500.0}, "capped": true, "aa_mode": "offered-load"} |

**overall: INCONCLUSIVE**


## Same-round cells (median MiB/s; per-round in summary.json)

| cell | leg | rounds | med | min | max | cpu_s/GiB |
|---|---|---|---|---|---|---|

## DNS cells

| cell | leg | round | qps | p50 | p95 | p99 |
|---|---|---|---|---|---|---|
| tcp-hit-r0 | aa-dns-base | r1 | 1500.0 | 0.065 | 0.182 | 0.331 |
| tcp-hit-r0 | aa-dns-base | r2 | 1499.3 | 0.055 | 0.179 | 0.336 |
| tcp-hit-r0 | aa-dns-base | r3 | 1499.9 | 0.062 | 0.18 | 0.348 |
| tcp-hit-r0 | dns-base | r1 | 1497.0 | 0.059 | 0.181 | 0.39 |
| tcp-hit-r0 | dns-base | r2 | 1498.2 | 0.067 | 0.173 | 0.303 |
| tcp-hit-r0 | dns-base | r3 | 1499.5 | 0.059 | 0.182 | 0.382 |
| tcp-hit-r0 | dns-cand | r1 | 1499.0 | 0.065 | 0.186 | 0.399 |
| tcp-hit-r0 | dns-cand | r2 | 1499.5 | 0.061 | 0.179 | 0.371 |
| tcp-hit-r0 | dns-cand | r3 | 1499.1 | 0.056 | 0.173 | 0.378 |
| tcp-miss-r0 | aa-dns-base | r1 | 1498.2 | 0.113 | 0.312 | 0.621 |
| tcp-miss-r0 | aa-dns-base | r2 | 1499.4 | 0.106 | 0.301 | 0.529 |
| tcp-miss-r0 | aa-dns-base | r3 | 1499.5 | 0.109 | 0.31 | 0.573 |
| tcp-miss-r0 | dns-base | r1 | 1497.5 | 0.127 | 0.312 | 0.517 |
| tcp-miss-r0 | dns-base | r2 | 1499.3 | 0.094 | 0.337 | 1.186 |
| tcp-miss-r0 | dns-base | r3 | 1498.6 | 0.113 | 0.31 | 0.605 |
| tcp-miss-r0 | dns-cand | r1 | 1498.2 | 0.107 | 0.335 | 0.848 |
| tcp-miss-r0 | dns-cand | r2 | 1498.6 | 0.114 | 0.303 | 0.57 |
| tcp-miss-r0 | dns-cand | r3 | 1499.8 | 0.112 | 0.309 | 0.566 |

## CPU accounting

- primary: container cgroup v2 cpu.stat usage_usec/user_usec/system_usec deltas
  -> cpu_s_per_GiB_{total,user,system}, cpu_pct_one_core, cpu_pct_all_cpus
- cpu_scope.cpu_stat_exists=yes; missing => CPU_SCOPE=blocked
- process cpu: /proc/<pid>/stat utime+stime summed over all matching pids (userspace legs; kernel legs = n/a)
- /proc/stat recorded per-field (user nice system idle iowait irq softirq steal), diagnostic only; old 'CPU s/MiB sys' convention is dead

## pprof / stats diagnostics

- pprof enabled=False addr=127.0.0.1:6060 (attribution only; pprof runs are never gate evidence)
- captured files: 0 under pprof/<leg>/ (full list in summary.json / manifest.json)

## Blocked / reference-only

- REF-473: 473.27 MiB/s - REFERENCE_ONLY, never a gate
