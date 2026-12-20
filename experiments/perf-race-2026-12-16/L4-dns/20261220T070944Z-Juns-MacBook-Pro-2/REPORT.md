# perf-race report

- run_id: 20261220T070944Z-Juns-MacBook-Pro-2  lane=L4 suite=dns
- command: perf-race.sh --lane L4 --suite dns --repo /Users/junguo/.layerfs/home/sandbox/host/workspaces/m5-t6-tcpmiss
- cand=unrecorded base=/Users/junguo/.layerfs/home/sandbox/host/workspaces/m5-t6-tcpmiss
- kernel=7.2.12-orbstack-00394-gbecdd6130068 clk_tck=100 nproc=10
- native fwmark required: 0x51820 (evidence: 18 fwmark-*.txt files)
- pprof capture: disabled (addr=127.0.0.1:6060; files=0)

## Gates

| gate | verdict | detail |
|---|---|---|
| G-AA[tcp-hit-r0] | INFO | {"floor_pct": 1.0, "aa_mode": "offered-load"} |
| L4-QPS[tcp-hit-r0] | CAPPED | {"median_delta_pct": -0.08, "floor_pct": 1.0, "p95_regress_pct": -1.16, "offered_qps": {"dns-base": 1500.0, "dns-cand": 1500.0}, "capped": true, "aa_mode": "off |
| L4-LATENCY[tcp-hit-r0] | CAPPED | {"p50_regress_pct": -7.58, "p95_regress_pct": -1.16, "offered_qps": {"dns-base": 1500.0, "dns-cand": 1500.0}, "capped": true, "aa_mode": "offered-load", "note": |
| G-AA[tcp-miss-r0] | INFO | {"floor_pct": 1.0, "aa_mode": "offered-load"} |
| L4-QPS[tcp-miss-r0] | CAPPED | {"median_delta_pct": 0.05, "floor_pct": 1.0, "p95_regress_pct": -0.99, "offered_qps": {"dns-base": 1500.0, "dns-cand": 1500.0}, "capped": true, "aa_mode": "offe |
| L4-LATENCY[tcp-miss-r0] | PASS | {"p50_regress_pct": -3.88, "p95_regress_pct": -0.99, "offered_qps": {"dns-base": 1500.0, "dns-cand": 1500.0}, "capped": true, "aa_mode": "offered-load"} |

**overall: INCONCLUSIVE**


## Same-round cells (median MiB/s; per-round in summary.json)

| cell | leg | rounds | med | min | max | cpu_s/GiB |
|---|---|---|---|---|---|---|

## DNS cells

| cell | leg | round | qps | p50 | p95 | p99 |
|---|---|---|---|---|---|---|
| tcp-hit-r0 | aa-dns-base | r1 | 1498.9 | 0.065 | 0.176 | 0.308 |
| tcp-hit-r0 | aa-dns-base | r2 | 1499.8 | 0.047 | 0.171 | 0.426 |
| tcp-hit-r0 | aa-dns-base | r3 | 1499.9 | 0.062 | 0.185 | 0.35 |
| tcp-hit-r0 | dns-base | r1 | 1499.7 | 0.064 | 0.173 | 0.297 |
| tcp-hit-r0 | dns-base | r2 | 1499.6 | 0.066 | 0.181 | 0.333 |
| tcp-hit-r0 | dns-base | r3 | 1499.9 | 0.066 | 0.175 | 0.303 |
| tcp-hit-r0 | dns-cand | r1 | 1497.8 | 0.062 | 0.171 | 0.304 |
| tcp-hit-r0 | dns-cand | r2 | 1498.7 | 0.043 | 0.199 | 0.749 |
| tcp-hit-r0 | dns-cand | r3 | 1498.7 | 0.061 | 0.171 | 0.326 |
| tcp-miss-r0 | aa-dns-base | r1 | 1499.4 | 0.125 | 0.307 | 0.532 |
| tcp-miss-r0 | aa-dns-base | r2 | 1497.9 | 0.116 | 0.305 | 0.601 |
| tcp-miss-r0 | aa-dns-base | r3 | 1492.6 | 0.112 | 0.33 | 0.715 |
| tcp-miss-r0 | dns-base | r1 | 1498.6 | 0.129 | 0.304 | 0.514 |
| tcp-miss-r0 | dns-base | r2 | 1499.4 | 0.129 | 0.303 | 0.511 |
| tcp-miss-r0 | dns-base | r3 | 1497.5 | 0.102 | 0.34 | 0.888 |
| tcp-miss-r0 | dns-cand | r1 | 1499.3 | 0.124 | 0.301 | 0.48 |
| tcp-miss-r0 | dns-cand | r2 | 1499.9 | 0.119 | 0.314 | 0.609 |
| tcp-miss-r0 | dns-cand | r3 | 1499.6 | 0.123 | 0.301 | 0.51 |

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
