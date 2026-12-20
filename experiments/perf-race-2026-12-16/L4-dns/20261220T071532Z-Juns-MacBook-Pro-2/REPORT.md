# perf-race report

- run_id: 20261220T071532Z-Juns-MacBook-Pro-2  lane=L4 suite=dns
- command: perf-race.sh --lane L4 --suite dns --repo /Users/junguo/.layerfs/home/sandbox/host/workspaces/m5-t6-tcpmiss
- cand=unrecorded base=(== cand)
- kernel=7.2.12-orbstack-00394-gbecdd6130068 clk_tck=100 nproc=10
- native fwmark required: 0x51820 (evidence: 36 fwmark-*.txt files)
- pprof capture: disabled (addr=127.0.0.1:6060; files=0)

## Gates

| gate | verdict | detail |
|---|---|---|
| G-AA[tcp-hit-r0] | INFO | {"floor_pct": 1.0, "aa_mode": "offered-load"} |
| L4-QPS[tcp-hit-r0] | CAPPED | {"median_delta_pct": 0.11, "floor_pct": 1.0, "p95_regress_pct": -13.99, "offered_qps": {"dns-base": 1500.0, "dns-cand": 1500.0}, "capped": true, "aa_mode": "off |
| L4-LATENCY[tcp-hit-r0] | CAPPED | {"p50_regress_pct": -2.08, "p95_regress_pct": -13.99, "offered_qps": {"dns-base": 1500.0, "dns-cand": 1500.0}, "capped": true, "aa_mode": "offered-load", "note" |
| G-AA[tcp-miss-r0] | INFO | {"floor_pct": 1.0, "aa_mode": "offered-load"} |
| L4-QPS[tcp-miss-r0] | CAPPED | {"median_delta_pct": 0.01, "floor_pct": 1.0, "p95_regress_pct": -25.89, "offered_qps": {"dns-base": 1500.0, "dns-cand": 1500.0}, "capped": true, "aa_mode": "off |
| L4-LATENCY[tcp-miss-r0] | PASS | {"p50_regress_pct": -43.56, "p95_regress_pct": -25.89, "offered_qps": {"dns-base": 1500.0, "dns-cand": 1500.0}, "capped": true, "aa_mode": "offered-load"} |
| G-AA[udp-hit-r0] | INFO | {"floor_pct": 1.0, "aa_mode": "offered-load"} |
| L4-QPS[udp-hit-r0] | CAPPED | {"median_delta_pct": 0.03, "floor_pct": 1.0, "p95_regress_pct": 5.48, "offered_qps": {"dns-base": 1500.0, "dns-cand": 1500.0}, "capped": true, "aa_mode": "offer |
| L4-LATENCY[udp-hit-r0] | CAPPED | {"p50_regress_pct": 0.0, "p95_regress_pct": 5.48, "offered_qps": {"dns-base": 1500.0, "dns-cand": 1500.0}, "capped": true, "aa_mode": "offered-load", "note": "I |
| G-AA[udp-miss-r0] | INFO | {"floor_pct": 1.0, "aa_mode": "offered-load"} |
| L4-QPS[udp-miss-r0] | CAPPED | {"median_delta_pct": 0.01, "floor_pct": 1.0, "p95_regress_pct": -39.1, "offered_qps": {"dns-base": 1500.0, "dns-cand": 1500.0}, "capped": true, "aa_mode": "offe |
| L4-LATENCY[udp-miss-r0] | PASS | {"p50_regress_pct": -63.24, "p95_regress_pct": -39.1, "offered_qps": {"dns-base": 1500.0, "dns-cand": 1500.0}, "capped": true, "aa_mode": "offered-load"} |

**overall: INCONCLUSIVE**


## Same-round cells (median MiB/s; per-round in summary.json)

| cell | leg | rounds | med | min | max | cpu_s/GiB |
|---|---|---|---|---|---|---|

## DNS cells

| cell | leg | round | qps | p50 | p95 | p99 |
|---|---|---|---|---|---|---|
| tcp-hit-r0 | aa-dns-base | r1 | 1498.1 | 0.047 | 0.191 | 0.555 |
| tcp-hit-r0 | aa-dns-base | r2 | 1499.6 | 0.056 | 0.173 | 0.362 |
| tcp-hit-r0 | aa-dns-base | r3 | 1498.9 | 0.06 | 0.17 | 0.304 |
| tcp-hit-r0 | dns-base | r1 | 1443.7 | 0.051 | 0.193 | 0.625 |
| tcp-hit-r0 | dns-base | r2 | 1498.3 | 0.048 | 0.199 | 0.648 |
| tcp-hit-r0 | dns-base | r3 | 1499.3 | 0.064 | 0.183 | 0.326 |
| tcp-hit-r0 | dns-cand | r1 | 1500.0 | 0.046 | 0.166 | 0.339 |
| tcp-hit-r0 | dns-cand | r2 | 1500.0 | 0.047 | 0.157 | 0.336 |
| tcp-hit-r0 | dns-cand | r3 | 1499.9 | 0.066 | 0.171 | 0.3 |
| tcp-miss-r0 | aa-dns-base | r1 | 1499.7 | 0.187 | 0.415 | 0.661 |
| tcp-miss-r0 | aa-dns-base | r2 | 1497.9 | 0.107 | 0.175 | 0.302 |
| tcp-miss-r0 | aa-dns-base | r3 | 1499.6 | 0.131 | 0.402 | 0.654 |
| tcp-miss-r0 | dns-base | r1 | 1499.6 | 0.201 | 0.405 | 0.624 |
| tcp-miss-r0 | dns-base | r2 | 1499.7 | 0.107 | 0.309 | 0.432 |
| tcp-miss-r0 | dns-base | r3 | 1497.6 | 0.163 | 0.413 | 0.658 |
| tcp-miss-r0 | dns-cand | r1 | 1499.5 | 0.127 | 0.308 | 0.535 |
| tcp-miss-r0 | dns-cand | r2 | 1499.9 | 0.038 | 0.229 | 0.597 |
| tcp-miss-r0 | dns-cand | r3 | 1499.7 | 0.092 | 0.243 | 0.454 |
| udp-hit-r0 | aa-dns-base | r1 | 1498.8 | 0.031 | 0.14 | 0.258 |
| udp-hit-r0 | aa-dns-base | r2 | 1499.2 | 0.032 | 0.138 | 0.283 |
| udp-hit-r0 | aa-dns-base | r3 | 1499.7 | 0.036 | 0.145 | 0.29 |
| udp-hit-r0 | dns-base | r1 | 1499.8 | 0.039 | 0.14 | 0.245 |
| udp-hit-r0 | dns-base | r2 | 1498.7 | 0.036 | 0.134 | 0.259 |
| udp-hit-r0 | dns-base | r3 | 1498.2 | 0.027 | 0.146 | 0.345 |
| udp-hit-r0 | dns-cand | r1 | 1498.6 | 0.032 | 0.134 | 0.258 |
| udp-hit-r0 | dns-cand | r2 | 1499.2 | 0.036 | 0.145 | 0.258 |
| udp-hit-r0 | dns-cand | r3 | 1499.6 | 0.031 | 0.154 | 0.286 |
| udp-miss-r0 | aa-dns-base | r1 | 1499.9 | 0.155 | 0.68 | 1.515 |
| udp-miss-r0 | aa-dns-base | r2 | 1497.7 | 0.255 | 0.436 | 0.786 |
| udp-miss-r0 | aa-dns-base | r3 | 1500.0 | 0.166 | 1.175 | 2.853 |
| udp-miss-r0 | dns-base | r1 | 1499.9 | 0.116 | 0.585 | 1.675 |
| udp-miss-r0 | dns-base | r2 | 1499.5 | 0.253 | 0.488 | 0.834 |
| udp-miss-r0 | dns-base | r3 | 1499.9 | 0.255 | 0.468 | 0.801 |
| udp-miss-r0 | dns-cand | r1 | 1500.0 | 0.105 | 0.337 | 0.587 |
| udp-miss-r0 | dns-cand | r2 | 1496.9 | 0.093 | 0.314 | 0.548 |
| udp-miss-r0 | dns-cand | r3 | 1500.0 | 0.078 | 0.285 | 0.517 |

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
