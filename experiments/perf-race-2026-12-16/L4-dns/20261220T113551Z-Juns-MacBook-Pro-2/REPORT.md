# perf-race report

- run_id: 20261220T113551Z-Juns-MacBook-Pro-2  lane=L4 suite=dns
- command: perf-race.sh --lane L4 --suite dns --repo /Users/junguo/.layerfs/home/sandbox/host/workspaces/m5-t7-cacheoff
- cand=unrecorded base=/tmp/jun/m5-t1-grid/base-pre-m4
- kernel=7.2.12-orbstack-00394-gbecdd6130068 clk_tck=100 nproc=10
- native fwmark required: 0x51820 (evidence: 36 fwmark-*.txt files)
- pprof capture: disabled (addr=127.0.0.1:6060; files=0)

## Gates

| gate | verdict | detail |
|---|---|---|
| G-AA[tcp-hit-r0] | INFO | {"floor_pct": 1.0, "aa_mode": "offered-load"} |
| L4-QPS[tcp-hit-r0] | CAPPED | {"median_delta_pct": -0.03, "floor_pct": 1.0, "p95_regress_pct": 47.89, "offered_qps": {"dns-base": 1500.0, "dns-cand": 1500.0}, "capped": true, "aa_mode": "off |
| L4-LATENCY[tcp-hit-r0] | CAPPED | {"p50_regress_pct": 10.53, "p95_regress_pct": 47.89, "offered_qps": {"dns-base": 1500.0, "dns-cand": 1500.0}, "capped": true, "aa_mode": "offered-load", "note": |
| G-AA[tcp-miss-r0] | INFO | {"floor_pct": 1.0, "aa_mode": "offered-load"} |
| L4-QPS[tcp-miss-r0] | CAPPED | {"median_delta_pct": -0.09, "floor_pct": 1.0, "p95_regress_pct": -49.7, "offered_qps": {"dns-base": 1500.0, "dns-cand": 1500.0}, "capped": true, "aa_mode": "off |
| L4-LATENCY[tcp-miss-r0] | PASS | {"p50_regress_pct": -66.09, "p95_regress_pct": -49.7, "offered_qps": {"dns-base": 1500.0, "dns-cand": 1500.0}, "capped": true, "aa_mode": "offered-load"} |
| G-AA[udp-hit-r0] | INFO | {"floor_pct": 1.0, "aa_mode": "offered-load"} |
| L4-QPS[udp-hit-r0] | CAPPED | {"median_delta_pct": 0.01, "floor_pct": 1.0, "p95_regress_pct": -9.62, "offered_qps": {"dns-base": 1500.0, "dns-cand": 1500.0}, "capped": true, "aa_mode": "offe |
| L4-LATENCY[udp-hit-r0] | CAPPED | {"p50_regress_pct": 0.0, "p95_regress_pct": -9.62, "offered_qps": {"dns-base": 1500.0, "dns-cand": 1500.0}, "capped": true, "aa_mode": "offered-load", "note": " |
| G-AA[udp-miss-r0] | INFO | {"floor_pct": 1.0, "aa_mode": "offered-load"} |
| L4-QPS[udp-miss-r0] | CAPPED | {"median_delta_pct": 0.02, "floor_pct": 1.0, "p95_regress_pct": -26.54, "offered_qps": {"dns-base": 1500.0, "dns-cand": 1500.0}, "capped": true, "aa_mode": "off |
| L4-LATENCY[udp-miss-r0] | PASS | {"p50_regress_pct": -60.87, "p95_regress_pct": -26.54, "offered_qps": {"dns-base": 1500.0, "dns-cand": 1500.0}, "capped": true, "aa_mode": "offered-load"} |

**overall: INCONCLUSIVE**


## Same-round cells (median MiB/s; per-round in summary.json)

| cell | leg | rounds | med | min | max | cpu_s/GiB |
|---|---|---|---|---|---|---|

## DNS cells

| cell | leg | round | qps | p50 | p95 | p99 |
|---|---|---|---|---|---|---|
| tcp-hit-r0 | aa-dns-base | r1 | 1496.6 | 0.061 | 0.181 | 0.348 |
| tcp-hit-r0 | aa-dns-base | r2 | 1499.8 | 0.021 | 0.113 | 0.245 |
| tcp-hit-r0 | aa-dns-base | r3 | 1497.2 | 0.019 | 0.076 | 0.197 |
| tcp-hit-r0 | dns-base | r1 | 1499.9 | 0.053 | 0.172 | 0.317 |
| tcp-hit-r0 | dns-base | r2 | 1499.4 | 0.02 | 0.075 | 0.168 |
| tcp-hit-r0 | dns-base | r3 | 1500.0 | 0.019 | 0.071 | 0.188 |
| tcp-hit-r0 | dns-cand | r1 | 1498.4 | 0.024 | 0.138 | 0.255 |
| tcp-hit-r0 | dns-cand | r2 | 1499.4 | 0.064 | 0.188 | 0.364 |
| tcp-hit-r0 | dns-cand | r3 | 1499.6 | 0.021 | 0.105 | 0.197 |
| tcp-miss-r0 | aa-dns-base | r1 | 1498.4 | 0.112 | 0.212 | 0.401 |
| tcp-miss-r0 | aa-dns-base | r2 | 1499.9 | 0.108 | 0.324 | 0.705 |
| tcp-miss-r0 | aa-dns-base | r3 | 1499.4 | 0.111 | 0.315 | 0.599 |
| tcp-miss-r0 | dns-base | r1 | 1499.8 | 0.163 | 0.43 | 0.693 |
| tcp-miss-r0 | dns-base | r2 | 1499.7 | 0.112 | 0.343 | 0.559 |
| tcp-miss-r0 | dns-base | r3 | 1499.4 | 0.115 | 0.334 | 0.612 |
| tcp-miss-r0 | dns-cand | r1 | 1498.5 | 0.041 | 0.201 | 0.422 |
| tcp-miss-r0 | dns-cand | r2 | 1498.4 | 0.093 | 0.282 | 0.483 |
| tcp-miss-r0 | dns-cand | r3 | 1498.9 | 0.039 | 0.168 | 0.326 |
| udp-hit-r0 | aa-dns-base | r1 | 1499.6 | 0.037 | 0.144 | 0.275 |
| udp-hit-r0 | aa-dns-base | r2 | 1499.5 | 0.037 | 0.132 | 0.242 |
| udp-hit-r0 | aa-dns-base | r3 | 1498.8 | 0.036 | 0.144 | 0.277 |
| udp-hit-r0 | dns-base | r1 | 1499.4 | 0.039 | 0.156 | 0.296 |
| udp-hit-r0 | dns-base | r2 | 1499.0 | 0.038 | 0.141 | 0.259 |
| udp-hit-r0 | dns-base | r3 | 1498.5 | 0.039 | 0.131 | 0.236 |
| udp-hit-r0 | dns-cand | r1 | 1498.2 | 0.039 | 0.141 | 0.259 |
| udp-hit-r0 | dns-cand | r2 | 1499.4 | 0.039 | 0.133 | 0.248 |
| udp-hit-r0 | dns-cand | r3 | 1498.7 | 0.018 | 0.091 | 0.245 |
| udp-miss-r0 | aa-dns-base | r1 | 1500.0 | 0.257 | 0.438 | 0.732 |
| udp-miss-r0 | aa-dns-base | r2 | 1497.1 | 0.123 | 0.388 | 0.656 |
| udp-miss-r0 | aa-dns-base | r3 | 1497.5 | 0.101 | 0.174 | 0.401 |
| udp-miss-r0 | dns-base | r1 | 1498.7 | 0.196 | 0.406 | 0.665 |
| udp-miss-r0 | dns-base | r2 | 1499.1 | 0.115 | 0.377 | 0.656 |
| udp-miss-r0 | dns-base | r3 | 1498.6 | 0.101 | 0.162 | 0.449 |
| udp-miss-r0 | dns-cand | r1 | 1499.0 | 0.102 | 0.303 | 0.499 |
| udp-miss-r0 | dns-cand | r2 | 1497.0 | 0.045 | 0.21 | 0.404 |
| udp-miss-r0 | dns-cand | r3 | 1499.7 | 0.025 | 0.119 | 0.262 |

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
