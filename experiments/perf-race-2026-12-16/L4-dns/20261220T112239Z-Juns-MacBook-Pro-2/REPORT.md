# perf-race report

- run_id: 20261220T112239Z-Juns-MacBook-Pro-2  lane=L4 suite=dns
- command: perf-race.sh --lane L4 --suite dns --repo /Users/junguo/.layerfs/home/sandbox/host/workspaces/m5-t7-cacheoff
- cand=unrecorded base=/tmp/jun/m5-t1-grid/base-pre-m4
- kernel=7.2.12-orbstack-00394-gbecdd6130068 clk_tck=100 nproc=10
- native fwmark required: 0x51820 (evidence: 36 fwmark-*.txt files)
- pprof capture: disabled (addr=127.0.0.1:6060; files=0)

## Gates

| gate | verdict | detail |
|---|---|---|
| G-AA[tcp-hit-r0] | INFO | {"floor_pct": 1.0, "aa_mode": "offered-load"} |
| L4-QPS[tcp-hit-r0] | CAPPED | {"median_delta_pct": 0.07, "floor_pct": 1.0, "p95_regress_pct": 64.06, "offered_qps": {"dns-base": 1500.0, "dns-cand": 1500.0}, "capped": true, "aa_mode": "offe |
| L4-LATENCY[tcp-hit-r0] | CAPPED | {"p50_regress_pct": 80.88, "p95_regress_pct": 64.06, "offered_qps": {"dns-base": 1500.0, "dns-cand": 1500.0}, "capped": true, "aa_mode": "offered-load", "note": |
| G-AA[tcp-miss-r0] | INFO | {"floor_pct": 1.0, "aa_mode": "offered-load"} |
| L4-QPS[tcp-miss-r0] | CAPPED | {"median_delta_pct": -0.09, "floor_pct": 1.0, "p95_regress_pct": -26.35, "offered_qps": {"dns-base": 1500.0, "dns-cand": 1500.0}, "capped": true, "aa_mode": "of |
| L4-LATENCY[tcp-miss-r0] | PASS | {"p50_regress_pct": -43.18, "p95_regress_pct": -26.35, "offered_qps": {"dns-base": 1500.0, "dns-cand": 1500.0}, "capped": true, "aa_mode": "offered-load"} |
| G-AA[udp-hit-r0] | INFO | {"floor_pct": 1.0, "aa_mode": "offered-load"} |
| L4-QPS[udp-hit-r0] | CAPPED | {"median_delta_pct": -0.01, "floor_pct": 1.0, "p95_regress_pct": 110.46, "offered_qps": {"dns-base": 1500.0, "dns-cand": 1500.0}, "capped": true, "aa_mode": "of |
| L4-LATENCY[udp-hit-r0] | CAPPED | {"p50_regress_pct": 165.79, "p95_regress_pct": 110.46, "offered_qps": {"dns-base": 1500.0, "dns-cand": 1500.0}, "capped": true, "aa_mode": "offered-load", "note |
| G-AA[udp-miss-r0] | INFO | {"floor_pct": 1.0, "aa_mode": "offered-load"} |
| L4-QPS[udp-miss-r0] | CAPPED | {"median_delta_pct": 0.13, "floor_pct": 1.0, "p95_regress_pct": -27.54, "offered_qps": {"dns-base": 1500.0, "dns-cand": 1500.0}, "capped": true, "aa_mode": "off |
| L4-LATENCY[udp-miss-r0] | PASS | {"p50_regress_pct": -55.73, "p95_regress_pct": -27.54, "offered_qps": {"dns-base": 1500.0, "dns-cand": 1500.0}, "capped": true, "aa_mode": "offered-load"} |

**overall: INCONCLUSIVE**


## Same-round cells (median MiB/s; per-round in summary.json)

| cell | leg | rounds | med | min | max | cpu_s/GiB |
|---|---|---|---|---|---|---|

## DNS cells

| cell | leg | round | qps | p50 | p95 | p99 |
|---|---|---|---|---|---|---|
| tcp-hit-r0 | aa-dns-base | r1 | 1498.8 | 0.067 | 0.187 | 0.371 |
| tcp-hit-r0 | aa-dns-base | r2 | 1497.6 | 0.067 | 0.19 | 0.366 |
| tcp-hit-r0 | aa-dns-base | r3 | 1499.5 | 0.068 | 0.181 | 0.33 |
| tcp-hit-r0 | dns-base | r1 | 1497.7 | 0.068 | 0.192 | 0.36 |
| tcp-hit-r0 | dns-base | r2 | 1499.1 | 0.071 | 0.193 | 0.402 |
| tcp-hit-r0 | dns-base | r3 | 1498.7 | 0.041 | 0.16 | 0.264 |
| tcp-hit-r0 | dns-cand | r1 | 1499.9 | 0.123 | 0.315 | 0.547 |
| tcp-hit-r0 | dns-cand | r2 | 1498.9 | 0.127 | 0.315 | 0.492 |
| tcp-hit-r0 | dns-cand | r3 | 1499.7 | 0.128 | 0.317 | 0.537 |
| tcp-miss-r0 | aa-dns-base | r1 | 1499.1 | 0.136 | 0.385 | 0.599 |
| tcp-miss-r0 | aa-dns-base | r2 | 1499.7 | 0.201 | 0.425 | 0.686 |
| tcp-miss-r0 | aa-dns-base | r3 | 1497.9 | 0.24 | 0.418 | 0.654 |
| tcp-miss-r0 | dns-base | r1 | 1499.6 | 0.244 | 0.425 | 0.662 |
| tcp-miss-r0 | dns-base | r2 | 1499.8 | 0.22 | 0.428 | 0.679 |
| tcp-miss-r0 | dns-base | r3 | 1498.2 | 0.209 | 0.424 | 0.685 |
| tcp-miss-r0 | dns-cand | r1 | 1497.4 | 0.123 | 0.313 | 0.529 |
| tcp-miss-r0 | dns-cand | r2 | 1498.4 | 0.125 | 0.317 | 0.552 |
| tcp-miss-r0 | dns-cand | r3 | 1498.7 | 0.126 | 0.31 | 0.509 |
| udp-hit-r0 | aa-dns-base | r1 | 1499.5 | 0.04 | 0.157 | 0.294 |
| udp-hit-r0 | aa-dns-base | r2 | 1500.0 | 0.021 | 0.105 | 0.231 |
| udp-hit-r0 | aa-dns-base | r3 | 1499.9 | 0.028 | 0.144 | 0.277 |
| udp-hit-r0 | dns-base | r1 | 1500.0 | 0.038 | 0.153 | 0.301 |
| udp-hit-r0 | dns-base | r2 | 1497.4 | 0.03 | 0.13 | 0.236 |
| udp-hit-r0 | dns-base | r3 | 1497.5 | 0.033 | 0.167 | 0.355 |
| udp-hit-r0 | dns-cand | r1 | 1499.9 | 0.101 | 0.322 | 0.606 |
| udp-hit-r0 | dns-cand | r2 | 1497.1 | 0.101 | 0.299 | 0.503 |
| udp-hit-r0 | dns-cand | r3 | 1498.1 | 0.063 | 0.261 | 0.5 |
| udp-miss-r0 | aa-dns-base | r1 | 1498.8 | 0.11 | 0.367 | 0.651 |
| udp-miss-r0 | aa-dns-base | r2 | 1500.0 | 0.124 | 0.382 | 0.618 |
| udp-miss-r0 | aa-dns-base | r3 | 1498.6 | 0.119 | 0.372 | 0.635 |
| udp-miss-r0 | dns-base | r1 | 1497.0 | 0.253 | 0.472 | 0.819 |
| udp-miss-r0 | dns-base | r2 | 1497.8 | 0.115 | 0.365 | 0.695 |
| udp-miss-r0 | dns-base | r3 | 1499.8 | 0.123 | 0.388 | 0.672 |
| udp-miss-r0 | dns-cand | r1 | 1499.6 | 0.112 | 0.342 | 0.586 |
| udp-miss-r0 | dns-cand | r2 | 1499.7 | 0.024 | 0.083 | 0.199 |
| udp-miss-r0 | dns-cand | r3 | 1499.7 | 0.093 | 0.301 | 0.528 |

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
