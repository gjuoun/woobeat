# perf-race report

- run_id: 20261220T062425Z-Juns-MacBook-Pro-2  lane=L4 suite=dns
- command: perf-race.sh --lane L4 --suite dns --repo /Users/junguo/.layerfs/home/sandbox/host/workspaces/m5-t6-tcpmiss
- cand=unrecorded base=/tmp/jun/m5-t1-grid/base-pre-m4
- kernel=7.2.12-orbstack-00394-gbecdd6130068 clk_tck=100 nproc=10
- native fwmark required: 0x51820 (evidence: 54 fwmark-*.txt files)
- pprof capture: disabled (addr=127.0.0.1:6060; files=0)

## Gates

| gate | verdict | detail |
|---|---|---|
| G-AA[tcp-hit-r0] | INFO | {"floor_pct": 1.0, "aa_mode": "offered-load"} |
| L4-QPS[tcp-hit-r0] | CAPPED | {"median_delta_pct": 0.01, "floor_pct": 1.0, "p95_regress_pct": 0.0, "offered_qps": {"dns-base": 1500.0, "dns-cand": 1500.0}, "capped": true, "aa_mode": "offere |
| L4-LATENCY[tcp-hit-r0] | CAPPED | {"p50_regress_pct": 0.0, "p95_regress_pct": 0.0, "offered_qps": {"dns-base": 1500.0, "dns-cand": 1500.0}, "capped": true, "aa_mode": "offered-load", "note": "IN |
| G-AA[tcp-hit-r10] | INFO | {"floor_pct": 1.0, "aa_mode": "offered-load"} |
| L4-QPS[tcp-hit-r10] | CAPPED | {"median_delta_pct": 0.14, "floor_pct": 1.0, "p95_regress_pct": -1.7, "offered_qps": {"dns-base": 1500.0, "dns-cand": 1500.0}, "capped": true, "aa_mode": "offer |
| L4-LATENCY[tcp-hit-r10] | CAPPED | {"p50_regress_pct": 1.75, "p95_regress_pct": -1.7, "offered_qps": {"dns-base": 1500.0, "dns-cand": 1500.0}, "capped": true, "aa_mode": "offered-load", "note": " |
| G-AA[tcp-hit-r100] | INFO | {"floor_pct": 1.0, "aa_mode": "offered-load"} |
| L4-QPS[tcp-hit-r100] | CAPPED | {"median_delta_pct": -0.09, "floor_pct": 1.0, "p95_regress_pct": 1.73, "offered_qps": {"dns-base": 1500.0, "dns-cand": 1500.0}, "capped": true, "aa_mode": "offe |
| L4-LATENCY[tcp-hit-r100] | CAPPED | {"p50_regress_pct": 0.0, "p95_regress_pct": 1.73, "offered_qps": {"dns-base": 1500.0, "dns-cand": 1500.0}, "capped": true, "aa_mode": "offered-load", "note": "I |
| G-AA[tcp-miss-r0] | INFO | {"floor_pct": 1.0, "aa_mode": "offered-load"} |
| L4-QPS[tcp-miss-r0] | CAPPED | {"median_delta_pct": -0.09, "floor_pct": 1.0, "p95_regress_pct": -19.38, "offered_qps": {"dns-base": 1500.0, "dns-cand": 1500.0}, "capped": true, "aa_mode": "of |
| L4-LATENCY[tcp-miss-r0] | PASS | {"p50_regress_pct": -48.84, "p95_regress_pct": -19.38, "offered_qps": {"dns-base": 1500.0, "dns-cand": 1500.0}, "capped": true, "aa_mode": "offered-load"} |
| G-AA[tcp-miss-r10] | INFO | {"floor_pct": 1.0, "aa_mode": "offered-load"} |
| L4-QPS[tcp-miss-r10] | CAPPED | {"median_delta_pct": 0.01, "floor_pct": 1.0, "p95_regress_pct": 0.26, "offered_qps": {"dns-base": 1500.0, "dns-cand": 1500.0}, "capped": true, "aa_mode": "offer |
| L4-LATENCY[tcp-miss-r10] | PASS | {"p50_regress_pct": -15.66, "p95_regress_pct": 0.26, "offered_qps": {"dns-base": 1500.0, "dns-cand": 1500.0}, "capped": true, "aa_mode": "offered-load"} |
| G-AA[tcp-miss-r100] | INFO | {"floor_pct": 3.28, "aa_mode": "offered-load"} |
| L4-QPS[tcp-miss-r100] | INCONCLUSIVE | {"median_delta_pct": 4.98, "floor_pct": 3.28, "p95_regress_pct": -5.67, "offered_qps": {"dns-base": 1500.0, "dns-cand": 1500.0}, "capped": false, "aa_mode": "of |
| L4-LATENCY[tcp-miss-r100] | PASS | {"p50_regress_pct": -27.85, "p95_regress_pct": -5.67, "offered_qps": {"dns-base": 1500.0, "dns-cand": 1500.0}, "capped": false, "aa_mode": "offered-load"} |

**overall: INCONCLUSIVE**


## Same-round cells (median MiB/s; per-round in summary.json)

| cell | leg | rounds | med | min | max | cpu_s/GiB |
|---|---|---|---|---|---|---|

## DNS cells

| cell | leg | round | qps | p50 | p95 | p99 |
|---|---|---|---|---|---|---|
| tcp-hit-r0 | aa-dns-base | r1 | 1497.8 | 0.059 | 0.173 | 0.3 |
| tcp-hit-r0 | aa-dns-base | r2 | 1498.3 | 0.06 | 0.18 | 0.309 |
| tcp-hit-r0 | aa-dns-base | r3 | 1500.0 | 0.06 | 0.177 | 0.305 |
| tcp-hit-r0 | dns-base | r1 | 1499.7 | 0.059 | 0.174 | 0.29 |
| tcp-hit-r0 | dns-base | r2 | 1499.6 | 0.057 | 0.172 | 0.285 |
| tcp-hit-r0 | dns-base | r3 | 1499.3 | 0.06 | 0.174 | 0.287 |
| tcp-hit-r0 | dns-cand | r1 | 1499.8 | 0.059 | 0.174 | 0.295 |
| tcp-hit-r0 | dns-cand | r2 | 1499.9 | 0.059 | 0.171 | 0.298 |
| tcp-hit-r0 | dns-cand | r3 | 1498.2 | 0.058 | 0.175 | 0.293 |
| tcp-hit-r10 | aa-dns-base | r1 | 1500.0 | 0.056 | 0.171 | 0.282 |
| tcp-hit-r10 | aa-dns-base | r2 | 1498.2 | 0.058 | 0.167 | 0.288 |
| tcp-hit-r10 | aa-dns-base | r3 | 1499.2 | 0.058 | 0.176 | 0.299 |
| tcp-hit-r10 | dns-base | r1 | 1497.7 | 0.058 | 0.178 | 0.301 |
| tcp-hit-r10 | dns-base | r2 | 1498.4 | 0.057 | 0.174 | 0.304 |
| tcp-hit-r10 | dns-base | r3 | 1497.3 | 0.059 | 0.176 | 0.311 |
| tcp-hit-r10 | dns-cand | r1 | 1499.8 | 0.059 | 0.174 | 0.291 |
| tcp-hit-r10 | dns-cand | r2 | 1496.6 | 0.058 | 0.172 | 0.275 |
| tcp-hit-r10 | dns-cand | r3 | 1500.0 | 0.061 | 0.173 | 0.286 |
| tcp-hit-r100 | aa-dns-base | r1 | 1499.7 | 0.059 | 0.179 | 0.29 |
| tcp-hit-r100 | aa-dns-base | r2 | 1498.8 | 0.06 | 0.17 | 0.288 |
| tcp-hit-r100 | aa-dns-base | r3 | 1496.9 | 0.057 | 0.175 | 0.3 |
| tcp-hit-r100 | dns-base | r1 | 1499.8 | 0.055 | 0.173 | 0.289 |
| tcp-hit-r100 | dns-base | r2 | 1499.0 | 0.059 | 0.173 | 0.28 |
| tcp-hit-r100 | dns-base | r3 | 1499.3 | 0.059 | 0.168 | 0.279 |
| tcp-hit-r100 | dns-cand | r1 | 1498.4 | 0.06 | 0.177 | 0.3 |
| tcp-hit-r100 | dns-cand | r2 | 1499.2 | 0.055 | 0.176 | 0.295 |
| tcp-hit-r100 | dns-cand | r3 | 1497.4 | 0.059 | 0.17 | 0.279 |
| tcp-miss-r0 | aa-dns-base | r1 | 1499.5 | 0.216 | 0.387 | 0.648 |
| tcp-miss-r0 | aa-dns-base | r2 | 1499.9 | 0.228 | 0.393 | 0.652 |
| tcp-miss-r0 | aa-dns-base | r3 | 1499.8 | 0.214 | 0.396 | 0.727 |
| tcp-miss-r0 | dns-base | r1 | 1499.0 | 0.215 | 0.403 | 0.704 |
| tcp-miss-r0 | dns-base | r2 | 1499.9 | 0.222 | 0.387 | 0.677 |
| tcp-miss-r0 | dns-base | r3 | 1500.0 | 0.213 | 0.393 | 0.758 |
| tcp-miss-r0 | dns-cand | r1 | 1498.6 | 0.11 | 0.311 | 0.601 |
| tcp-miss-r0 | dns-cand | r2 | 1498.6 | 0.117 | 0.312 | 0.502 |
| tcp-miss-r0 | dns-cand | r3 | 1497.7 | 0.102 | 0.318 | 0.767 |
| tcp-miss-r10 | aa-dns-base | r1 | 1499.6 | 0.215 | 0.457 | 1.498 |
| tcp-miss-r10 | aa-dns-base | r2 | 1499.6 | 0.25 | 0.363 | 1.485 |
| tcp-miss-r10 | aa-dns-base | r3 | 1499.2 | 0.242 | 0.364 | 1.43 |
| tcp-miss-r10 | dns-base | r1 | 1499.8 | 0.241 | 0.421 | 1.443 |
| tcp-miss-r10 | dns-base | r2 | 1497.7 | 0.249 | 0.379 | 1.373 |
| tcp-miss-r10 | dns-base | r3 | 1499.7 | 0.253 | 0.456 | 1.527 |
| tcp-miss-r10 | dns-cand | r1 | 1499.9 | 0.194 | 0.423 | 1.852 |
| tcp-miss-r10 | dns-cand | r2 | 1500.0 | 0.21 | 0.38 | 1.732 |
| tcp-miss-r10 | dns-cand | r3 | 1499.4 | 0.215 | 0.383 | 1.817 |
| tcp-miss-r100 | aa-dns-base | r1 | 1240.9 | 0.263 | 2.057 | 9.343 |
| tcp-miss-r100 | aa-dns-base | r2 | 1205.5 | 0.26 | 2.172 | 9.573 |
| tcp-miss-r100 | aa-dns-base | r3 | 1243.7 | 0.251 | 1.713 | 11.28 |
| tcp-miss-r100 | dns-base | r1 | 1201.5 | 0.23 | 2.83 | 11.177 |
| tcp-miss-r100 | dns-base | r2 | 1327.1 | 0.251 | 1.691 | 9.28 |
| tcp-miss-r100 | dns-base | r3 | 1245.9 | 0.237 | 2.063 | 10.532 |
| tcp-miss-r100 | dns-cand | r1 | 1324.7 | 0.168 | 2.054 | 10.515 |
| tcp-miss-r100 | dns-cand | r2 | 1352.0 | 0.168 | 1.943 | 10.713 |
| tcp-miss-r100 | dns-cand | r3 | 1307.9 | 0.171 | 1.946 | 11.699 |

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
