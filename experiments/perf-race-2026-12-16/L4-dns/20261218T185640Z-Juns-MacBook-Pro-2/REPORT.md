# perf-race report

- run_id: 20261218T185640Z-Juns-MacBook-Pro-2  lane=L4 suite=dns
- command: perf-race.sh --lane L4 --suite dns --repo /Users/junguo/.layerfs/home/sandbox/host/workspaces/m3w5-integrate
- cand=unrecorded base=/Users/junguo/.layerfs/home/sandbox/host/workspaces/m3w4-integrate
- kernel=7.2.12-orbstack-00394-gbecdd6130068 clk_tck=100 nproc=10
- native fwmark required: 0x51820 (evidence: 108 fwmark-*.txt files)
- pprof capture: disabled (addr=127.0.0.1:6060; files=0)

## Gates

| gate | verdict | detail |
|---|---|---|
| G-AA[tcp-hit-r0] | INFO | {"floor_pct": 1.0} |
| L4-QPS[tcp-hit-r0] | INCONCLUSIVE | {"median_delta_pct": -0.04, "floor_pct": 1.0, "p95_regress_pct": 1.04} |
| G-AA[tcp-hit-r10] | INFO | {"floor_pct": 1.0} |
| L4-QPS[tcp-hit-r10] | INCONCLUSIVE | {"median_delta_pct": 0.02, "floor_pct": 1.0, "p95_regress_pct": -2.99} |
| G-AA[tcp-hit-r100] | INFO | {"floor_pct": 1.0} |
| L4-QPS[tcp-hit-r100] | INCONCLUSIVE | {"median_delta_pct": 0.13, "floor_pct": 1.0, "p95_regress_pct": -1.03} |
| G-AA[tcp-miss-r0] | INFO | {"floor_pct": 1.0} |
| L4-QPS[tcp-miss-r0] | FAIL | {"median_delta_pct": -2.71, "floor_pct": 1.0, "p95_regress_pct": 11.55} |
| G-AA[tcp-miss-r10] | INFO | {"floor_pct": 1.0} |
| L4-QPS[tcp-miss-r10] | INCONCLUSIVE | {"median_delta_pct": 0.01, "floor_pct": 1.0, "p95_regress_pct": 21.38} |
| G-AA[tcp-miss-r100] | INFO | {"floor_pct": 1.0} |
| L4-QPS[tcp-miss-r100] | INCONCLUSIVE | {"median_delta_pct": -0.1, "floor_pct": 1.0, "p95_regress_pct": 21.28} |
| G-AA[udp-hit-r0] | INFO | {"floor_pct": 1.0} |
| L4-QPS[udp-hit-r0] | INCONCLUSIVE | {"median_delta_pct": -0.02, "floor_pct": 1.0, "p95_regress_pct": -0.9} |
| G-AA[udp-hit-r10] | INFO | {"floor_pct": 1.0} |
| L4-QPS[udp-hit-r10] | INCONCLUSIVE | {"median_delta_pct": 0.05, "floor_pct": 1.0, "p95_regress_pct": null} |
| G-AA[udp-hit-r100] | INFO | {"floor_pct": 1.0} |
| L4-QPS[udp-hit-r100] | INCONCLUSIVE | {"median_delta_pct": -0.01, "floor_pct": 1.0, "p95_regress_pct": 1.82} |
| G-AA[udp-miss-r0] | INFO | {"floor_pct": 1.0} |
| L4-QPS[udp-miss-r0] | INCONCLUSIVE | {"median_delta_pct": null, "floor_pct": 1.0, "p95_regress_pct": 10.15} |
| G-AA[udp-miss-r10] | INFO | {"floor_pct": 1.0} |
| L4-QPS[udp-miss-r10] | INCONCLUSIVE | {"median_delta_pct": -0.09, "floor_pct": 1.0, "p95_regress_pct": -9.98} |
| G-AA[udp-miss-r100] | INFO | {"floor_pct": 1.0} |
| L4-QPS[udp-miss-r100] | INCONCLUSIVE | {"median_delta_pct": 0.01, "floor_pct": 1.0, "p95_regress_pct": -10.3} |

**overall: FAIL**


## Same-round cells (median MiB/s; per-round in summary.json)

| cell | leg | rounds | med | min | max | cpu_s/GiB |
|---|---|---|---|---|---|---|

## DNS cells

| cell | leg | round | qps | p50 | p95 | p99 |
|---|---|---|---|---|---|---|
| tcp-hit-r0 | aa-dns-base | r1 | 1497.8 | 0.138 | 0.203 | 0.29 |
| tcp-hit-r0 | aa-dns-base | r2 | 1500.0 | 0.139 | 0.193 | 0.259 |
| tcp-hit-r0 | aa-dns-base | r3 | 1499.8 | 0.138 | 0.207 | 0.304 |
| tcp-hit-r0 | dns-base | r1 | 1499.4 | 0.136 | 0.198 | 0.266 |
| tcp-hit-r0 | dns-base | r2 | 1500.0 | 0.135 | 0.193 | 0.264 |
| tcp-hit-r0 | dns-base | r3 | 1500.0 | 0.141 | 0.2 | 0.288 |
| tcp-hit-r0 | dns-cand | r1 | 1500.0 | 0.136 | 0.198 | 0.27 |
| tcp-hit-r0 | dns-cand | r2 | 1497.5 | 0.136 | 0.195 | 0.269 |
| tcp-hit-r0 | dns-cand | r3 | 1499.4 | 0.132 | 0.203 | 0.31 |
| tcp-hit-r10 | aa-dns-base | r1 | 1498.3 | 0.133 | 0.199 | 0.297 |
| tcp-hit-r10 | aa-dns-base | r2 | 1499.8 | 0.136 | 0.228 | 0.381 |
| tcp-hit-r10 | aa-dns-base | r3 | 1498.9 | 0.136 | 0.202 | 0.298 |
| tcp-hit-r10 | dns-base | r1 | 1500.0 | 0.135 | 0.201 | 0.323 |
| tcp-hit-r10 | dns-base | r2 | 1498.4 | 0.139 | 0.202 | 0.276 |
| tcp-hit-r10 | dns-base | r3 | 1499.7 | 0.139 | 0.201 | 0.279 |
| tcp-hit-r10 | dns-cand | r1 | 1499.4 | 0.134 | 0.195 | 0.282 |
| tcp-hit-r10 | dns-cand | r2 | 1499.9 | 0.135 | 0.195 | 0.264 |
| tcp-hit-r10 | dns-cand | r3 | 1500.0 | 0.137 | 0.198 | 0.292 |
| tcp-hit-r100 | aa-dns-base | r1 | 1499.9 | 0.137 | 0.195 | 0.267 |
| tcp-hit-r100 | aa-dns-base | r2 | 1499.3 | 0.136 | 0.2 | 0.284 |
| tcp-hit-r100 | aa-dns-base | r3 | 1498.9 | 0.133 | 0.195 | 0.281 |
| tcp-hit-r100 | dns-base | r1 | 1499.8 | 0.136 | 0.195 | 0.263 |
| tcp-hit-r100 | dns-base | r2 | 1497.7 | 0.138 | 0.201 | 0.283 |
| tcp-hit-r100 | dns-base | r3 | 1497.1 | 0.137 | 0.195 | 0.269 |
| tcp-hit-r100 | dns-cand | r1 | 1498.9 | 0.135 | 0.2 | 0.281 |
| tcp-hit-r100 | dns-cand | r2 | 1500.0 | 0.136 | 0.195 | 0.261 |
| tcp-hit-r100 | dns-cand | r3 | 1499.1 | 0.134 | 0.193 | 0.263 |
| tcp-miss-r0 | aa-dns-base | r1 | 1499.8 | 0.539 | 0.618 | 0.788 |
| tcp-miss-r0 | aa-dns-base | r2 | 1500.0 | 0.573 | 0.63 | 0.871 |
| tcp-miss-r0 | aa-dns-base | r3 | 1494.2 | 0.594 | 0.69 | 0.979 |
| tcp-miss-r0 | dns-base | r1 | 1496.7 | 0.227 | 0.347 | 0.543 |
| tcp-miss-r0 | dns-base | r2 | 1498.5 | 0.234 | 0.618 | 0.731 |
| tcp-miss-r0 | dns-base | r3 | 1499.9 | 0.625 | 0.684 | 0.858 |
| tcp-miss-r0 | dns-cand | r1 | 1499.8 | 0.247 | 0.317 | 0.463 |
| tcp-miss-r0 | dns-cand | r2 | 1457.9 | 0.654 | 0.714 | 0.963 |
| tcp-miss-r0 | dns-cand | r3 | 1382.6 | 0.703 | 0.763 | 0.919 |
| tcp-miss-r10 | aa-dns-base | r1 | 1497.5 | 0.346 | 0.424 | 0.497 |
| tcp-miss-r10 | aa-dns-base | r2 | 1498.9 | 0.343 | 0.419 | 0.478 |
| tcp-miss-r10 | aa-dns-base | r3 | 1499.8 | 0.339 | 0.415 | 0.471 |
| tcp-miss-r10 | dns-base | r1 | 1497.9 | 0.344 | 0.421 | 0.482 |
| tcp-miss-r10 | dns-base | r2 | 1497.1 | 0.343 | 0.421 | 0.478 |
| tcp-miss-r10 | dns-base | r3 | 1500.0 | 0.343 | 0.422 | 0.499 |
| tcp-miss-r10 | dns-cand | r1 | 1498.1 | 0.44 | 0.515 | 0.555 |
| tcp-miss-r10 | dns-cand | r2 | 1500.0 | 0.434 | 0.511 | 0.565 |
| tcp-miss-r10 | dns-cand | r3 | 1499.2 | 0.433 | 0.511 | 0.558 |
| tcp-miss-r100 | aa-dns-base | r1 | 1499.8 | 0.347 | 0.423 | 0.488 |
| tcp-miss-r100 | aa-dns-base | r2 | 1499.7 | 0.346 | 0.424 | 0.483 |
| tcp-miss-r100 | aa-dns-base | r3 | 1499.7 | 0.34 | 0.415 | 0.47 |
| tcp-miss-r100 | dns-base | r1 | 1500.0 | 0.344 | 0.423 | 0.475 |
| tcp-miss-r100 | dns-base | r2 | 1498.0 | 0.341 | 0.42 | 0.474 |
| tcp-miss-r100 | dns-base | r3 | 1500.0 | 0.347 | 0.425 | 0.493 |
| tcp-miss-r100 | dns-cand | r1 | 1496.7 | 0.434 | 0.513 | 0.56 |
| tcp-miss-r100 | dns-cand | r2 | 1499.7 | 0.44 | 0.52 | 0.579 |
| tcp-miss-r100 | dns-cand | r3 | 1498.5 | 0.437 | 0.515 | 0.558 |
| udp-hit-r0 | aa-dns-base | r1 | 1499.7 | 0.054 | 0.114 | 0.216 |
| udp-hit-r0 | aa-dns-base | r2 | 1499.8 | 0.054 | 0.112 | 0.175 |
| udp-hit-r0 | aa-dns-base | r3 | 1499.7 | 0.054 | 0.113 | 0.193 |
| udp-hit-r0 | dns-base | r1 | 1500.0 | 0.055 | 0.119 | 0.233 |
| udp-hit-r0 | dns-base | r2 | 1499.6 | 0.054 | 0.111 | 0.18 |
| udp-hit-r0 | dns-base | r3 | 1497.7 | 0.053 | 0.109 | 0.202 |
| udp-hit-r0 | dns-cand | r1 | 1499.1 | 0.054 | 0.111 | 0.183 |
| udp-hit-r0 | dns-cand | r2 | 1499.3 | 0.054 | 0.11 | 0.196 |
| udp-hit-r0 | dns-cand | r3 | 1499.9 | 0.053 | 0.11 | 0.189 |
| udp-hit-r10 | aa-dns-base | r1 | 1499.8 | 0.054 | 0.111 | 0.18 |
| udp-hit-r10 | aa-dns-base | r2 | 1499.9 | 0.053 | 0.115 | 0.232 |
| udp-hit-r10 | aa-dns-base | r3 | 1498.5 | 0.053 | 0.109 | 0.175 |
| udp-hit-r10 | dns-base | r1 | 1499.0 | 0.053 | 0.113 | 0.221 |
| udp-hit-r10 | dns-base | r2 | 1497.9 | 0.053 | 0.11 | 0.203 |
| udp-hit-r10 | dns-base | r3 | 1499.8 | 0.053 | 0.11 | 0.201 |
| udp-hit-r10 | dns-cand | r1 | 1499.8 | 0.053 | 0.109 | 0.184 |
| udp-hit-r10 | dns-cand | r2 | 1499.6 | 0.053 | 0.11 | 0.195 |
| udp-hit-r10 | dns-cand | r3 | 1499.9 | 0.054 | 0.111 | 0.191 |
| udp-hit-r100 | aa-dns-base | r1 | 1499.4 | 0.053 | 0.108 | 0.179 |
| udp-hit-r100 | aa-dns-base | r2 | 1499.5 | 0.053 | 0.109 | 0.191 |
| udp-hit-r100 | aa-dns-base | r3 | 1499.6 | 0.053 | 0.11 | 0.176 |
| udp-hit-r100 | dns-base | r1 | 1499.6 | 0.053 | 0.11 | 0.196 |
| udp-hit-r100 | dns-base | r2 | 1497.3 | 0.053 | 0.113 | 0.2 |
| udp-hit-r100 | dns-base | r3 | 1499.1 | 0.053 | 0.113 | 0.197 |
| udp-hit-r100 | dns-cand | r1 | 1499.4 | 0.053 | 0.112 | 0.201 |
| udp-hit-r100 | dns-cand | r2 | 1499.5 | 0.053 | 0.108 | 0.171 |
| udp-hit-r100 | dns-cand | r3 | 1498.9 | 0.053 | 0.119 | 0.249 |
| udp-miss-r0 | aa-dns-base | r1 | 1498.8 | 0.199 | 0.342 | 0.491 |
| udp-miss-r0 | aa-dns-base | r2 | 1499.6 | 0.199 | 0.342 | 0.575 |
| udp-miss-r0 | aa-dns-base | r3 | 1499.3 | 0.195 | 0.336 | 0.53 |
| udp-miss-r0 | dns-base | r1 | 1498.3 | 0.202 | 0.339 | 0.515 |
| udp-miss-r0 | dns-base | r2 | 1500.0 | 0.199 | 0.335 | 0.479 |
| udp-miss-r0 | dns-base | r3 | 1500.0 | 0.2 | 0.341 | 0.509 |
| udp-miss-r0 | dns-cand | r1 | 1499.3 | 0.265 | 0.393 | 0.551 |
| udp-miss-r0 | dns-cand | r2 | 1500.0 | 0.264 | 0.369 | 0.615 |
| udp-miss-r0 | dns-cand | r3 | 1499.9 | 0.256 | 0.361 | 0.522 |
| udp-miss-r10 | aa-dns-base | r1 | 1499.5 | 0.293 | 0.443 | 0.633 |
| udp-miss-r10 | aa-dns-base | r2 | 1499.9 | 0.296 | 0.436 | 0.608 |
| udp-miss-r10 | aa-dns-base | r3 | 1497.3 | 0.291 | 0.435 | 0.592 |
| udp-miss-r10 | dns-base | r1 | 1499.9 | 0.29 | 0.428 | 0.594 |
| udp-miss-r10 | dns-base | r2 | 1499.9 | 0.292 | 0.441 | 0.694 |
| udp-miss-r10 | dns-base | r3 | 1500.0 | 0.299 | 0.442 | 0.62 |
| udp-miss-r10 | dns-cand | r1 | 1498.5 | 0.297 | 0.388 | 0.503 |
| udp-miss-r10 | dns-cand | r2 | 1499.0 | 0.307 | 0.397 | 0.49 |
| udp-miss-r10 | dns-cand | r3 | 1498.5 | 0.304 | 0.393 | 0.487 |
| udp-miss-r100 | aa-dns-base | r1 | 1499.5 | 0.302 | 0.44 | 0.602 |
| udp-miss-r100 | aa-dns-base | r2 | 1499.6 | 0.292 | 0.438 | 0.606 |
| udp-miss-r100 | aa-dns-base | r3 | 1499.8 | 0.291 | 0.439 | 0.621 |
| udp-miss-r100 | dns-base | r1 | 1499.2 | 0.29 | 0.427 | 0.604 |
| udp-miss-r100 | dns-base | r2 | 1499.9 | 0.28 | 0.434 | 0.628 |
| udp-miss-r100 | dns-base | r3 | 1499.9 | 0.288 | 0.427 | 0.613 |
| udp-miss-r100 | dns-cand | r1 | 1500.0 | 0.299 | 0.383 | 0.482 |
| udp-miss-r100 | dns-cand | r2 | 1499.2 | 0.306 | 0.387 | 0.483 |
| udp-miss-r100 | dns-cand | r3 | 1500.0 | 0.311 | 0.394 | 0.489 |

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
