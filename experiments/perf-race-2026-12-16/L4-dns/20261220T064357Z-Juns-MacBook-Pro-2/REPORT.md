# perf-race report

- run_id: 20261220T064357Z-Juns-MacBook-Pro-2  lane=L4 suite=dns
- command: perf-race.sh --lane L4 --suite dns --repo /Users/junguo/.layerfs/home/sandbox/host/workspaces/m5-t6-tcpmiss
- cand=unrecorded base=/tmp/jun/m5-t1-grid/base-pre-m4
- kernel=7.2.12-orbstack-00394-gbecdd6130068 clk_tck=100 nproc=10
- native fwmark required: 0x51820 (evidence: 54 fwmark-*.txt files)
- pprof capture: disabled (addr=127.0.0.1:6060; files=0)

## Gates

| gate | verdict | detail |
|---|---|---|
| G-AA[tcp-hit-r0] | INFO | {"floor_pct": 1.0, "aa_mode": "offered-load"} |
| L4-QPS[tcp-hit-r0] | CAPPED | {"median_delta_pct": 0.06, "floor_pct": 1.0, "p95_regress_pct": -4.66, "offered_qps": {"dns-base": 1500.0, "dns-cand": 1500.0}, "capped": true, "aa_mode": "offe |
| L4-LATENCY[tcp-hit-r0] | CAPPED | {"p50_regress_pct": -1.89, "p95_regress_pct": -4.66, "offered_qps": {"dns-base": 1500.0, "dns-cand": 1500.0}, "capped": true, "aa_mode": "offered-load", "note": |
| G-AA[tcp-hit-r10] | INFO | {"floor_pct": 1.0, "aa_mode": "offered-load"} |
| L4-QPS[tcp-hit-r10] | CAPPED | {"median_delta_pct": 0.03, "floor_pct": 1.0, "p95_regress_pct": 2.27, "offered_qps": {"dns-base": 1500.0, "dns-cand": 1500.0}, "capped": true, "aa_mode": "offer |
| L4-LATENCY[tcp-hit-r10] | CAPPED | {"p50_regress_pct": 9.09, "p95_regress_pct": 2.27, "offered_qps": {"dns-base": 1500.0, "dns-cand": 1500.0}, "capped": true, "aa_mode": "offered-load", "note": " |
| G-AA[tcp-hit-r100] | INFO | {"floor_pct": 1.0, "aa_mode": "offered-load"} |
| L4-QPS[tcp-hit-r100] | CAPPED | {"median_delta_pct": -0.06, "floor_pct": 1.0, "p95_regress_pct": -0.55, "offered_qps": {"dns-base": 1500.0, "dns-cand": 1500.0}, "capped": true, "aa_mode": "off |
| L4-LATENCY[tcp-hit-r100] | CAPPED | {"p50_regress_pct": 3.45, "p95_regress_pct": -0.55, "offered_qps": {"dns-base": 1500.0, "dns-cand": 1500.0}, "capped": true, "aa_mode": "offered-load", "note":  |
| G-AA[tcp-miss-r0] | INFO | {"floor_pct": 1.0, "aa_mode": "offered-load"} |
| L4-QPS[tcp-miss-r0] | CAPPED | {"median_delta_pct": 0.14, "floor_pct": 1.0, "p95_regress_pct": 15.94, "offered_qps": {"dns-base": 1500.0, "dns-cand": 1500.0}, "capped": true, "aa_mode": "offe |
| L4-LATENCY[tcp-miss-r0] | FAIL | {"p50_regress_pct": -25.32, "p95_regress_pct": 15.94, "offered_qps": {"dns-base": 1500.0, "dns-cand": 1500.0}, "capped": true, "aa_mode": "offered-load"} |
| G-AA[tcp-miss-r10] | INFO | {"floor_pct": 1.0, "aa_mode": "offered-load"} |
| L4-QPS[tcp-miss-r10] | CAPPED | {"median_delta_pct": 0.08, "floor_pct": 1.0, "p95_regress_pct": -13.99, "offered_qps": {"dns-base": 1500.0, "dns-cand": 1500.0}, "capped": true, "aa_mode": "off |
| L4-LATENCY[tcp-miss-r10] | PASS | {"p50_regress_pct": -12.47, "p95_regress_pct": -13.99, "offered_qps": {"dns-base": 1500.0, "dns-cand": 1500.0}, "capped": true, "aa_mode": "offered-load"} |
| G-AA[tcp-miss-r100] | INFO | {"floor_pct": 5.06, "aa_mode": "offered-load"} |
| L4-QPS[tcp-miss-r100] | PASS | {"median_delta_pct": 8.71, "floor_pct": 5.06, "p95_regress_pct": -5.96, "offered_qps": {"dns-base": 1500.0, "dns-cand": 1500.0}, "capped": false, "aa_mode": "of |
| L4-LATENCY[tcp-miss-r100] | PASS | {"p50_regress_pct": -13.54, "p95_regress_pct": -5.96, "offered_qps": {"dns-base": 1500.0, "dns-cand": 1500.0}, "capped": false, "aa_mode": "offered-load"} |

**overall: FAIL**


## Same-round cells (median MiB/s; per-round in summary.json)

| cell | leg | rounds | med | min | max | cpu_s/GiB |
|---|---|---|---|---|---|---|

## DNS cells

| cell | leg | round | qps | p50 | p95 | p99 |
|---|---|---|---|---|---|---|
| tcp-hit-r0 | aa-dns-base | r1 | 1497.4 | 0.057 | 0.181 | 0.38 |
| tcp-hit-r0 | aa-dns-base | r2 | 1498.6 | 0.054 | 0.195 | 0.439 |
| tcp-hit-r0 | aa-dns-base | r3 | 1500.0 | 0.052 | 0.18 | 0.391 |
| tcp-hit-r0 | dns-base | r1 | 1498.4 | 0.055 | 0.194 | 0.412 |
| tcp-hit-r0 | dns-base | r2 | 1499.0 | 0.053 | 0.199 | 0.501 |
| tcp-hit-r0 | dns-base | r3 | 1497.9 | 0.044 | 0.193 | 0.642 |
| tcp-hit-r0 | dns-cand | r1 | 1499.7 | 0.054 | 0.177 | 0.318 |
| tcp-hit-r0 | dns-cand | r2 | 1499.9 | 0.052 | 0.194 | 0.517 |
| tcp-hit-r0 | dns-cand | r3 | 1497.3 | 0.042 | 0.184 | 0.696 |
| tcp-hit-r10 | aa-dns-base | r1 | 1499.6 | 0.059 | 0.215 | 0.548 |
| tcp-hit-r10 | aa-dns-base | r2 | 1499.1 | 0.061 | 0.185 | 0.353 |
| tcp-hit-r10 | aa-dns-base | r3 | 1497.6 | 0.051 | 0.174 | 0.351 |
| tcp-hit-r10 | dns-base | r1 | 1498.1 | 0.047 | 0.2 | 0.562 |
| tcp-hit-r10 | dns-base | r2 | 1498.2 | 0.057 | 0.193 | 0.399 |
| tcp-hit-r10 | dns-base | r3 | 1499.3 | 0.055 | 0.176 | 0.326 |
| tcp-hit-r10 | dns-cand | r1 | 1500.0 | 0.06 | 0.208 | 0.446 |
| tcp-hit-r10 | dns-cand | r2 | 1497.2 | 0.047 | 0.194 | 0.557 |
| tcp-hit-r10 | dns-cand | r3 | 1499.8 | 0.06 | 0.18 | 0.348 |
| tcp-hit-r100 | aa-dns-base | r1 | 1500.0 | 0.057 | 0.184 | 0.351 |
| tcp-hit-r100 | aa-dns-base | r2 | 1496.7 | 0.056 | 0.193 | 0.447 |
| tcp-hit-r100 | aa-dns-base | r3 | 1499.5 | 0.054 | 0.187 | 0.388 |
| tcp-hit-r100 | dns-base | r1 | 1499.8 | 0.058 | 0.183 | 0.345 |
| tcp-hit-r100 | dns-base | r2 | 1500.0 | 0.059 | 0.188 | 0.337 |
| tcp-hit-r100 | dns-base | r3 | 1497.5 | 0.051 | 0.174 | 0.312 |
| tcp-hit-r100 | dns-cand | r1 | 1498.2 | 0.06 | 0.182 | 0.36 |
| tcp-hit-r100 | dns-cand | r2 | 1499.1 | 0.05 | 0.171 | 0.352 |
| tcp-hit-r100 | dns-cand | r3 | 1499.4 | 0.055 | 0.178 | 0.412 |
| tcp-miss-r0 | aa-dns-base | r1 | 1499.8 | 0.218 | 0.441 | 0.696 |
| tcp-miss-r0 | aa-dns-base | r2 | 1497.7 | 0.237 | 0.402 | 0.769 |
| tcp-miss-r0 | aa-dns-base | r3 | 1499.2 | 0.217 | 0.469 | 0.732 |
| tcp-miss-r0 | dns-base | r1 | 1495.9 | 0.248 | 0.4 | 0.762 |
| tcp-miss-r0 | dns-base | r2 | 1498.1 | 0.223 | 0.408 | 0.825 |
| tcp-miss-r0 | dns-base | r3 | 1496.0 | 0.233 | 0.414 | 0.788 |
| tcp-miss-r0 | dns-cand | r1 | 1498.0 | 0.181 | 0.418 | 0.715 |
| tcp-miss-r0 | dns-cand | r2 | 1498.3 | 0.176 | 0.711 | 3.229 |
| tcp-miss-r0 | dns-cand | r3 | 1499.9 | 0.174 | 0.48 | 1.012 |
| tcp-miss-r10 | aa-dns-base | r1 | 1500.0 | 0.456 | 0.964 | 1.556 |
| tcp-miss-r10 | aa-dns-base | r2 | 1499.1 | 0.461 | 0.589 | 1.389 |
| tcp-miss-r10 | aa-dns-base | r3 | 1498.8 | 0.459 | 0.614 | 1.416 |
| tcp-miss-r10 | dns-base | r1 | 1498.2 | 0.449 | 0.788 | 1.543 |
| tcp-miss-r10 | dns-base | r2 | 1498.6 | 0.461 | 0.688 | 1.43 |
| tcp-miss-r10 | dns-base | r3 | 1499.9 | 0.449 | 0.629 | 1.372 |
| tcp-miss-r10 | dns-cand | r1 | 1500.0 | 0.396 | 0.685 | 1.448 |
| tcp-miss-r10 | dns-cand | r2 | 1499.8 | 0.388 | 0.493 | 1.287 |
| tcp-miss-r10 | dns-cand | r3 | 1499.4 | 0.393 | 0.541 | 1.3 |
| tcp-miss-r100 | aa-dns-base | r1 | 1293.5 | 0.477 | 1.469 | 2.942 |
| tcp-miss-r100 | aa-dns-base | r2 | 1307.4 | 0.485 | 1.456 | 2.059 |
| tcp-miss-r100 | aa-dns-base | r3 | 1249.7 | 0.486 | 1.479 | 3.016 |
| tcp-miss-r100 | dns-base | r1 | 1323.9 | 0.48 | 1.427 | 2.021 |
| tcp-miss-r100 | dns-base | r2 | 1068.6 | 0.578 | 1.744 | 4.47 |
| tcp-miss-r100 | dns-base | r3 | 1316.3 | 0.477 | 1.442 | 2.071 |
| tcp-miss-r100 | dns-cand | r1 | 1353.8 | 0.415 | 1.42 | 2.761 |
| tcp-miss-r100 | dns-cand | r2 | 1394.7 | 0.409 | 1.376 | 2.557 |
| tcp-miss-r100 | dns-cand | r3 | 1431.0 | 0.414 | 1.356 | 1.623 |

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
