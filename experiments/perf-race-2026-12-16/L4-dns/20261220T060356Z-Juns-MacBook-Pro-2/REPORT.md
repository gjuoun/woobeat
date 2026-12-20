# perf-race report

- run_id: 20261220T060356Z-Juns-MacBook-Pro-2  lane=L4 suite=dns
- command: perf-race.sh --lane L4 --suite dns --repo /Users/junguo/.layerfs/home/sandbox/host/workspaces/m5-t6-tcpmiss
- cand=unrecorded base=/tmp/jun/m5-t1-grid/base-pre-m4
- kernel=7.2.12-orbstack-00394-gbecdd6130068 clk_tck=100 nproc=10
- native fwmark required: 0x51820 (evidence: 54 fwmark-*.txt files)
- pprof capture: disabled (addr=127.0.0.1:6060; files=0)

## Gates

| gate | verdict | detail |
|---|---|---|
| G-AA[tcp-hit-r0] | INFO | {"floor_pct": 1.0, "aa_mode": "offered-load"} |
| L4-QPS[tcp-hit-r0] | CAPPED | {"median_delta_pct": -0.1, "floor_pct": 1.0, "p95_regress_pct": 1.72, "offered_qps": {"dns-base": 1500.0, "dns-cand": 1500.0}, "capped": true, "aa_mode": "offer |
| L4-LATENCY[tcp-hit-r0] | CAPPED | {"p50_regress_pct": 5.0, "p95_regress_pct": 1.72, "offered_qps": {"dns-base": 1500.0, "dns-cand": 1500.0}, "capped": true, "aa_mode": "offered-load", "note": "I |
| G-AA[tcp-hit-r10] | INFO | {"floor_pct": 1.0, "aa_mode": "offered-load"} |
| L4-QPS[tcp-hit-r10] | CAPPED | {"median_delta_pct": 0.01, "floor_pct": 1.0, "p95_regress_pct": 0.0, "offered_qps": {"dns-base": 1500.0, "dns-cand": 1500.0}, "capped": true, "aa_mode": "offere |
| L4-LATENCY[tcp-hit-r10] | CAPPED | {"p50_regress_pct": 0.0, "p95_regress_pct": 0.0, "offered_qps": {"dns-base": 1500.0, "dns-cand": 1500.0}, "capped": true, "aa_mode": "offered-load", "note": "IN |
| G-AA[tcp-hit-r100] | INFO | {"floor_pct": 1.0, "aa_mode": "offered-load"} |
| L4-QPS[tcp-hit-r100] | CAPPED | {"median_delta_pct": -0.04, "floor_pct": 1.0, "p95_regress_pct": -3.83, "offered_qps": {"dns-base": 1500.0, "dns-cand": 1500.0}, "capped": true, "aa_mode": "off |
| L4-LATENCY[tcp-hit-r100] | CAPPED | {"p50_regress_pct": -6.67, "p95_regress_pct": -3.83, "offered_qps": {"dns-base": 1500.0, "dns-cand": 1500.0}, "capped": true, "aa_mode": "offered-load", "note": |
| G-AA[tcp-miss-r0] | INFO | {"floor_pct": 1.0, "aa_mode": "offered-load"} |
| L4-QPS[tcp-miss-r0] | CAPPED | {"median_delta_pct": -0.06, "floor_pct": 1.0, "p95_regress_pct": -20.6, "offered_qps": {"dns-base": 1500.0, "dns-cand": 1500.0}, "capped": true, "aa_mode": "off |
| L4-LATENCY[tcp-miss-r0] | PASS | {"p50_regress_pct": -50.9, "p95_regress_pct": -20.6, "offered_qps": {"dns-base": 1500.0, "dns-cand": 1500.0}, "capped": true, "aa_mode": "offered-load"} |
| G-AA[tcp-miss-r10] | INFO | {"floor_pct": 1.0, "aa_mode": "offered-load"} |
| L4-QPS[tcp-miss-r10] | CAPPED | {"median_delta_pct": -0.01, "floor_pct": 1.0, "p95_regress_pct": 7.71, "offered_qps": {"dns-base": 1500.0, "dns-cand": 1500.0}, "capped": true, "aa_mode": "offe |
| L4-LATENCY[tcp-miss-r10] | FAIL | {"p50_regress_pct": -15.48, "p95_regress_pct": 7.71, "offered_qps": {"dns-base": 1500.0, "dns-cand": 1500.0}, "capped": true, "aa_mode": "offered-load"} |
| G-AA[tcp-miss-r100] | INFO | {"floor_pct": 3.67, "aa_mode": "offered-load"} |
| L4-QPS[tcp-miss-r100] | FAIL | {"median_delta_pct": 5.86, "floor_pct": 3.67, "p95_regress_pct": 9.38, "offered_qps": {"dns-base": 1500.0, "dns-cand": 1500.0}, "capped": false, "aa_mode": "off |
| L4-LATENCY[tcp-miss-r100] | FAIL | {"p50_regress_pct": -30.34, "p95_regress_pct": 9.38, "offered_qps": {"dns-base": 1500.0, "dns-cand": 1500.0}, "capped": false, "aa_mode": "offered-load"} |

**overall: FAIL**


## Same-round cells (median MiB/s; per-round in summary.json)

| cell | leg | rounds | med | min | max | cpu_s/GiB |
|---|---|---|---|---|---|---|

## DNS cells

| cell | leg | round | qps | p50 | p95 | p99 |
|---|---|---|---|---|---|---|
| tcp-hit-r0 | aa-dns-base | r1 | 1499.5 | 0.058 | 0.175 | 0.292 |
| tcp-hit-r0 | aa-dns-base | r2 | 1497.6 | 0.045 | 0.168 | 0.399 |
| tcp-hit-r0 | aa-dns-base | r3 | 1499.8 | 0.058 | 0.182 | 0.339 |
| tcp-hit-r0 | dns-base | r1 | 1499.7 | 0.06 | 0.176 | 0.295 |
| tcp-hit-r0 | dns-base | r2 | 1499.0 | 0.052 | 0.174 | 0.412 |
| tcp-hit-r0 | dns-base | r3 | 1498.9 | 0.061 | 0.178 | 0.314 |
| tcp-hit-r0 | dns-cand | r1 | 1497.8 | 0.063 | 0.18 | 0.295 |
| tcp-hit-r0 | dns-cand | r2 | 1497.5 | 0.061 | 0.177 | 0.317 |
| tcp-hit-r0 | dns-cand | r3 | 1499.0 | 0.06 | 0.172 | 0.309 |
| tcp-hit-r10 | aa-dns-base | r1 | 1498.6 | 0.058 | 0.166 | 0.284 |
| tcp-hit-r10 | aa-dns-base | r2 | 1499.0 | 0.062 | 0.177 | 0.313 |
| tcp-hit-r10 | aa-dns-base | r3 | 1496.6 | 0.06 | 0.179 | 0.33 |
| tcp-hit-r10 | dns-base | r1 | 1497.8 | 0.06 | 0.176 | 0.309 |
| tcp-hit-r10 | dns-base | r2 | 1499.3 | 0.056 | 0.17 | 0.295 |
| tcp-hit-r10 | dns-base | r3 | 1500.0 | 0.059 | 0.174 | 0.309 |
| tcp-hit-r10 | dns-cand | r1 | 1499.2 | 0.059 | 0.172 | 0.3 |
| tcp-hit-r10 | dns-cand | r2 | 1499.4 | 0.062 | 0.175 | 0.302 |
| tcp-hit-r10 | dns-cand | r3 | 1496.7 | 0.059 | 0.174 | 0.308 |
| tcp-hit-r100 | aa-dns-base | r1 | 1499.2 | 0.054 | 0.171 | 0.302 |
| tcp-hit-r100 | aa-dns-base | r2 | 1499.2 | 0.058 | 0.178 | 0.336 |
| tcp-hit-r100 | aa-dns-base | r3 | 1499.2 | 0.057 | 0.173 | 0.368 |
| tcp-hit-r100 | dns-base | r1 | 1499.5 | 0.059 | 0.183 | 0.342 |
| tcp-hit-r100 | dns-base | r2 | 1498.4 | 0.06 | 0.178 | 0.302 |
| tcp-hit-r100 | dns-base | r3 | 1499.9 | 0.06 | 0.178 | 0.317 |
| tcp-hit-r100 | dns-cand | r1 | 1498.3 | 0.058 | 0.176 | 0.297 |
| tcp-hit-r100 | dns-cand | r2 | 1499.4 | 0.056 | 0.174 | 0.308 |
| tcp-hit-r100 | dns-cand | r3 | 1499.3 | 0.045 | 0.167 | 0.348 |
| tcp-miss-r0 | aa-dns-base | r1 | 1499.1 | 0.21 | 0.383 | 0.696 |
| tcp-miss-r0 | aa-dns-base | r2 | 1499.5 | 0.217 | 0.377 | 0.65 |
| tcp-miss-r0 | aa-dns-base | r3 | 1500.0 | 0.208 | 0.363 | 0.589 |
| tcp-miss-r0 | dns-base | r1 | 1500.0 | 0.196 | 0.374 | 0.73 |
| tcp-miss-r0 | dns-base | r2 | 1499.2 | 0.214 | 0.393 | 0.683 |
| tcp-miss-r0 | dns-base | r3 | 1500.0 | 0.222 | 0.369 | 0.641 |
| tcp-miss-r0 | dns-cand | r1 | 1498.3 | 0.118 | 0.312 | 0.521 |
| tcp-miss-r0 | dns-cand | r2 | 1499.8 | 0.08 | 0.272 | 0.459 |
| tcp-miss-r0 | dns-cand | r3 | 1499.1 | 0.109 | 0.293 | 0.483 |
| tcp-miss-r10 | aa-dns-base | r1 | 1500.0 | 0.248 | 0.363 | 1.524 |
| tcp-miss-r10 | aa-dns-base | r2 | 1499.1 | 0.244 | 0.363 | 1.517 |
| tcp-miss-r10 | aa-dns-base | r3 | 1499.0 | 0.251 | 0.367 | 1.476 |
| tcp-miss-r10 | dns-base | r1 | 1499.4 | 0.252 | 0.376 | 1.481 |
| tcp-miss-r10 | dns-base | r2 | 1500.0 | 0.254 | 0.374 | 1.561 |
| tcp-miss-r10 | dns-base | r3 | 1500.0 | 0.244 | 0.366 | 1.504 |
| tcp-miss-r10 | dns-cand | r1 | 1498.8 | 0.213 | 0.405 | 1.982 |
| tcp-miss-r10 | dns-cand | r2 | 1499.9 | 0.224 | 0.367 | 1.844 |
| tcp-miss-r10 | dns-cand | r3 | 1500.0 | 0.196 | 0.469 | 2.254 |
| tcp-miss-r100 | aa-dns-base | r1 | 1325.9 | 0.224 | 1.683 | 10.203 |
| tcp-miss-r100 | aa-dns-base | r2 | 1254.7 | 0.224 | 2.677 | 10.687 |
| tcp-miss-r100 | aa-dns-base | r3 | 1352.3 | 0.227 | 1.531 | 9.027 |
| tcp-miss-r100 | dns-base | r1 | 1290.5 | 0.234 | 1.643 | 9.853 |
| tcp-miss-r100 | dns-base | r2 | 1302.5 | 0.238 | 1.589 | 10.167 |
| tcp-miss-r100 | dns-base | r3 | 1228.5 | 0.226 | 2.462 | 11.372 |
| tcp-miss-r100 | dns-cand | r1 | 1366.1 | 0.163 | 2.077 | 9.786 |
| tcp-miss-r100 | dns-cand | r2 | 1480.3 | 0.154 | 1.538 | 9.014 |
| tcp-miss-r100 | dns-cand | r3 | 1300.5 | 0.165 | 2.693 | 10.822 |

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
