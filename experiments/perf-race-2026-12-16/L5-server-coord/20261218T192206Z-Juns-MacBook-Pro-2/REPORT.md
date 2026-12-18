# perf-race report

- run_id: 20261218T192206Z-Juns-MacBook-Pro-2  lane=L5 suite=server-coord
- command: perf-race.sh --lane L5 --suite server-coord --repo /Users/junguo/.layerfs/home/sandbox/host/workspaces/m3w5-integrate
- cand=unrecorded base=/Users/junguo/.layerfs/home/sandbox/host/workspaces/m3w4-integrate
- kernel=7.2.12-orbstack-00394-gbecdd6130068 clk_tck=100 nproc=10
- native fwmark required: 0x51820 (evidence: 0 fwmark-*.txt files)
- pprof capture: disabled (addr=127.0.0.1:6060; files=0)

## Gates

| gate | verdict | detail |
|---|---|---|
| L5-NFT-RULES[peers1] | INFO | {"ratio_cand_over_base": 1.0, "goal": "<=0.1 (10x reduction at N=100 peers; other cells INFO)", "per_round": {"r1": {"base": 1, "cand": 1}, "r2": {"base": 1, "c |
| L5-NFT-RULES[peers10] | INFO | {"ratio_cand_over_base": 1.0, "goal": "<=0.1 (10x reduction at N=100 peers; other cells INFO)", "per_round": {"r1": {"base": 1, "cand": 1}, "r2": {"base": 1, "c |
| L5-NFT-RULES[peers100] | FAIL | {"ratio_cand_over_base": 1.0, "goal": "<=0.1 (10x reduction at N=100 peers; other cells INFO)", "per_round": {"r1": {"base": 1, "cand": 1}, "r2": {"base": 1, "c |
| G-AA[peers1] | INFO | {"per_round_pct": {"r1": 4.57, "r2": -1.87, "r3": 1.8}, "abs_median_pct": 1.87} |
| L5-THROUGHPUT[peers1] | PASS | {"floor_pct": 1.87, "per_round_regression_pct": [-4.97, -4.87, -2.26]} |
| G-AA[peers10] | INFO | {"per_round_pct": {"r1": 5.15, "r2": 1.06, "r3": -1.1}, "abs_median_pct": 1.1} |
| L5-THROUGHPUT[peers10] | PASS | {"floor_pct": 1.1, "per_round_regression_pct": [-9.43, 5.66, -6.15]} |
| G-AA[peers100] | INFO | {"per_round_pct": {"r1": -3.27, "r2": -1.08, "r3": 4.33}, "abs_median_pct": 3.27} |
| L5-THROUGHPUT[peers100] | PASS | {"floor_pct": 3.27, "per_round_regression_pct": [-0.59, -5.08, -1.17]} |
| L5-COORD-SNAPSHOT | BLOCKED | "coord snapshot 10/100/1000 nodes: TLS bootstrap out of harness scope; covered by internal/coord tests. Recorded as blocked-manual." |

**overall: FAIL**


## Same-round cells (median MiB/s; per-round in summary.json)

| cell | leg | rounds | med | min | max | cpu_s/GiB |
|---|---|---|---|---|---|---|
| peers1 | aa-srv-base | 3 | 298.85 | 281.86 | 302.73 | 0.8732 |
| peers1 | srv-base | 3 | 287.24 | 285.78 | 297.38 | 0.8923 |
| peers1 | srv-cand | 3 | 301.24 | 299.99 | 304.11 | 0.8638 |
| peers10 | aa-srv-base | 3 | 245.35 | 231.5 | 246.78 | 1.0115 |
| peers10 | srv-base | 3 | 234.08 | 233.34 | 244.18 | 1.0374 |
| peers10 | srv-cand | 3 | 248.48 | 230.35 | 255.35 | 1.0224 |
| peers100 | aa-srv-base | 3 | 238.77 | 230.51 | 241.09 | 1.022 |
| peers100 | srv-base | 3 | 238.31 | 228.86 | 243.72 | 1.0462 |
| peers100 | srv-cand | 3 | 239.72 | 231.54 | 256.1 | 1.0294 |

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
