# perf-race report

- run_id: 20261218T182854Z-Juns-MacBook-Pro-2  lane=L5 suite=server-coord
- command: perf-race.sh --lane L5 --suite server-coord --repo /Users/junguo/.layerfs/home/sandbox/host/workspaces/m3w4-integrate
- cand=unrecorded base=/Users/junguo/code/gjuoun/woobeat
- kernel=7.2.12-orbstack-00394-gbecdd6130068 clk_tck=100 nproc=10
- native fwmark required: 0x51820 (evidence: 0 fwmark-*.txt files)
- pprof capture: disabled (addr=127.0.0.1:6060; files=0)

## Gates

| gate | verdict | detail |
|---|---|---|
| L5-NFT-RULES[peers1] | INFO | {"ratio_cand_over_base": null, "goal": "<=0.1 (10x reduction at N=100 peers; other cells INFO)", "per_round": {"r1": {"base": 0, "cand": 1}, "r2": {"base": 0, " |
| L5-NFT-RULES[peers10] | INFO | {"ratio_cand_over_base": 0.1, "goal": "<=0.1 (10x reduction at N=100 peers; other cells INFO)", "per_round": {"r1": {"base": 10, "cand": 1}, "r2": {"base": 10,  |
| L5-NFT-RULES[peers100] | PASS | {"ratio_cand_over_base": 0.01, "goal": "<=0.1 (10x reduction at N=100 peers; other cells INFO)", "per_round": {"r1": {"base": 100, "cand": 1}, "r2": {"base": 10 |
| G-AA[peers1] | INFO | {"per_round_pct": {"r1": 5.06, "r2": 1.39, "r3": 1.1}, "abs_median_pct": 1.39} |
| L5-THROUGHPUT[peers1] | PASS | {"floor_pct": 1.39, "per_round_regression_pct": [-1.41, -1.14, -0.85]} |
| G-AA[peers10] | INFO | {"per_round_pct": {"r1": 4.38, "r2": -1.23, "r3": -0.21}, "abs_median_pct": 1.23} |
| L5-THROUGHPUT[peers10] | PASS | {"floor_pct": 1.23, "per_round_regression_pct": [-0.02, 3.08, 0.46]} |
| G-AA[peers100] | INFO | {"per_round_pct": {"r1": 0.73, "r2": -1.75, "r3": -0.71}, "abs_median_pct": 0.73} |
| L5-THROUGHPUT[peers100] | PASS | {"floor_pct": 1.0, "per_round_regression_pct": [-0.36, -0.08, 0.94]} |
| L5-COORD-SNAPSHOT | BLOCKED | "coord snapshot 10/100/1000 nodes: TLS bootstrap out of harness scope; covered by internal/coord tests. Recorded as blocked-manual." |

**overall: PASS**


## Same-round cells (median MiB/s; per-round in summary.json)

| cell | leg | rounds | med | min | max | cpu_s/GiB |
|---|---|---|---|---|---|---|
| peers1 | aa-srv-base | 3 | 287.46 | 283.86 | 295.84 | 0.884 |
| peers1 | srv-base | 3 | 281.6 | 279.97 | 284.32 | 0.8889 |
| peers1 | srv-cand | 3 | 285.56 | 283.16 | 286.75 | 0.8976 |
| peers10 | aa-srv-base | 3 | 228.14 | 226.82 | 237.07 | 1.0692 |
| peers10 | srv-base | 3 | 227.3 | 227.12 | 230.97 | 1.0765 |
| peers10 | srv-cand | 3 | 226.25 | 223.86 | 227.17 | 1.0848 |
| peers100 | aa-srv-base | 3 | 226.25 | 222.41 | 228.64 | 1.0721 |
| peers100 | srv-base | 3 | 226.98 | 226.38 | 227.87 | 1.0772 |
| peers100 | srv-cand | 3 | 226.56 | 225.73 | 227.79 | 1.0693 |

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
