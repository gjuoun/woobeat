# perf-race report

- run_id: 20261220T052710Z-Juns-MacBook-Pro-2  lane=L5 suite=server-coord
- command: perf-race.sh --lane L5 --suite server-coord --repo /Users/junguo/.layerfs/home/sandbox/host/workspaces/m5-t5-l5base
- cand=unrecorded base=/tmp/jun/m5-t5-base-prew4
- kernel=7.2.12-orbstack-00394-gbecdd6130068 clk_tck=100 nproc=10
- native fwmark required: 0x51820 (evidence: 0 fwmark-*.txt files)
- pprof capture: disabled (addr=127.0.0.1:6060; files=0)

## Gates

| gate | verdict | detail |
|---|---|---|
| L5-NFT-RULES-ACHIEVED[peers1] | INFO | {"base_role": "pinned", "base_sha": "7774661d186a04c89d97d23c66811ce9de069746", "ratio_cand_over_base": null, "goal": "<=0.1 vs pinned pre-opt base; base count  |
| L5-NFT-RULES-ACHIEVED[peers10] | INFO | {"base_role": "pinned", "base_sha": "7774661d186a04c89d97d23c66811ce9de069746", "ratio_cand_over_base": 0.1, "goal": "<=0.1 vs pinned pre-opt base; base count = |
| L5-NFT-RULES-ACHIEVED[peers100] | PASS | {"base_role": "pinned", "base_sha": "7774661d186a04c89d97d23c66811ce9de069746", "ratio_cand_over_base": 0.01, "goal": "<=0.1 vs pinned pre-opt base; base count  |
| G-AA[peers1] | INFO | {"per_round_pct": {"r1": -13.4, "r2": -15.51, "r3": -1.69}, "abs_median_pct": 13.4} |
| L5-THROUGHPUT[peers1] | PASS | {"floor_pct": 13.4, "per_round_regression_pct": [5.33, 17.58, -2.03]} |
| G-AA[peers10] | INFO | {"per_round_pct": {"r1": 0.96, "r2": 0.98, "r3": -1.52}, "abs_median_pct": 0.98} |
| L5-THROUGHPUT[peers10] | PASS | {"floor_pct": 1.0, "per_round_regression_pct": [0.93, -10.07, 14.73]} |
| G-AA[peers100] | INFO | {"per_round_pct": {"r1": -0.54, "r2": 4.17, "r3": 0.24}, "abs_median_pct": 0.54} |
| L5-THROUGHPUT[peers100] | PASS | {"floor_pct": 1.0, "per_round_regression_pct": [-0.29, 2.35, 0.76]} |
| L5-COORD-SNAPSHOT | BLOCKED | "coord snapshot 10/100/1000 nodes: TLS bootstrap out of harness scope; covered by internal/coord tests. Recorded as blocked-manual." |

**overall: PASS**


## Same-round cells (median MiB/s; per-round in summary.json)

| cell | leg | rounds | med | min | max | cpu_s/GiB |
|---|---|---|---|---|---|---|
| peers1 | aa-srv-base | 3 | 296.65 | 291.83 | 301.52 | 0.8661 |
| peers1 | srv-base | 3 | 336.98 | 301.76 | 356.89 | 0.8499 |
| peers1 | srv-cand | 3 | 307.89 | 294.16 | 319.01 | 0.8488 |
| peers10 | aa-srv-base | 3 | 240.38 | 238.17 | 274.34 | 1.0122 |
| peers10 | srv-base | 3 | 238.1 | 235.86 | 278.58 | 1.0375 |
| peers10 | srv-cand | 3 | 237.55 | 235.89 | 259.62 | 1.0226 |
| peers100 | aa-srv-base | 3 | 236.29 | 233.41 | 247.23 | 1.0392 |
| peers100 | srv-base | 3 | 235.73 | 234.67 | 237.34 | 1.0508 |
| peers100 | srv-cand | 3 | 233.95 | 231.76 | 235.34 | 1.0518 |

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
