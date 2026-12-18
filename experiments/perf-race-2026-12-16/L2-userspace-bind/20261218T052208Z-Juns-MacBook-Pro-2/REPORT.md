# perf-race report

- run_id: 20261218T052208Z-Juns-MacBook-Pro-2  lane=L2 suite=userspace-bind
- command: perf-race.sh --lane L2 --suite userspace-bind --repo /Users/junguo/.layerfs/home/sandbox/host/workspaces/w1x-integrate
- cand=unrecorded base=/Users/junguo/code/gjuoun/woobeat
- kernel=7.2.12-orbstack-00394-gbecdd6130068 clk_tck=100 nproc=10
- native fwmark required: 0x51820 (evidence: 16 fwmark-*.txt files)

## Gates

| gate | verdict | detail |
|---|---|---|
| G-AA[m8920-p1] | INFO | {"per_round_pct": {"r1": 3.01, "r2": 6.98, "r3": -1.0, "r4": -0.05}, "abs_median_pct": 2.0} |
| LANE-REGRESSION[m8920-p1] | PASS | {"floor_pct": 2.0, "per_round_regression_pct": [-3.24, 0.33, -2.75, -1.02]} |
| LANE-IMPROVEMENT[m8920-p1] | INCONCLUSIVE | {"median_improve_pct": 1.89, "floor_pct": 2.0} |
| G-USERS-JUMBO-95[m8920-p1] | FAIL | {"per_round_pct": [41.91, 41.55, 47.07, 48.88], "median_pct": 44.49} |

**overall: FAIL**


## Same-round cells (median MiB/s; per-round in summary.json)

| cell | leg | rounds | med | min | max | cpu_s/GiB |
|---|---|---|---|---|---|---|
| m8920-p1 | aa-wu-base | 4 | 871.9200000000001 | 854.53 | 967.35 | 2.4039 |
| m8920-p1 | knat | 4 | 1989.505 | 1795.0 | 2168.77 | 0.36275 |
| m8920-p1 | wu | 4 | 882.36 | 877.34 | 901.23 | 2.4011 |
| m8920-p1 | wu-base | 4 | 865.7950000000001 | 850.26 | 904.21 | 2.424 |

## CPU accounting

- primary: container cgroup v2 cpu.stat usage_usec/user_usec/system_usec deltas
  -> cpu_s_per_GiB_{total,user,system}, cpu_pct_one_core, cpu_pct_all_cpus
- cpu_scope.cpu_stat_exists=yes; missing => CPU_SCOPE=blocked
- process cpu: /proc/<pid>/stat utime+stime summed over all matching pids (userspace legs; kernel legs = n/a)
- /proc/stat recorded per-field (user nice system idle iowait irq softirq steal), diagnostic only; old 'CPU s/MiB sys' convention is dead

## Blocked / reference-only

- REF-473: 473.27 MiB/s - REFERENCE_ONLY, never a gate
