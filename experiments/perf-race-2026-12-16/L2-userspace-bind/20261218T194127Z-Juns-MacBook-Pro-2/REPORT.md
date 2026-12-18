# perf-race report

- run_id: 20261218T194127Z-Juns-MacBook-Pro-2  lane=L2 suite=userspace-bind
- command: perf-race.sh --lane L2 --suite userspace-bind --repo /Users/junguo/.layerfs/home/sandbox/host/workspaces/m3w5-integrate
- cand=unrecorded base=/Users/junguo/.layerfs/home/sandbox/host/workspaces/m3w4-integrate
- kernel=7.2.12-orbstack-00394-gbecdd6130068 clk_tck=100 nproc=10
- native fwmark required: 0x51820 (evidence: 40 fwmark-*.txt files)
- pprof capture: disabled (addr=127.0.0.1:6060; files=0)

## Gates

| gate | verdict | detail |
|---|---|---|
| G-AA[m1420-p1] | INFO | {"per_round_pct": {"r1": -5.89, "r2": -1.03}, "abs_median_pct": 3.46} |
| LANE-REGRESSION[m1420-p1] | PASS | {"floor_pct": 3.46, "per_round_regression_pct": [1.98, 1.11]} |
| LANE-IMPROVEMENT[m1420-p1] | INCONCLUSIVE | {"median_improve_pct": -1.55, "floor_pct": 3.46} |
| G-USERS-95[m1420-p1] | PASS | {"per_round_pct": [185.2, 187.46], "median_pct": 186.33} |
| G-AA[udp1400] | INFO | {"per_round_pct": {"r1": 0.0, "r2": 0.0}, "abs_median_pct": 0.0} |
| LANE-REGRESSION[udp1400] | PASS | {"floor_pct": 1.0, "per_round_regression_pct": [0.0, 0.0]} |
| LANE-IMPROVEMENT[udp1400] | INCONCLUSIVE | {"median_improve_pct": 0.0, "floor_pct": 1.0} |
| G-USERS-95[udp1400] | PASS | {"per_round_pct": [100.07, 100.03], "median_pct": 100.05} |
| G-AA[udp512] | INFO | {"per_round_pct": {"r1": -0.02, "r2": 0.02}, "abs_median_pct": 0.02} |
| LANE-REGRESSION[udp512] | PASS | {"floor_pct": 1.0, "per_round_regression_pct": [-0.02, -0.02]} |
| LANE-IMPROVEMENT[udp512] | INCONCLUSIVE | {"median_improve_pct": 0.02, "floor_pct": 1.0} |
| G-USERS-95[udp512] | PASS | {"per_round_pct": [100.07, 100.05], "median_pct": 100.06} |
| G-AA[udp64] | INFO | {"per_round_pct": {"r1": 0.02, "r2": 0.17}, "abs_median_pct": 0.09} |
| LANE-REGRESSION[udp64] | PASS | {"floor_pct": 1.0, "per_round_regression_pct": [-0.02, -0.17]} |
| LANE-IMPROVEMENT[udp64] | INCONCLUSIVE | {"median_improve_pct": 0.09, "floor_pct": 1.0} |
| G-USERS-95[udp64] | PASS | {"per_round_pct": [364.3, 370.19], "median_pct": 367.24} |

**overall: INCONCLUSIVE**

- diagnostic cells (excluded from gates): m1420-p1-rev

## Same-round cells (median MiB/s; per-round in summary.json)

| cell | leg | rounds | med | min | max | cpu_s/GiB |
|---|---|---|---|---|---|---|
| m1420-p1 | aa-wu-base | 2 | 547.98 | 539.71 | 556.25 | 6.17005 |
| m1420-p1 | knat | 2 | 300.0 | 296.5 | 303.5 | 0.8338 |
| m1420-p1 | wu | 2 | 558.96 | 555.83 | 562.09 | 6.20735 |
| m1420-p1 | wu-base | 2 | 567.76 | 562.06 | 573.46 | 6.14575 |
| m1420-p1-rev | aa-wu-base | 2 | 487.93 | 486.94 | 488.92 | 9.18225 |
| m1420-p1-rev | knat | 2 | 296.55 | 294.74 | 298.36 | 0.85405 |
| m1420-p1-rev | wu | 2 | 496.45000000000005 | 487.49 | 505.41 | 9.05325 |
| m1420-p1-rev | wu-base | 2 | 473.26 | 462.82 | 483.7 | 9.3829 |
| udp1400 | aa-wu-base | 2 | 59.6 | 59.6 | 59.6 | 67.63355 |
| udp1400 | knat | 2 | 59.57 | 59.56 | 59.58 | 21.826 |
| udp1400 | wu | 2 | 59.6 | 59.6 | 59.6 | 69.3289 |
| udp1400 | wu-base | 2 | 59.6 | 59.6 | 59.6 | 66.96715 |
| udp512 | aa-wu-base | 2 | 59.59 | 59.58 | 59.6 | 68.73045 |
| udp512 | knat | 2 | 59.565 | 59.56 | 59.57 | 24.59685 |
| udp512 | wu | 2 | 59.6 | 59.6 | 59.6 | 70.80625 |
| udp512 | wu-base | 2 | 59.59 | 59.59 | 59.59 | 68.5159 |
| udp64 | aa-wu-base | 2 | 59.6 | 59.6 | 59.6 | 80.67015 |
| udp64 | knat | 2 | 16.23 | 16.1 | 16.36 | 114.09145000000001 |
| udp64 | wu | 2 | 59.6 | 59.6 | 59.6 | 80.62915000000001 |
| udp64 | wu-base | 2 | 59.545 | 59.5 | 59.59 | 80.96695 |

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
