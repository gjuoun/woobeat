# perf-race report

- run_id: 20261220T032228Z-Juns-MacBook-Pro-2  lane=final suite=final
- command: perf-race.sh --lane final --suite final --repo /Users/junguo/.layerfs/home/sandbox/host/workspaces/m5-t1-grid
- cand=unrecorded base=/tmp/jun/m5-t1-grid/base-pre-m4
- kernel=7.2.12-orbstack-00394-gbecdd6130068 clk_tck=100 nproc=10
- native fwmark required: 0x51820 (evidence: 48 fwmark-*.txt files)
- pprof capture: disabled (addr=127.0.0.1:6060; files=0)

## Gates

| gate | verdict | detail |
|---|---|---|
| G-KERNEL-95[j8920-p1] | PASS | {"per_round_pct": [98.87, 99.87, 100.07, 98.81], "median_pct": 99.37} |
| G-RULES-5[j8920-p1/rules10] | PASS | {"per_round_pct": [0.71, 1.41, 1.12, 2.31], "median_pct": 1.27} |
| G-KERNEL-95[m1420-p1] | PASS | {"per_round_pct": [100.43, 98.72, 115.1, 96.83], "median_pct": 99.58} |
| G-RULES-5[m1420-p1/rules10] | FAIL | {"per_round_pct": [10.9, -25.01, 16.97, 1.83], "median_pct": 6.36} |
| G-KERNEL-95[m1420-p4] | FAIL | {"per_round_pct": [132.45, 84.93, 103.6, 83.83], "median_pct": 94.26} |
| G-RULES-5[m1420-p4/rules10] | FAIL | {"per_round_pct": [-1.36, 1.93, 9.39, 9.76], "median_pct": 5.66} |
| G-USERS-JUMBO-95[j8920-p1] | FAIL | {"per_round_pct": [66.81, 67.45, 67.9, 66.87], "median_pct": 67.16} |
| G-USERS-95[m1420-p1] | PASS | {"per_round_pct": [107.43, 146.65, 164.14, 196.42], "median_pct": 155.39} |
| G-USERS-95[m1420-p4] | PASS | {"per_round_pct": [154.81, 134.6, 174.65, 139.86], "median_pct": 147.33} |

**overall: FAIL**


## Same-round cells (median MiB/s; per-round in summary.json)

| cell | leg | rounds | med | min | max | cpu_s/GiB |
|---|---|---|---|---|---|---|
| j8920-p1 | knat | 4 | 1793.725 | 1785.8 | 1815.55 | 0.39765 |
| j8920-p1 | koff | 4 | 1788.88 | 1773.18 | 1795.05 | 0.39785000000000004 |
| j8920-p1 | kon10 | 4 | 1766.225 | 1732.21 | 1782.22 | 0.41054999999999997 |
| j8920-p1 | wu | 4 | 1210.92 | 1199.92 | 1213.02 | 3.3970000000000002 |
| m1420-p1 | knat | 4 | 335.5 | 314.74 | 425.53 | 0.717 |
| m1420-p1 | koff | 4 | 357.875 | 304.77 | 427.35 | 0.69975 |
| m1420-p1 | kon10 | 4 | 345.98 | 299.2 | 426.26 | 0.7134499999999999 |
| m1420-p1 | wu | 4 | 520.4749999999999 | 457.15 | 618.2 | 6.909050000000001 |
| m1420-p4 | knat | 4 | 373.32 | 327.63 | 411.24 | 0.86575 |
| m1420-p4 | koff | 4 | 342.70500000000004 | 339.41 | 457.66 | 0.8603000000000001 |
| m1420-p4 | kon10 | 4 | 322.605 | 307.54 | 463.9 | 0.9089 |
| m1420-p4 | wu | 4 | 556.05 | 534.92 | 575.14 | 6.6876 |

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
