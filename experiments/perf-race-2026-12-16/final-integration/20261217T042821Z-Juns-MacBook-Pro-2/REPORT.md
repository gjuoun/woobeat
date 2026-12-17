# perf-race report

- run_id: 20261217T042821Z-Juns-MacBook-Pro-2  lane=final suite=final
- command: perf-race.sh --lane final --suite final --repo /Users/junguo/.layerfs/home/sandbox/host/workspaces/perf-integrate
- cand=unrecorded base=(== cand)
- kernel=7.2.12-orbstack-00394-gbecdd6130068 clk_tck=100 nproc=10
- native fwmark required: 0x51820 (evidence: 48 fwmark-*.txt files)

## Gates

| gate | verdict | detail |
|---|---|---|
| G-KERNEL-95[j8920-p1] | PASS | {"per_round_pct": [99.58, 99.99, 100.07, 99.0], "median_pct": 99.78} |
| G-RULES-5[j8920-p1/rules10] | PASS | {"per_round_pct": [1.17, 2.04, 1.8, 1.66], "median_pct": 1.73} |
| G-KERNEL-95[m1420-p1] | PASS | {"per_round_pct": [101.89, 108.15, 90.55, 68.64], "median_pct": 96.22} |
| G-RULES-5[m1420-p1/rules10] | PASS | {"per_round_pct": [7.13, 7.11, -0.71, -41.55], "median_pct": 3.2} |
| G-KERNEL-95[m1420-p4] | PASS | {"per_round_pct": [109.27, 97.83, 89.1, 102.15], "median_pct": 99.99} |
| G-RULES-5[m1420-p4/rules10] | PASS | {"per_round_pct": [9.91, -2.75, -12.84, 6.41], "median_pct": 1.83} |
| G-USERS-JUMBO-95[j8920-p1] | FAIL | {"per_round_pct": [49.03, 48.5, 47.1, 46.95], "median_pct": 47.8} |
| G-USERS-95[m1420-p1] | PASS | {"per_round_pct": [100.96, 102.78, 94.79, 84.43], "median_pct": 97.88} |
| G-USERS-95[m1420-p4] | FAIL | {"per_round_pct": [89.55, 93.57, 93.54, 91.74], "median_pct": 92.64} |

**overall: FAIL**

## Same-round cells (median MiB/s; per-round in summary.json)

| cell | leg | rounds | med | min | max | cpu_s/GiB |
|---|---|---|---|---|---|---|
| j8920-p1 | knat | 4 | 1805.8600000000001 | 1790.9 | 1818.75 | 0.39390000000000003 |
| j8920-p1 | koff | 4 | 1798.0 | 1783.31 | 1817.3 | 0.39675 |
| j8920-p1 | kon10 | 4 | 1766.87 | 1762.51 | 1780.18 | 0.40285 |
| j8920-p1 | wu | 4 | 865.98 | 845.07 | 881.42 | 2.434 |
| m1420-p1 | knat | 4 | 314.54999999999995 | 302.61 | 353.69 | 0.7766500000000001 |
| m1420-p1 | koff | 4 | 302.255 | 242.79 | 327.26 | 0.8394 |
| m1420-p1 | kon10 | 4 | 298.615 | 290.98 | 343.68 | 0.84355 |
| m1420-p1 | wu | 4 | 307.65 | 298.61 | 311.03 | 5.76205 |
| m1420-p4 | knat | 4 | 316.2 | 314.89 | 329.45 | 0.87755 |
| m1420-p4 | koff | 4 | 315.08500000000004 | 282.54 | 359.99 | 0.901 |
| m1420-p4 | kon10 | 4 | 317.69 | 301.46 | 324.3 | 0.9193 |
| m1420-p4 | wu | 4 | 294.835 | 289.26 | 296.61 | 6.05475 |

## CPU accounting

- primary: container cgroup v2 cpu.stat usage_usec/user_usec/system_usec deltas
  -> cpu_s_per_GiB_{total,user,system}, cpu_pct_one_core, cpu_pct_all_cpus
- cpu_scope.cpu_stat_exists=yes; missing => CPU_SCOPE=blocked
- process cpu: /proc/<pid>/stat utime+stime summed over all matching pids (userspace legs; kernel legs = n/a)
- /proc/stat recorded per-field (user nice system idle iowait irq softirq steal), diagnostic only; old 'CPU s/MiB sys' convention is dead

## Blocked / reference-only

- REF-473: 473.27 MiB/s - REFERENCE_ONLY, never a gate
