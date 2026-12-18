# perf-race report

- run_id: 20261218T174145Z-Juns-MacBook-Pro-2  lane=L1 suite=kernel-policy
- command: perf-race.sh --lane L1 --suite kernel-policy --repo /Users/junguo/.layerfs/home/sandbox/host/workspaces/m3w4-integrate
- cand=unrecorded base=/Users/junguo/code/gjuoun/woobeat
- kernel=7.2.12-orbstack-00394-gbecdd6130068 clk_tck=100 nproc=10
- native fwmark required: 0x51820 (evidence: 48 fwmark-*.txt files)
- pprof capture: disabled (addr=127.0.0.1:6060; files=0)

## Gates

| gate | verdict | detail |
|---|---|---|
| G-KERNEL-95[m1420-p1] | PASS | {"per_round_pct": [94.74, 100.57, 126.92, 99.09], "median_pct": 99.83} |
| G-RULES-5[m1420-p1/rules10] | PASS | {"per_round_pct": [2.71, 4.71, 2.1, 4.1], "median_pct": 3.4} |
| G-RULES-5[m1420-p1/rules100] | PASS | {"per_round_pct": [3.9, 1.79, 2.62, 2.0], "median_pct": 2.31} |
| G-KERNEL-95[m1420-p4] | PASS | {"per_round_pct": [120.23, 97.22, 102.16, 84.44], "median_pct": 99.69} |
| G-RULES-5[m1420-p4/rules10] | PASS | {"per_round_pct": [2.69, 0.45, 3.72, -18.6], "median_pct": 1.57} |
| G-RULES-5[m1420-p4/rules100] | PASS | {"per_round_pct": [0.63, 1.51, 7.25, -18.56], "median_pct": 1.07} |
| G-KERNEL-95[m8920-p1] | PASS | {"per_round_pct": [88.9, 96.1, 99.97, 99.35], "median_pct": 97.73} |
| G-RULES-5[m8920-p1/rules10] | PASS | {"per_round_pct": [-8.22, -13.89, 1.82, 1.74], "median_pct": -3.24} |
| G-RULES-5[m8920-p1/rules100] | PASS | {"per_round_pct": [-10.33, -11.74, 1.58, 2.09], "median_pct": -4.37} |

**overall: PASS**


## Same-round cells (median MiB/s; per-round in summary.json)

| cell | leg | rounds | med | min | max | cpu_s/GiB |
|---|---|---|---|---|---|---|
| m1420-p1 | knat | 4 | 292.92 | 231.13 | 312.87 | 0.86085 |
| m1420-p1 | koff | 4 | 293.47 | 291.23 | 296.4 | 0.84755 |
| m1420-p1 | kon10 | 4 | 283.48 | 279.3 | 288.37 | 0.8858999999999999 |
| m1420-p1 | kon100 | 4 | 285.53 | 284.85 | 288.34 | 0.8764000000000001 |
| m1420-p4 | knat | 4 | 305.515 | 254.1 | 311.99 | 0.9078999999999999 |
| m1420-p4 | koff | 4 | 304.41499999999996 | 256.2 | 314.28 | 0.9017999999999999 |
| m1420-p4 | kon10 | 4 | 302.26 | 297.29 | 303.85 | 0.9142 |
| m1420-p4 | kon100 | 4 | 301.165 | 291.49 | 303.76 | 0.91855 |
| m8920-p1 | knat | 4 | 1947.1750000000002 | 1882.32 | 2260.02 | 0.37345 |
| m8920-p1 | koff | 4 | 1907.4850000000001 | 1870.54 | 2009.24 | 0.38985000000000003 |
| m8920-p1 | kon10 | 4 | 2010.98 | 1838.07 | 2201.68 | 0.37625 |
| m8920-p1 | kon100 | 4 | 2006.095 | 1831.53 | 2216.79 | 0.37765 |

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
