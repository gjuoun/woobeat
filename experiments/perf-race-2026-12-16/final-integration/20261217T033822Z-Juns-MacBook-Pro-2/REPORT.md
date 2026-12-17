# perf-race report

- run_id: 20261217T033822Z-Juns-MacBook-Pro-2  lane=final suite=final
- command: perf-race.sh --lane final --suite final --repo /Users/junguo/.layerfs/home/sandbox/host/workspaces/perf-integrate
- cand=unrecorded base=(== cand)
- kernel=7.2.12-orbstack-00394-gbecdd6130068 clk_tck=100 nproc=10
- native fwmark required: 0x51820 (evidence: 48 fwmark-*.txt files)

## Gates

| gate | verdict | detail |
|---|---|---|
| G-KERNEL-95[j8920-p1] | PASS | {"per_round_pct": [960.13, 1069.74, 884.25, 1046.4], "median_pct": 1003.27} |
| G-RULES-5[j8920-p1/rules10] | PASS | {"per_round_pct": [-19.47, -10.27, 12.86, 19.42], "median_pct": 1.29} |
| G-KERNEL-95[m1420-p1] | PASS | {"per_round_pct": [4762.11, 4118.52, 4446.61, 4453.43], "median_pct": 4450.02} |
| G-RULES-5[m1420-p1/rules10] | PASS | {"per_round_pct": [2.85, -3.91, 4.46, 8.3], "median_pct": 3.65} |
| G-KERNEL-95[m1420-p4] | PASS | {"per_round_pct": [10464.78, 9500.92, 9749.66, 10237.82], "median_pct": 9993.74} |
| G-RULES-5[m1420-p4/rules10] | PASS | {"per_round_pct": [3.37, -3.86, 0.73, -2.97], "median_pct": -1.12} |
| G-USERS-JUMBO-95[j8920-p1] | PASS | {"per_round_pct": [1181.65, 1059.89, 980.27, 746.44], "median_pct": 1020.08} |
| G-USERS-95[m1420-p1] | PASS | {"per_round_pct": [4463.85, 3967.17, 4472.64, 4143.11], "median_pct": 4303.48} |
| G-USERS-95[m1420-p4] | PASS | {"per_round_pct": [10265.63, 9719.91, 9651.31, 10328.34], "median_pct": 9992.77} |

**overall: PASS**

## Same-round cells (median MiB/s; per-round in summary.json)

| cell | leg | rounds | med | min | max | cpu_s/GiB |
|---|---|---|---|---|---|---|
| j8920-p1 | knat | 4 | 1835.38 | 1787.1 | 1854.72 | 0.38895 |
| j8920-p1 | koff | 4 | 18207.025 | 16144.99 | 19840.68 | 0.08255000000000001 |
| j8920-p1 | kon10 | 4 | 18115.48 | 14069.02 | 21878.27 | 0.0829 |
| j8920-p1 | wu | 4 | 18777.985 | 13339.55 | 21800.53 | 0.0817 |
| m1420-p1 | knat | 4 | 303.76 | 294.27 | 325.4 | 0.8141 |
| m1420-p1 | koff | 4 | 13533.5 | 13369.62 | 14013.46 | 0.0832 |
| m1420-p1 | kon10 | 4 | 13194.0 | 12531.28 | 13926.24 | 0.08445 |
| m1420-p1 | wu | 4 | 13022.46 | 12713.13 | 13447.9 | 0.08465 |
| m1420-p4 | knat | 4 | 324.175 | 305.78 | 330.66 | 0.8984000000000001 |
| m1420-p4 | koff | 4 | 31730.465 | 31305.22 | 33452.76 | 0.15445 |
| m1420-p4 | kon10 | 4 | 32280.515 | 31810.57 | 32629.84 | 0.1485 |
| m1420-p4 | wu | 4 | 31930.9 | 31581.99 | 32816.13 | 0.15095 |

## CPU accounting

- primary: container cgroup v2 cpu.stat usage_usec/user_usec/system_usec deltas
  -> cpu_s_per_GiB_{total,user,system}, cpu_pct_one_core, cpu_pct_all_cpus
- cpu_scope.cpu_stat_exists=yes; missing => CPU_SCOPE=blocked
- process cpu: /proc/<pid>/stat utime+stime summed over all matching pids (userspace legs; kernel legs = n/a)
- /proc/stat recorded per-field (user nice system idle iowait irq softirq steal), diagnostic only; old 'CPU s/MiB sys' convention is dead

## Blocked / reference-only

- REF-473: 473.27 MiB/s - REFERENCE_ONLY, never a gate
