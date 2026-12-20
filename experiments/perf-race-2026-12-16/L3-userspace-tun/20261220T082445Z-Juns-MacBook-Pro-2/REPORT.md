# perf-race report

- run_id: 20261220T082445Z-Juns-MacBook-Pro-2  lane=L3 suite=m5-retrans
- command: perf-race.sh --lane L3 --suite m5-retrans --repo /Users/junguo/.layerfs/home/sandbox/host/workspaces/m5-t3-retrans
- cand=unrecorded base=(== cand)
- kernel=7.2.12-orbstack-00394-gbecdd6130068 clk_tck=100 nproc=10
- native fwmark required: 0x51820 (evidence: 36 fwmark-*.txt files)
- pprof capture: disabled (addr=127.0.0.1:6060; files=0)

## Gates

> **DIAGNOSTIC / attribution run — NOT a product gate.** No 95% / lane / L4 / L5 gate is evaluated for this suite.


**overall: DIAGNOSTIC (attribution only; NOT a product gate)**

- diagnostic cells (excluded from gates): m1420-p4-ctrl, m1420-p4-d128, m1420-p4-d64, m1420-p4-gro0, m1420-p4-gro0gso0, m1420-p4-gso0

## Attribution — env knob/arm matrix (DIAGNOSTIC, no gate)

| cell | arm | drain | gro | gso | txq veth0 | txq woobeat | txq veth-srv | leg | retrans med | retrans/GiB med | med MiB/s | min | max | cpu_s/GiB | rel ctrl/kd16 % | veth0 txdrop | woobeat txdrop | vethsrv txdrop | vethsrv rxdrop | wg0 txdrop | ss retrans | ss drops |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| m1420-p4-gro0gso0 | gro0gso0 | 16 | 0 | 0 | 0 | 0 | 0 | aa-wu | 6826.0 | 1594.7552 | 398.5875 | 396.135 | 401.03999999999996 | 8.7895 | -37.88 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| m1420-p4-gro0gso0 | gro0gso0 | 16 | 0 | 0 | 0 | 0 | 0 | knat | 1164.0 | 324.6406 | 471.9075 | 415.705 | 528.11 | 0.86185 | -2.31 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| m1420-p4-gro0gso0 | gro0gso0 | 16 | 0 | 0 | 0 | 0 | 0 | wu | 4422.0 | 1507.2075 | 404.7675 | 383.855 | 425.67999999999995 | 8.703050000000001 | -38.21 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| m1420-p4-gro0 | gro0 | 16 | 0 | 1 | 0 | 0 | 0 | aa-wu | 7117.0 | 1346.245 | 577.49 | 524.885 | 630.095 | 6.17895 | -10.0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| m1420-p4-gro0 | gro0 | 16 | 0 | 1 | 0 | 0 | 0 | knat | 850.0 | 202.9396 | 406.375 | 401.765 | 410.985 | 0.8846 | -15.87 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| m1420-p4-gro0 | gro0 | 16 | 0 | 1 | 0 | 0 | 0 | wu | 8768.5 | 1506.4475 | 622.2475 | 585.77 | 658.725 | 5.532 | -5.01 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| m1420-p4-gso0 | gso0 | 16 | 1 | 0 | 0 | 0 | 0 | aa-wu | 4345.0 | 1187.217 | 390.8 | 386.73 | 394.87 | 8.82785 | -39.09 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| m1420-p4-gso0 | gso0 | 16 | 1 | 0 | 0 | 0 | 0 | knat | 1233.0 | 258.8693 | 497.4075 | 404.885 | 589.9300000000001 | 0.77505 | 2.97 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| m1420-p4-gso0 | gso0 | 16 | 1 | 0 | 0 | 0 | 0 | wu | 4976.5 | 1347.2121 | 377.105 | 340.395 | 413.815 | 9.2979 | -42.43 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| m1420-p4-ctrl | ctrl | 16 | 1 | 1 | 0 | 0 | 0 | aa-wu | 6774.0 | 1098.5237 | 641.6475 | 638.415 | 644.88 | 5.57365 | 0.0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| m1420-p4-ctrl | ctrl | 16 | 1 | 1 | 0 | 0 | 0 | knat | 1205.5 | 279.1058 | 483.0475 | 397.485 | 568.61 | 0.8167 | 0.0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| m1420-p4-ctrl | ctrl | 16 | 1 | 1 | 0 | 0 | 0 | wu | 7876.5 | 1379.798 | 655.0899999999999 | 652.54 | 657.64 | 5.5545 | 0.0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| m1420-p4-d64 | d64 | 64 | 1 | 1 | 0 | 0 | 0 | aa-wu | 9915.5 | 1823.1796 | 560.5775 | 550.97 | 570.185 | 6.26515 | -12.63 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| m1420-p4-d64 | d64 | 64 | 1 | 1 | 0 | 0 | 0 | knat | 2089.5 | 384.2786 | 565.845 | 509.16499999999996 | 622.5250000000001 | 0.68465 | 17.14 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| m1420-p4-d64 | d64 | 64 | 1 | 1 | 0 | 0 | 0 | wu | 6434.5 | 1180.1326 | 544.3425 | 527.415 | 561.27 | 6.256349999999999 | -16.91 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| m1420-p4-d128 | d128 | 128 | 1 | 1 | 0 | 0 | 0 | aa-wu | 20398.5 | 7542.7569 | 278.0675 | 276.38 | 279.755 | 11.053149999999999 | -56.66 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| m1420-p4-d128 | d128 | 128 | 1 | 1 | 0 | 0 | 0 | knat | 1889.5 | 340.2539 | 527.8475 | 522.175 | 533.52 | 0.75765 | 9.27 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| m1420-p4-d128 | d128 | 128 | 1 | 1 | 0 | 0 | 0 | wu | 22495.0 | 7599.9373 | 302.0225 | 301.03 | 303.015 | 10.21705 | -53.9 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |

## Same-round cells (median MiB/s; per-round in summary.json)

| cell | leg | rounds | med | min | max | cpu_s/GiB |
|---|---|---|---|---|---|---|
| m1420-p4-ctrl | aa-wu | 2 | 641.6475 | 638.415 | 644.88 | 5.57365 |
| m1420-p4-ctrl | knat | 2 | 483.0475 | 397.485 | 568.61 | 0.8167 |
| m1420-p4-ctrl | wu | 2 | 655.0899999999999 | 652.54 | 657.64 | 5.5545 |
| m1420-p4-d128 | aa-wu | 2 | 278.0675 | 276.38 | 279.755 | 11.053149999999999 |
| m1420-p4-d128 | knat | 2 | 527.8475 | 522.175 | 533.52 | 0.75765 |
| m1420-p4-d128 | wu | 2 | 302.0225 | 301.03 | 303.015 | 10.21705 |
| m1420-p4-d64 | aa-wu | 2 | 560.5775 | 550.97 | 570.185 | 6.26515 |
| m1420-p4-d64 | knat | 2 | 565.845 | 509.16499999999996 | 622.5250000000001 | 0.68465 |
| m1420-p4-d64 | wu | 2 | 544.3425 | 527.415 | 561.27 | 6.256349999999999 |
| m1420-p4-gro0 | aa-wu | 2 | 577.49 | 524.885 | 630.095 | 6.17895 |
| m1420-p4-gro0 | knat | 2 | 406.375 | 401.765 | 410.985 | 0.8846 |
| m1420-p4-gro0 | wu | 2 | 622.2475 | 585.77 | 658.725 | 5.532 |
| m1420-p4-gro0gso0 | aa-wu | 2 | 398.5875 | 396.135 | 401.03999999999996 | 8.7895 |
| m1420-p4-gro0gso0 | knat | 2 | 471.9075 | 415.705 | 528.11 | 0.86185 |
| m1420-p4-gro0gso0 | wu | 2 | 404.7675 | 383.855 | 425.67999999999995 | 8.703050000000001 |
| m1420-p4-gso0 | aa-wu | 2 | 390.8 | 386.73 | 394.87 | 8.82785 |
| m1420-p4-gso0 | knat | 2 | 497.4075 | 404.885 | 589.9300000000001 | 0.77505 |
| m1420-p4-gso0 | wu | 2 | 377.105 | 340.395 | 413.815 | 9.2979 |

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
