# perf-race report

- run_id: 20261220T091100Z-Juns-MacBook-Pro-2  lane=L3 suite=m5-retrans
- command: perf-race.sh --lane L3 --suite m5-retrans --repo /Users/junguo/.layerfs/home/sandbox/host/workspaces/m5-t3-retrans
- cand=unrecorded base=(== cand)
- kernel=7.2.12-orbstack-00394-gbecdd6130068 clk_tck=100 nproc=10
- native fwmark required: 0x51820 (evidence: 18 fwmark-*.txt files)
- pprof capture: disabled (addr=127.0.0.1:6060; files=0)

## Gates

> **DIAGNOSTIC / attribution run — NOT a product gate.** No 95% / lane / L4 / L5 gate is evaluated for this suite.


**overall: DIAGNOSTIC (attribution only; NOT a product gate)**

- diagnostic cells (excluded from gates): m1420-p4-ctrl, m1420-p4-w4m

## Attribution — env knob/arm matrix (DIAGNOSTIC, no gate)

| cell | arm | drain | gro | gso | txq veth0 | txq woobeat | txq veth-srv | leg | retrans med | retrans/GiB med | med MiB/s | min | max | cpu_s/GiB | rel ctrl/kd16 % | veth0 txdrop | woobeat txdrop | vethsrv txdrop | vethsrv rxdrop | wg0 txdrop | ss retrans | ss drops |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| m1420-p4-ctrl | ctrl | 16 | 1 | 1 | 0 | 0 | 0 | aa-wu | 10010.0 | 1633.8272 | 638.6450000000001 | 628.5250000000001 | 648.7650000000001 | 5.64845 | 0.0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| m1420-p4-ctrl | ctrl | 16 | 1 | 1 | 0 | 0 | 0 | knat | 1255.0 | 296.483 | 394.975 | 386.78999999999996 | 403.16 | 0.88905 | 0.0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| m1420-p4-ctrl | ctrl | 16 | 1 | 1 | 0 | 0 | 0 | wu | 8555.0 | 1439.6538 | 636.835 | 634.415 | 639.255 | 5.68625 | 0.0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| m1420-p4-w4m | w4m | 16 | 1 | 1 | 0 | 0 | 0 | aa-wu | 6244.5 | 1047.5063 | 621.6825 | 608.005 | 635.36 | 5.6101 | -2.66 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| m1420-p4-w4m | w4m | 16 | 1 | 1 | 0 | 0 | 0 | knat | 885.5 | 318.65 | 414.015 | 413.11 | 414.91999999999996 | 0.8432 | 4.82 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| m1420-p4-w4m | w4m | 16 | 1 | 1 | 0 | 0 | 0 | wu | 8560.5 | 1485.934 | 620.825 | 599.99 | 641.6600000000001 | 5.65785 | -2.51 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |

## Same-round cells (median MiB/s; per-round in summary.json)

| cell | leg | rounds | med | min | max | cpu_s/GiB |
|---|---|---|---|---|---|---|
| m1420-p4-ctrl | aa-wu | 2 | 638.6450000000001 | 628.5250000000001 | 648.7650000000001 | 5.64845 |
| m1420-p4-ctrl | knat | 2 | 394.975 | 386.78999999999996 | 403.16 | 0.88905 |
| m1420-p4-ctrl | wu | 2 | 636.835 | 634.415 | 639.255 | 5.68625 |
| m1420-p4-w4m | aa-wu | 2 | 621.6825 | 608.005 | 635.36 | 5.6101 |
| m1420-p4-w4m | knat | 2 | 414.015 | 413.11 | 414.91999999999996 | 0.8432 |
| m1420-p4-w4m | wu | 2 | 620.825 | 599.99 | 641.6600000000001 | 5.65785 |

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
