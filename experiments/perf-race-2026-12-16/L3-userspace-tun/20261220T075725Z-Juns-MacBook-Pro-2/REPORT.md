# perf-race report

- run_id: 20261220T075725Z-Juns-MacBook-Pro-2  lane=L3 suite=m5-retrans
- command: perf-race.sh --lane L3 --suite m5-retrans --repo /Users/junguo/.layerfs/home/sandbox/host/workspaces/m5-t3-retrans
- cand=unrecorded base=(== cand)
- kernel=7.2.12-orbstack-00394-gbecdd6130068 clk_tck=100 nproc=10
- native fwmark required: 0x51820 (evidence: 30 fwmark-*.txt files)
- pprof capture: disabled (addr=127.0.0.1:6060; files=0)

## Gates

> **DIAGNOSTIC / attribution run — NOT a product gate.** No 95% / lane / L4 / L5 gate is evaluated for this suite.


**overall: DIAGNOSTIC (attribution only; NOT a product gate)**

- diagnostic cells (excluded from gates): m1420-p4-ctrl, m1420-p4-txqall4096, m1420-p4-txqs4096, m1420-p4-txqt4096, m1420-p4-txqv4096

## Attribution — env knob/arm matrix (DIAGNOSTIC, no gate)

| cell | arm | drain | gro | gso | txq veth0 | txq woobeat | txq veth-srv | leg | retrans med | retrans/GiB med | med MiB/s | min | max | cpu_s/GiB | rel ctrl/kd16 % | veth0 txdrop | woobeat txdrop | vethsrv txdrop | vethsrv rxdrop | wg0 txdrop | ss retrans | ss drops |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| m1420-p4-ctrl | ctrl | 16 | 1 | 1 | 0 | 0 | 0 | aa-wu | 6018.5 | 1252.1246 | 657.61 | 649.475 | 665.745 | 5.5893 | 0.0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| m1420-p4-ctrl | ctrl | 16 | 1 | 1 | 0 | 0 | 0 | knat | 956.0 | 244.5439 | 424.8025 | 416.53499999999997 | 433.07 | 0.85265 | 0.0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| m1420-p4-ctrl | ctrl | 16 | 1 | 1 | 0 | 0 | 0 | wu | 7503.0 | 1303.4116 | 562.5525 | 486.77500000000003 | 638.3299999999999 | 6.0055499999999995 | 0.0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| m1420-p4-txqall4096 | txqall4096 | 16 | 1 | 1 | 4096 | 4096 | 4096 | aa-wu | 8621.5 | 1678.8151 | 516.1624999999999 | 471.66999999999996 | 560.655 | 6.7507 | -21.51 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| m1420-p4-txqall4096 | txqall4096 | 16 | 1 | 1 | 4096 | 4096 | 4096 | knat | 1500.0 | 385.998 | 432.7525 | 418.97 | 446.53499999999997 | 0.85855 | 1.87 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| m1420-p4-txqall4096 | txqall4096 | 16 | 1 | 1 | 4096 | 4096 | 4096 | wu | 7354.5 | 1397.3645 | 542.9475 | 494.655 | 591.24 | 6.4418 | -3.49 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| m1420-p4-txqs4096 | txqs4096 | 16 | 1 | 1 | 0 | 0 | 4096 | aa-wu | 8656.5 | 1522.3136 | 611.825 | 596.415 | 627.235 | 5.73595 | -6.96 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| m1420-p4-txqs4096 | txqs4096 | 16 | 1 | 1 | 0 | 0 | 4096 | knat | 1652.5 | 350.2355 | 502.75 | 491.46000000000004 | 514.04 | 0.7810999999999999 | 18.35 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| m1420-p4-txqs4096 | txqs4096 | 16 | 1 | 1 | 0 | 0 | 4096 | wu | 8898.0 | 1432.5301 | 621.4425 | 620.37 | 622.515 | 5.59895 | 10.47 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| m1420-p4-txqt4096 | txqt4096 | 16 | 1 | 1 | 0 | 4096 | 0 | aa-wu | 7183.0 | 1416.0948 | 548.6424999999999 | 496.495 | 600.79 | 6.09205 | -16.57 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| m1420-p4-txqt4096 | txqt4096 | 16 | 1 | 1 | 0 | 4096 | 0 | knat | 1446.0 | 314.3926 | 508.97 | 457.315 | 560.625 | 0.764 | 19.81 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| m1420-p4-txqt4096 | txqt4096 | 16 | 1 | 1 | 0 | 4096 | 0 | wu | 7549.0 | 1454.3079 | 627.78 | 624.815 | 630.745 | 5.79185 | 11.59 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| m1420-p4-txqv4096 | txqv4096 | 16 | 1 | 1 | 4096 | 0 | 0 | aa-wu | 10361.0 | 1840.73 | 633.8725 | 627.31 | 640.435 | 5.6737 | -3.61 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| m1420-p4-txqv4096 | txqv4096 | 16 | 1 | 1 | 4096 | 0 | 0 | knat | 1079.0 | 256.1189 | 492.47249999999997 | 431.005 | 553.9399999999999 | 0.81365 | 15.93 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| m1420-p4-txqv4096 | txqv4096 | 16 | 1 | 1 | 4096 | 0 | 0 | wu | 8756.0 | 1446.3391 | 631.1125 | 630.3199999999999 | 631.905 | 5.78655 | 12.19 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |

## Same-round cells (median MiB/s; per-round in summary.json)

| cell | leg | rounds | med | min | max | cpu_s/GiB |
|---|---|---|---|---|---|---|
| m1420-p4-ctrl | aa-wu | 2 | 657.61 | 649.475 | 665.745 | 5.5893 |
| m1420-p4-ctrl | knat | 2 | 424.8025 | 416.53499999999997 | 433.07 | 0.85265 |
| m1420-p4-ctrl | wu | 2 | 562.5525 | 486.77500000000003 | 638.3299999999999 | 6.0055499999999995 |
| m1420-p4-txqall4096 | aa-wu | 2 | 516.1624999999999 | 471.66999999999996 | 560.655 | 6.7507 |
| m1420-p4-txqall4096 | knat | 2 | 432.7525 | 418.97 | 446.53499999999997 | 0.85855 |
| m1420-p4-txqall4096 | wu | 2 | 542.9475 | 494.655 | 591.24 | 6.4418 |
| m1420-p4-txqs4096 | aa-wu | 2 | 611.825 | 596.415 | 627.235 | 5.73595 |
| m1420-p4-txqs4096 | knat | 2 | 502.75 | 491.46000000000004 | 514.04 | 0.7810999999999999 |
| m1420-p4-txqs4096 | wu | 2 | 621.4425 | 620.37 | 622.515 | 5.59895 |
| m1420-p4-txqt4096 | aa-wu | 2 | 548.6424999999999 | 496.495 | 600.79 | 6.09205 |
| m1420-p4-txqt4096 | knat | 2 | 508.97 | 457.315 | 560.625 | 0.764 |
| m1420-p4-txqt4096 | wu | 2 | 627.78 | 624.815 | 630.745 | 5.79185 |
| m1420-p4-txqv4096 | aa-wu | 2 | 633.8725 | 627.31 | 640.435 | 5.6737 |
| m1420-p4-txqv4096 | knat | 2 | 492.47249999999997 | 431.005 | 553.9399999999999 | 0.81365 |
| m1420-p4-txqv4096 | wu | 2 | 631.1125 | 630.3199999999999 | 631.905 | 5.78655 |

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
