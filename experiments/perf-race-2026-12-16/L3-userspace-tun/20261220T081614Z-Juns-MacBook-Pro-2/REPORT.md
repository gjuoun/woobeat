# perf-race report

- run_id: 20261220T081614Z-Juns-MacBook-Pro-2  lane=L3 suite=m5-retrans
- command: perf-race.sh --lane L3 --suite m5-retrans --repo /Users/junguo/.layerfs/home/sandbox/host/workspaces/m5-t3-retrans
- cand=unrecorded base=(== cand)
- kernel=7.2.12-orbstack-00394-gbecdd6130068 clk_tck=100 nproc=10
- native fwmark required: 0x51820 (evidence: 12 fwmark-*.txt files)
- pprof capture: disabled (addr=127.0.0.1:6060; files=0)

## Gates

> **DIAGNOSTIC / attribution run — NOT a product gate.** No 95% / lane / L4 / L5 gate is evaluated for this suite.


**overall: DIAGNOSTIC (attribution only; NOT a product gate)**

- diagnostic cells (excluded from gates): m1420-p1-ctrl, m1420-p1-txqall4096

## Attribution — env knob/arm matrix (DIAGNOSTIC, no gate)

| cell | arm | drain | gro | gso | txq veth0 | txq woobeat | txq veth-srv | leg | retrans med | retrans/GiB med | med MiB/s | min | max | cpu_s/GiB | rel ctrl/kd16 % | veth0 txdrop | woobeat txdrop | vethsrv txdrop | vethsrv rxdrop | wg0 txdrop | ss retrans | ss drops |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| m1420-p1-ctrl | ctrl | 16 | 1 | 1 | 0 | 0 | 0 | aa-wu | 1022.0 | 237.6921 | 445.64250000000004 | 432.17 | 459.115 | 6.78185 | 0.0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| m1420-p1-ctrl | ctrl | 16 | 1 | 1 | 0 | 0 | 0 | knat | 164.5 | 29.9253 | 488.025 | 473.60499999999996 | 502.44500000000005 | 0.53945 | 0.0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| m1420-p1-ctrl | ctrl | 16 | 1 | 1 | 0 | 0 | 0 | wu | 409.0 | 105.1971 | 498.22999999999996 | 483.495 | 512.9649999999999 | 6.5278 | 0.0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| m1420-p1-txqall4096 | txqall4096 | 16 | 1 | 1 | 4096 | 4096 | 4096 | aa-wu | 689.0 | 153.4724 | 490.77500000000003 | 453.23 | 528.32 | 6.207800000000001 | 10.13 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| m1420-p1-txqall4096 | txqall4096 | 16 | 1 | 1 | 4096 | 4096 | 4096 | knat | 165.0 | 30.7194 | 556.1925 | 532.815 | 579.5699999999999 | 0.4942 | 13.97 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| m1420-p1-txqall4096 | txqall4096 | 16 | 1 | 1 | 4096 | 4096 | 4096 | wu | 1155.5 | 211.8107 | 577.92 | 561.04 | 594.8 | 5.55415 | 15.99 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |

## Same-round cells (median MiB/s; per-round in summary.json)

| cell | leg | rounds | med | min | max | cpu_s/GiB |
|---|---|---|---|---|---|---|
| m1420-p1-ctrl | aa-wu | 2 | 445.64250000000004 | 432.17 | 459.115 | 6.78185 |
| m1420-p1-ctrl | knat | 2 | 488.025 | 473.60499999999996 | 502.44500000000005 | 0.53945 |
| m1420-p1-ctrl | wu | 2 | 498.22999999999996 | 483.495 | 512.9649999999999 | 6.5278 |
| m1420-p1-txqall4096 | aa-wu | 2 | 490.77500000000003 | 453.23 | 528.32 | 6.207800000000001 |
| m1420-p1-txqall4096 | knat | 2 | 556.1925 | 532.815 | 579.5699999999999 | 0.4942 |
| m1420-p1-txqall4096 | wu | 2 | 577.92 | 561.04 | 594.8 | 5.55415 |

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
