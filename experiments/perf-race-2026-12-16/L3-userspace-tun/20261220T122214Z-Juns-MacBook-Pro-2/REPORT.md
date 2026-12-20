# perf-race report

- run_id: 20261220T122214Z-Juns-MacBook-Pro-2  lane=L3 suite=netem
- command: perf-race.sh --lane L3 --suite netem --repo /Users/junguo/.layerfs/home/sandbox/host/workspaces/m5-t8-netem
- cand=unrecorded base=(== cand)
- kernel=7.2.12-orbstack-00394-gbecdd6130068 clk_tck=100 nproc=10
- native fwmark required: 0x51820 (evidence: 27 fwmark-*.txt files)
- pprof capture: disabled (addr=127.0.0.1:6060; files=0)

## Gates

> **DIAGNOSTIC / attribution run — NOT a product gate.** No 95% / lane / L4 / L5 gate is evaluated for this suite.


**overall: DIAGNOSTIC (attribution only; NOT a product gate)**

- diagnostic cells (excluded from gates): m1420-p1-netem-ctrl, m1420-p1-netem-delay10, m1420-p1-netem-loss1

## Attribution — env knob/arm matrix (DIAGNOSTIC, no gate)

| cell | arm | drain | gro | gso | txq veth0 | txq woobeat | txq veth-srv | leg | retrans med | retrans/GiB med | med MiB/s | min | max | cpu_s/GiB | rel ctrl/kd16 % | veth0 txdrop | woobeat txdrop | vethsrv txdrop | vethsrv rxdrop | wg0 txdrop | ss retrans | ss drops |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| m1420-p1-netem-ctrl | - | - | - | - | - | - | - | aa-wu | - | - | 478.97 | 448.14 | 489.77 | 6.8428 | - | - | - | - | - | - | - | - |
| m1420-p1-netem-ctrl | - | - | - | - | - | - | - | knat | - | - | 514.41 | 490.23 | 518.37 | 0.5657 | - | - | - | - | - | - | - | - |
| m1420-p1-netem-ctrl | - | - | - | - | - | - | - | wu | - | - | 387.2 | 365.67 | 524.72 | 7.1384 | - | - | - | - | - | - | - | - |
| m1420-p1-netem-delay10 | - | - | - | - | - | - | - | aa-wu | - | - | 76.56 | 76.0 | 80.04 | 30.5369 | - | - | - | - | - | - | - | - |
| m1420-p1-netem-delay10 | - | - | - | - | - | - | - | knat | - | - | 35.54 | 35.17 | 36.66 | 0.5724 | - | - | - | - | - | - | - | - |
| m1420-p1-netem-delay10 | - | - | - | - | - | - | - | wu | - | - | 77.05 | 76.15 | 79.76 | 29.8935 | - | - | - | - | - | - | - | - |
| m1420-p1-netem-loss1 | - | - | - | - | - | - | - | aa-wu | - | - | 138.04 | 128.94 | 138.72 | 17.8218 | - | - | - | - | - | - | - | - |
| m1420-p1-netem-loss1 | - | - | - | - | - | - | - | knat | - | - | 84.09 | 81.96 | 84.5 | 0.9583 | - | - | - | - | - | - | - | - |
| m1420-p1-netem-loss1 | - | - | - | - | - | - | - | wu | - | - | 132.26 | 132.09 | 140.39 | 17.4636 | - | - | - | - | - | - | - | - |

## Same-round cells (median MiB/s; per-round in summary.json)

| cell | leg | rounds | med | min | max | cpu_s/GiB |
|---|---|---|---|---|---|---|
| m1420-p1-netem-ctrl | aa-wu | 3 | 478.97 | 448.14 | 489.77 | 6.8428 |
| m1420-p1-netem-ctrl | knat | 3 | 514.41 | 490.23 | 518.37 | 0.5657 |
| m1420-p1-netem-ctrl | wu | 3 | 387.2 | 365.67 | 524.72 | 7.1384 |
| m1420-p1-netem-delay10 | aa-wu | 3 | 76.56 | 76.0 | 80.04 | 30.5369 |
| m1420-p1-netem-delay10 | knat | 3 | 35.54 | 35.17 | 36.66 | 0.5724 |
| m1420-p1-netem-delay10 | wu | 3 | 77.05 | 76.15 | 79.76 | 29.8935 |
| m1420-p1-netem-loss1 | aa-wu | 3 | 138.04 | 128.94 | 138.72 | 17.8218 |
| m1420-p1-netem-loss1 | knat | 3 | 84.09 | 81.96 | 84.5 | 0.9583 |
| m1420-p1-netem-loss1 | wu | 3 | 132.26 | 132.09 | 140.39 | 17.4636 |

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
