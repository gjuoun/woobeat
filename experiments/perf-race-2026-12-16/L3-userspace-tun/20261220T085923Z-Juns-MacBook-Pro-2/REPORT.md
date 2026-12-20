# perf-race report

- run_id: 20261220T085923Z-Juns-MacBook-Pro-2  lane=L3 suite=m5-retrans
- command: perf-race.sh --lane L3 --suite m5-retrans --repo /Users/junguo/.layerfs/home/sandbox/host/workspaces/m5-t3-retrans
- cand=unrecorded base=(== cand)
- kernel=7.2.12-orbstack-00394-gbecdd6130068 clk_tck=100 nproc=10
- native fwmark required: 0x51820 (evidence: 18 fwmark-*.txt files)
- pprof capture: disabled (addr=127.0.0.1:6060; files=0)

## Gates

> **DIAGNOSTIC / attribution run — NOT a product gate.** No 95% / lane / L4 / L5 gate is evaluated for this suite.


**overall: DIAGNOSTIC (attribution only; NOT a product gate)**

- diagnostic cells (excluded from gates): m1420-p1-ctrl, m1420-p1-gro0, m1420-p1-gso0

## Attribution — env knob/arm matrix (DIAGNOSTIC, no gate)

| cell | arm | drain | gro | gso | txq veth0 | txq woobeat | txq veth-srv | leg | retrans med | retrans/GiB med | med MiB/s | min | max | cpu_s/GiB | rel ctrl/kd16 % | veth0 txdrop | woobeat txdrop | vethsrv txdrop | vethsrv rxdrop | wg0 txdrop | ss retrans | ss drops |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| m1420-p1-gro0 | gro0 | 16 | 0 | 1 | 0 | 0 | 0 | aa-wu | 898.0 | 169.5662 | 545.0475 | 544.845 | 545.25 | 6.2019 | -5.76 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| m1420-p1-gro0 | gro0 | 16 | 0 | 1 | 0 | 0 | 0 | knat | 197.5 | 43.0956 | 503.7925 | 499.89 | 507.69500000000005 | 0.6061000000000001 | 36.38 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| m1420-p1-gro0 | gro0 | 16 | 0 | 1 | 0 | 0 | 0 | wu | 892.0 | 190.6635 | 528.89 | 518.91 | 538.87 | 6.1709 | -12.64 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| m1420-p1-gso0 | gso0 | 16 | 1 | 0 | 0 | 0 | 0 | aa-wu | 853.5 | 265.0082 | 385.38250000000005 | 384.325 | 386.44000000000005 | 8.9091 | -33.36 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| m1420-p1-gso0 | gso0 | 16 | 1 | 0 | 0 | 0 | 0 | knat | 189.5 | 59.6259 | 346.39 | 333.63 | 359.15 | 0.7542500000000001 | -6.23 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| m1420-p1-gso0 | gso0 | 16 | 1 | 0 | 0 | 0 | 0 | wu | 1030.0 | 239.8963 | 404.13750000000005 | 401.71500000000003 | 406.56 | 8.58795 | -33.24 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| m1420-p1-ctrl | ctrl | 16 | 1 | 1 | 0 | 0 | 0 | aa-wu | 1451.5 | 240.38 | 578.3399999999999 | 559.5699999999999 | 597.11 | 5.66015 | 0.0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| m1420-p1-ctrl | ctrl | 16 | 1 | 1 | 0 | 0 | 0 | knat | 122.0 | 46.2456 | 369.39 | 362.12 | 376.65999999999997 | 0.7231000000000001 | 0.0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| m1420-p1-ctrl | ctrl | 16 | 1 | 1 | 0 | 0 | 0 | wu | 1382.0 | 227.9537 | 605.4000000000001 | 604.2 | 606.6 | 5.60535 | 0.0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |

## Same-round cells (median MiB/s; per-round in summary.json)

| cell | leg | rounds | med | min | max | cpu_s/GiB |
|---|---|---|---|---|---|---|
| m1420-p1-ctrl | aa-wu | 2 | 578.3399999999999 | 559.5699999999999 | 597.11 | 5.66015 |
| m1420-p1-ctrl | knat | 2 | 369.39 | 362.12 | 376.65999999999997 | 0.7231000000000001 |
| m1420-p1-ctrl | wu | 2 | 605.4000000000001 | 604.2 | 606.6 | 5.60535 |
| m1420-p1-gro0 | aa-wu | 2 | 545.0475 | 544.845 | 545.25 | 6.2019 |
| m1420-p1-gro0 | knat | 2 | 503.7925 | 499.89 | 507.69500000000005 | 0.6061000000000001 |
| m1420-p1-gro0 | wu | 2 | 528.89 | 518.91 | 538.87 | 6.1709 |
| m1420-p1-gso0 | aa-wu | 2 | 385.38250000000005 | 384.325 | 386.44000000000005 | 8.9091 |
| m1420-p1-gso0 | knat | 2 | 346.39 | 333.63 | 359.15 | 0.7542500000000001 |
| m1420-p1-gso0 | wu | 2 | 404.13750000000005 | 401.71500000000003 | 406.56 | 8.58795 |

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
