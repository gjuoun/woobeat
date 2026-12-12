# perf-rules-speed50 results — Linux kernel carrier & rules fast-path matrix (2026-12-12)

Verification script: \`~/.notebook/project/gjuoun/woobeat/plan/scripts/perf-rules-matrix.sh\`
Raw JSON: \`/tmp/jun/rules-speed50/matrix-results.json\` (commit \`7658c16\`, full log: \`/tmp/jun/rules-speed50/step8-run3.log\`)
Step 1 diagnostic probe: \`/tmp/jun/rules-speed50/probe-report.md\`

## Executive summary & gate verdict

Policy approved by Jun (Option C): **PASS requires \`>= 95%\` of same-round native kernel throughput and \`<= 5.0%\` rules-ON overhead**; the \`473.27 MiB/s\` (1.5× round-2 1420 baseline) reference is recorded honestly without faking PASS at MTU 1420 `-P 1`.

| Gate / Metric | Observed | Threshold | Verdict |
|---|---:|---|---|
| **woobeat(kernel) vs native kernel (MTU 1420 `-P 1`)** | **100.50%** (\`296.79\` vs \`295.31 MiB/s\`) | \`>= 95.0%\` | **PASS** |
| **woobeat(kernel) vs native kernel (MTU 1420 `-P 4`)** | **99.54%** (\`304.46\` vs \`305.87 MiB/s\`) | \`>= 95.0%\` | **PASS** |
| **woobeat(kernel) vs native kernel (Jumbo 8920 `-P 1`)** | **99.97%** (\`2254.37\` vs \`2255.02 MiB/s\`) | \`>= 95.0%\` | **PASS** |
| **Rules fast-path overhead (MTU 1420, rules-ON vs OFF)** | **3.62%** (\`286.04\` vs \`296.79 MiB/s\`) | \`<= 5.0%\` | **PASS** |
| **Rules fast-path overhead (Jumbo 8920, rules-ON vs OFF)** | **2.04%** (\`2208.46\` vs \`2254.37 MiB/s\`) | \`<= 5.0%\` | **PASS** |
| **Jumbo 8920 absolute throughput (vs round-2 1420 \`315.51\`)** | **2254.37 MiB/s** (**7.15×** / +614.5%; **2.89×** userspace Jumbo) | \`>= 473.27 MiB/s\` | **PASS** |
| **MTU 1420 `-P 1` absolute reference (\`473.27 MiB/s\`)** | **296.79 MiB/s** (native kernel itself is \`295.31 MiB/s\`) | Reference only | **CEILING_LIMITED** |
| **Overall Option C Gate** | \`woobeat_kernel_vs_native_pct=99.97\`, \`rules_overhead_pct=3.62\` | Option C | **PASS** |

## Environment & methodology

- Container: disposable \`ubuntu:24.04\` (\`woobeat-perf-matrix\`, kernel \`7.2.12-orbstack-00394-gbecdd6130068\`, \`CLK_TCK=100\`), dual netns (\`wgsrv\` kernel \`wg0\` server + main netns client over \`veth0 <-> veth-srv\`), cleaned via EXIT trap.
- Clients compared against the **same** \`wgsrv\` kernel \`wg0\` server:
  - \`woobeat (kernel, rules-off)\`: \`labctl up\` with \`carrier: kernel\` (\`wgctrl\` + \`netlink\`, \`listen-port: 51821\`, no rules).
  - \`woobeat (kernel, rules-on)\`: same \`carrier: kernel\` with full policy active (domain \`*.corp.example\`, app \`chrome\`/\`firefox\` via \`cgroupv2\`, CIDR+TCP+port rule, split DNS + transparent port-53 redirect, \`ct mark\` established fast path, and \`raw\` \`notrack\` on WireGuard outer UDP).
  - \`woobeat (userspace)\`: \`labctl up\` with \`carrier: userspace\` (embedded \`wireguard-go\` + \`linuxBind\`).
  - \`kernel (native)\`: hand-driven \`ip link add wgcli type wireguard\` + \`wg set wgcli listen-port 51821\`.
  - \`sing-box v1.14.9\`: \`sha256=4b5430e10694163a03abe0781213a4e1d9120394c21b65edcd6337d1b3a0d505\` (cached in \`/tmp\`, never in repo).
- Drift control: \`woobeat(kernel, off)\`, \`woobeat(kernel, on)\`, and \`kernel(native)\` were run in a **3-round Latin-square interleaved order** (\`off→on→nat\`, \`on→nat→off\`, \`nat→off→on\`), \`iperf3\` TCP 3×10s median, 50-probe ping RTT.

## 3-way matrix results (verbatim from \`matrix-results.json\`)

### MTU 1420 / veth 1500 (\`-P 1\` and \`-P 4\`)

| Client | MiB/s median (runs) | vs same-round native | CPU s/MiB sys | CPU s/MiB proc | ping p50 / p95 ms | loss | retrans med (runs) |
|---|---:|---:|---:|---:|---:|---:|---|
| **woobeat (kernel, rules-off)** | **296.79** (298.22, 296.79, 289.70) | **100.50%** | 0.010883 | n/a | 0.581 / 0.845 | 0% | 0 (0, 0, 0) |
| **woobeat (kernel, rules-on)** | **286.04** (281.82, 292.86, 286.04) | 96.86% (**-3.62%** vs off) | 0.011010 | n/a | 0.611 / 0.811 | 0% | 0 (0, 0, 57) |
| **kernel (native \`wgcli\`)** | **295.31** (295.31, 292.99, 296.48) | 100.00% | 0.010887 | n/a | 0.611 / 0.888 | 0% | 0 (0, 0, 0) |
| **woobeat (userspace)** | 344.59 (344.59, 336.29, 344.80) | 116.69% | 0.009518 | 0.004843 | 0.857 / 1.480 | 0% | 1949 (969, 2214, 1949) |
| **sing-box v1.14.9** | 376.39 (376.39, 379.75, 363.17) | 127.46% | 0.009128 | 0.004713 | 0.899 / 1.130 | 0% | 303 (303, 128, 1215) |
| **woobeat (kernel) \`-P 4\`** | **304.46** (304.95, 304.46, 302.05) | **99.54%** | 0.010549 | n/a | n/a | n/a | 19 (19, 0, 412) |
| **kernel (native) \`-P 4\`** | **305.87** (309.00, 305.87, 300.40) | 100.00% | 0.010503 | n/a | n/a | n/a | 426 (329, 426, 535) |

### Jumbo MTU 8920 / veth 9000 (\`-P 1\`)

| Client | MiB/s median (runs) | vs same-round native | vs round-2 1420 (\`315.51\`) | CPU s/MiB sys | CPU s/MiB proc | ping p50 / p95 ms | loss | retrans med (runs) |
|---|---:|---:|---:|---:|---:|---:|---:|---|
| **woobeat (kernel, rules-off)** | **2254.37** (2217.75, 2260.24, 2254.37) | **99.97%** | **7.15× (+614.5%)** | 0.002861 | n/a | 0.477 / 0.980 | 0% | 0 (0, 0, 0) |
| **woobeat (kernel, rules-on)** | **2208.46** (2217.19, 2194.82, 2208.46) | 97.94% (**-2.04%** vs off) | **7.00× (+599.9%)** | 0.002898 | n/a | 0.563 / 1.070 | 0% | 0 (0, 0, 0) |
| **kernel (native \`wgcli\`)** | **2255.02** (2255.02, 2253.66, 2257.56) | 100.00% | 7.15× | 0.002848 | n/a | 0.577 / 0.794 | 0% | 0 (0, 0, 0) |
| **woobeat (userspace)** | 778.92 (776.05, 783.86, 778.92) | 34.54% | 2.47× | 0.004228 | 0.002301 | 0.773 / 1.320 | 0% | 0 (0, 0, 0) |
| **sing-box v1.14.9** | 302.44 (302.44, 299.83, 313.81) | 13.41% | 0.96× | 0.009768 | 0.005027 | 0.824 / 1.180 | 0% | 324 (484, 324, 116) |

## Optimization A/B proof (\`ct mark\` + \`raw notrack\`)

- **Before \`ct mark\` + \`raw notrack\`** (Run 2 on commit \`95e44f4\`, symmetric \`listen-port: 51821\`):
  - MTU 1420 rules overhead: **5.41%** (\`280.08\` vs \`296.10 MiB/s\` — failed \`<= 5.0%\` gate).
  - Jumbo 8920 rules overhead: **3.10%** (\`2205.97\` vs \`2276.49 MiB/s\`).
- **After \`ct mark\` + \`raw notrack\`** (Run 3 on commit \`7658c16\`):
  - MTU 1420 rules overhead: **3.62%** (\`286.04\` vs \`296.79 MiB/s\` — **-1.79 pp**, PASS).
  - Jumbo 8920 rules overhead: **2.04%** (\`2208.46\` vs \`2254.37 MiB/s\` — **-1.06 pp**, PASS).

## Step 1 ceiling attribution & physical-NIC cross-host repro protocol

Why MTU 1420 on a single-host veth container cannot reach \`473.27 MiB/s\` even with native kernel WireGuard:
- Step 1 probe (\`/tmp/jun/rules-speed50/probe-report.md\`) measured native kernel \`wgcli\` at \`330.71 MiB/s\` (\`-P 1\`), \`315.78 MiB/s\` (\`-P 4\`), and \`365.82 MiB/s\` (\`-P 8\`) on veth 1500 due to synchronous single-host \`veth\` softirq + server \`wg0\` \`MAX_QUEUED_PACKETS=1024\` ring serialization, while Jumbo 8920 immediately unlocks \`2255–2262 MiB/s\` (**0 retransmits**).
- Userspace Jumbo 8920 8s CPU pprof showed \`chacha20poly1305.sealGeneric\` (**54.73% cum**) + \`Syscall6\` (**34.26% flat**), confirming why switching Linux to \`carrier: kernel\` (\`wireguard.ko\`) is the structural lever delivering **2.89×** userspace Jumbo throughput.

Standard physical-NIC cross-host reproduction protocol (two Linux hosts connected over 10GbE/25GbE NICs):

\`\`\`bash
# Host B (server, kernel wg0 on 10.191.0.1/24, listen 51820):
iperf3 -s -p 5201

# Host A (client, labctl up -c lab-kernel.yaml with carrier: kernel):
sudo ./labctl up -c lab-kernel.yaml &
for i in 1 2 3; do iperf3 -c 10.191.0.1 -p 5201 -P 1 -t 10 -J > run-p1-$i.json; done
for i in 1 2 3; do iperf3 -c 10.191.0.1 -p 5201 -P 4 -t 10 -J > run-p4-$i.json; done
ping -c 50 -i 0.05 10.191.0.1 > ping.txt
\`\`\`