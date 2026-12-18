# M3-W1 性能归因（pprof + 旋钮矩阵 + scale 基线）— 2026-12-18

范围：M3-W1 的归因套件（`--suite m3-knobs` 旋钮矩阵、opt-in pprof/stats、`experiments/m3-scale-2026-12-18` 规模基准）。

**告警：本文件所有 m3-knobs / pprof 数字都是 DIAGNOSTIC（归因用），不是产品门。**
不进 G-USERS-95 / G-KERNEL-95 / G-RULES-5，也不替代正式 gate run；M2 的 Jumbo 门 FAIL 44.49% 结论不变。
原始证据在工作区 `m3w1-merge`（raw 未入库）：`experiments/perf-race-2026-12-16/L3-userspace-tun/<run_id>/` 与 `experiments/m3-scale-2026-12-18/raw/20261218T112341Z/`。

## 1. Jumbo wu vs knat 同轮（run 20261218T112649Z，2 rounds，legs wu,knat，MTU 8920，p1）

| leg | round medians (MiB/s) | median | cpu_s/GiB |
|---|---|---|---|
| wu | 930.1, 1012.2 | 971.1 | 2.401 |
| knat | 2258.0, 2273.8 | 2265.9 | 0.331 |

- wu/knat = 42.9%（诊断值；本 run loadavg_post 5.37，机器非独占，只用于归因）。
- CPU 代价比：2.401 / 0.331 ≈ 7.3×（userspace vs 同机 kernel WireGuard）。
- 注：本次 wu leg 实际跑的是 `kd16-gro1-gso1`（默认旋钮），与上一节 kd16 各 run 的 875–990 属同一噪声带（见 §4）。

## 2. pprof 归因（wu r2，10s 窗口，samples 19.44s = 194.4% 单核，nproc=10）

### 2.1 CPU（flat / cum 摘要，pprof/wu/cpu-...-wu-r2-i3-top.txt）

| 项 | flat% | cum% |
|---|---|---|
| chacha20.xorKeyStreamVX | 39.09 | 39.81 (chacha20.XORKeyStream) |
| linux.Syscall6（flat 全部 syscall） | 30.97 | — |
| poly1305.updateGeneric | 15.59 | 19.50 (poly1305.(*macGeneric).Write) |
| poly1305.mul64 (inline) | 2.83 | — |
| tun.checksumNoFold | 1.95 | — |
| runtime.memmove | 1.54 | 1.54 |
| poly1305.add128 | 0.98 | — |
| RoutineEncryption | — | 59.62 |
| chacha20poly1305.Seal | — | 59.47 |
| Peer.RoutineSequentialSender | — | 27.01 |
| sendmmsg（经 ipv4 payloadHandler.WriteBatch / x/net SendMsgs） | — | 26.39 |
| Device.RoutineReadFromTUN | — | 7.92 |
| tun.(*NativeTun).Read | — | 6.17 |
| tun.gsoSplit | — | 3.60 |
| Device.RoutineReceiveIncoming | — | 1.65 |
| Peer.RoutineSequentialReceiver | — | 1.34 |
| linuxBind.receiveIPWithOverflow | — | 0.98 |
| WaitPool.Get / GetMessageBuffer | — | 1.18 / 0.62 |

解读：
- **seal 占 59.6%**（chacha20 ~39.8% + poly1305 ~19.5%）+ **sendmmsg 内核 syscall 26.4%** 是两大头；TUN 读路径 7.9%（其中 gsoSplit 3.6%）、RX 路径 ~1.7%、memmove 1.5%。
- 整进程平均只用 **1.94 核 / 10 核**：没有任何单阶段打满；每个 device container（~19 包）由**单个 encryption worker 串行加密**，这段延迟直接压在 TCP 单流的 ACK 时钟上，是 Jumbo 单流吞吐的主要结构性问题（不是 TUN copy/pool 的 CPU 占比）。
- allocs 侧（allocs-post r2，采样 107MB）：PopulatePools.func3 56.4MB（GetMessageBuffer 池增长）、linuxBind.receiveIPWithOverflow 22.5MB flat（cum 34.5MB）、parseInetAddr 12MB、newLinuxBind.func2 5.5MB —— 本 leg 上传单流 RX 很小（见 §3），RX 重载/下行 leg 的分配留 W3 看。heap inuse 65.4MB 中 85% 是 PopulatePools 的 65535B 池。

## 3. stats counters（wu r2，整 leg 累计 stats-pre → stats-post）

- tun_read_calls 216,335；tun_read_slots 4,162,099（≈19.2 包/次）；tun_read_batches_full 0
- bind_tx_calls 216,332；bind_tx_packets 4,162,097（≈19.2 包/Send）；bind_tx_gso 214,670（≈99.2% 的 Send 调用走 GSO 路径）
- bind_rx_batches 321,703；bind_rx_packets 546,068（≈1.7 包/batch）；bind_rx_gro_splits 0
- `tun_read_batches_full` 恒 0 的语义：判据是 `n == len(bufs)`，而 RoutineReadFromTUN 传入的 len(bufs)=advertised BatchSize(128)，drain 上限默认 16；该计数在当前定义下不会有信号，留作小修项（不阻塞本 wave）。

## 4. 旋钮矩阵（诊断，每格 1 round × 2 iperf）

### 4.1 drain（run 20261218T113259Z；kd16-gro1-gso1）

| cell | wu median (MiB/s) | wu cpu_s/GiB | knat median (MiB/s) | wu/knat |
|---|---|---|---|---|
| kd16-gro1-gso1 | 990.5 | 2.394 | 2252.4 | 44.0% |
| kd64-gro1-gso1 | 1111.3 | 2.200 | 2243.6 | 49.5% |
| kd128-gro1-gso1 | 702.9 | 2.190 | 2204.8 | 31.9% |

### 4.2 GRO/GSO 2×2（run 20261218T113832Z，kd16）

| cell | wu median (MiB/s) | wu cpu_s/GiB | knat median (MiB/s) |
|---|---|---|---|
| kd16-gro0-gso0 | 988.0 | 2.376 | 2185.2 |
| kd16-gro0-gso1 | 981.3 | 2.429 | 2241.7 |
| kd16-gro1-gso0 | 1010.4 | 2.393 | 2169.4 |
| kd16-gro1-gso1 | 875.4 | 2.454 | 2225.9 |

噪声与结论：
- 同格重复（kd16-gro1-gso1）在 3 个 run 的 wu 为 971.1 / 990.5 / 875.4（约 ±7%），knat 2226–2266（±1%）。
- **kd64 提示 +12%**（1111 vs kd16 均值 ~945），仍在噪声边缘，需多 round 才可下结论；**kd128 明确回退**（−29%，超出噪声）。
- **GRO/GSO 四格全部落在噪声带内**（875–1010），本上传单流 leg 测不出旋钮影响；RX 占比小（0.55M vs 4.16M 包）是原因。

## 5. scale 基线（go test -bench，-count=3 取中位；raw 20261218T112341Z）

| 基准 | N=10 | N=100 | N=500 |
|---|---|---|---|
| ServerNftScriptForPeers | 8.62µs / 2698B script / 16.1KB / 122 allocs | 395.96µs / 165868B / 1.25MB / 1044 allocs | 8.27ms / 4.17MB script / 34.8MB / 5077 allocs |
| ServerNftSignature | 0.776µs / 164B sig | 7.32µs / 1694B | 39.7µs / 8784B |
| coord AuthenticateN | 225ns (0 allocs) | 1.90µs | 10.25µs |
| coord SnapshotCloneN | 451ns / 1.69KB / 5 allocs | 3.14µs / 14.7KB | 18.35µs / 90.2KB |
| coord SnapshotJSONN（缓存命中） | 14.57ns / 1039B body | 14.51ns / 9144B | 14.48ns / 46924B |
| coord EndpointUpdatePersistN | 6.52ms/op（20 iter） | 6.30ms/op | — |
| DNS ParseQuery / ExtractAnswerIPs / SplitServerCacheHit / AuthoritativeLocalLookup | 72ns / 116ns / 157ns / 413ns（1–6 allocs） | — | — |

结论：
- **server nft script 明显超线性**（10→100 ×46、100→500 ×21；500 peers 单次 4.17MB 脚本/34.8MB 分配）→ W4 的 O(N²) 收敛目标坐实。
- **coord EndpointUpdatePersist ~6.5ms/op 由 fsync 主导**，N 影响小（10→100 仅 −3%）；每 30s 重采仅在变更时 PUT，问题不大但值得记录。
- coord Authenticate/SnapshotClone 为线性且低分配；SnapshotJSON 缓存命中恒定 ~14.5ns（0 allocs），snapshot body 在 500 peers 46.9KB。
- DNS 内存路径全部 <0.5µs 量级（本地权威 413ns 含 580B/6 allocs）。

## 6. 对 W2 的含义（待定稿后派 lane）

- R2 报告此前把 TUN staging copy / 65535B 池当作最硬阻塞；pprof 显示这些在本 Jumbo 单流成本里 ≤~10%（NativeTun.Read 6.2% + gsoSplit 3.6% + memmove 1.5%）。真正的大头是 seal 59.6% + sendmmsg 26.4%，且只用到 1.94/10 核：单 container 串行加密位于关键延迟路径。
- W2 候选优先级：
  1. fork/device send pipeline：把 container 的加密并行到多 worker（保持 nonce 顺序与发送顺序），观察 wu 吞吐是否抬升；
  2. TUN drain 默认值/自适应（kd64 提示 +12%，需多 round 确认；kd128 明确回退）；
  3. crypto 成本：arm64 上 poly1305 走 updateGeneric（19.5% flat），查上游 x/crypto 新版本是否有 arm64 asm / 可安全升级（不自创密码学）；
  4. TUN staging copy/API（fork 内容但按收益排后）；
  5. W3 bind RX 分配（receiveIPWithOverflow + parseInetAddr）留档。
