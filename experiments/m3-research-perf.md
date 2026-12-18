# woobeat M3 性能研究：现状、热点、wireguard-go 可行性、规模分析与优化 waves

- 日期：2026-12-18 · lane：M3-R2（全面性能审计与优化方案）
- 基线：main df28e24（cwd 为 LayerFS 挂载）；本文件是唯一写出物，未改产品代码、未跑 bench/docker、未留 .bak。
- 标注约定：**[实测]** = 已有同轮证据记录的数字；**[读代码推断]** = 本文件从源码静态走读得出、尚未实测；**[意见]** = 方案判断/目标建议。
- 证据根：`experiments/m2-perf-*.md`、`experiments/perf-race-2026-12-16/**`、`~/.notebook/project/gjuoun/woobeat/research/2026-12-16/perf-gap/p1..p5`、模块缓存 `golang.zx2c4.com/wireguard@v0.0.0-20261024220952-b3bc704ef0ee`（`go env GOMODCACHE` = /Users/junguo/go/pkg/mod）。

## 0. 结论先行

1. **门现状（[实测]）**：kernel 三门 PASS（99.78 / 96.22 / 99.99%），规则 10 条开销 1.73–3.2% ≤5%；userspace 只有 MTU1420 单流 97.88% PASS，**4 流 92.64% FAIL、Jumbo 44.49% FAIL**（M1 47.8%，M2 增量 +1.89% 落在 A/A noise floor 2.0% 内，INCONCLUSIVE）。数字出处：`experiments/perf-race-2026-12-16/final-integration/20261217T042821Z-Juns-MacBook-Pro-2/REPORT.md:13-21`、`experiments/perf-race-2026-12-16/L2-userspace-bind/20261218T052208Z-Juns-MacBook-Pro-2/REPORT.md:13-30`、`experiments/m2-perf-verdict-2026-12-18.md:3-9`。
2. **最硬阻塞（[读代码推断]）**：userspace Jumbo 的差距不是 woobeat bind 缺 batch/iovec（已有 GSO iovec、recvmmsg、arena、SO_RXQ_OVFL），而是 **wireguard-go 自身 API 与内存形态**：65535B 级 `[MaxMessageSize]byte` 池（`device/queueconstants_default.go:17`、`device/constants.go:31`、`device/pools.go:49-66`）、TUN vnetHdr 读经 `readBuff` 再 copy 进设备缓冲（`tun/tun_linux.go:451-476,395`）、GRO 拆分在 bind 内逐包 copy（`internal/wg/bind_linux.go:815-853`）、`conn.Bind` 无 slab/offset 描述符与 per-peer endpoint 生命周期回调（`conn/conn.go:28-75`、`device/receive.go:86-122`、`device/receive.go:28-34`）。不 fork 或上游 API 变更，Jumbo 95% 门无解（与 `experiments/m2-perf-verdict-2026-12-18.md:8` 一致）。
3. **先做归因再动刀（[意见]）**：现有 Jumbo 数字没有 CPU profile/计数器，M2 已证明“可观测性旋钮”不改善吞吐（+1.89%）；M3 第一步应做 **pprof 归因 + 已接好的 env 旋钮矩阵 + 分支微基准**，再决定 fork 范围。预计最大收益顺序：TUN/device 路径（fork/上游） > DNS/coord/server 规模路径（低风险工程优化） > bind 细项（IPv6/REUSEPORT/路由精确化） > 内核路径（已达标，守住门并把 100 规则/小包补齐）。
4. **server/coord 有明确的规模性病灶（[读代码推断]）**：server nft 规则条数已是 O(N)，但每个 drop 规则携带 O(N) 地址集合，**渲染/内核规则集大小仍是 O(N²)**（`internal/wg/server.go:343-385`），且每次成员变更 `nft delete table` + `nft -f` 全量重载（`internal/wg/server_linux.go:262-277`）；coord 单互斥锁下每次 GET 做 O(N) 常量时间扫描认证（`internal/coord/registry.go:721-743`），每次变更在锁内 `MarshalIndent`+`fsync` 文件与目录（`:290-343`）；DNS 上游每次查询新建连接/UDP socket（`internal/dns/transport.go:50-77`、`authoritative.go:447-487`），DoH 每查询新建 Transport（`:212-219`），且 DNS 首次解析解锁前同步 `exec nft`（`internal/wg/policy_linux.go:414-445`）。

---

## 1. 数字与门禁 recap

### 1.1 同轮黑盒门（[实测]）

| 门/单元格 | 载体/编码 | 结果 | 精确值（median，per-round） | 证据 |
|---|---|---|---|---|
| G-KERNEL-95 [j8920-p1] | kernel TCP -P1 MTU8920 | **PASS** | 99.78%（[99.58, 99.99, 100.07, 99.00]） | `.../final-integration/20261217T042821Z-*/REPORT.md:13` |
| G-KERNEL-95 [m1420-p1] | kernel TCP -P1 MTU1420 | **PASS** | 96.22%（[101.89, 108.15, 90.55, 68.64]） | 同上 `:15` |
| G-KERNEL-95 [m1420-p4] | kernel TCP -P4 MTU1420 | **PASS** | 99.99%（[109.27, 97.83, 89.10, 102.15]） | 同上 `:17` |
| G-RULES-5 rules10 三格 | kernel，10 规则开销 | **PASS** | 1.73%（8920-p1）/ 3.20%（1420-p1）/ 1.83%（1420-p4），门 ≤5% | 同上 `:14,16,18` |
| G-USERS-95 [m1420-p1] | userspace TCP -P1 | **PASS** | 97.88%（[100.96, 102.78, 94.79, 84.43]） | 同上 `:20` |
| G-USERS-95 [m1420-p4] | userspace TCP -P4 | **FAIL** | 92.64%（[89.55, 93.57, 93.54, 91.74]） | 同上 `:21` |
| G-USERS-JUMBO-95 [j8920-p1] | userspace TCP -P1 | **FAIL** | M1 47.8%（[49.03,48.50,47.10,46.95]）；M2 44.49%（[41.91,41.55,47.07,48.88]） | 同上 `:19`；`L2-userspace-bind/20261218T052208Z-*/REPORT.md:16` |
| LANE-IMPROVEMENT / REGRESSION / G-AA | M2 L2 候选 vs base | INCONCLUSIVE / PASS / floor | +1.89% vs floor 2.0%；AA abs median 2.0%（per-round 3.01, 6.98, -1.00, -0.05） | `L2.../REPORT.md:13-15`；`m2-perf-verdict-2026-12-18.md:6-7` |
| 吞吐中位数（MiB/s，M2 L2 8920-p1） | wu / wu-base / knat / aa | — | 882.36 / 865.80 / 1989.51 / 871.92 | `L2.../REPORT.md:21-30` |
| CPU 归一（cgroup v2，cpu-s/GiB） | M2 L2 8920-p1 | — | wu 2.4011 vs knat 0.36275（wu-base 2.424，aa-wu-base 2.4039） | 同上表格；`m2-perf-verdict-2026-12-18.md:7` |

注：`final-integration/20261217T033822Z-*` 是 VOID 轮（audit `experiments/m2-perf-audit-2026-12-18.md:6`），其 REPORT 中的 1000%+ 数字作废，不引用。规则开销历史值（3 规则，`perf-rules-speed50`）3.62%（1420）/ 2.04%（8920）见 `perf-gap/p1-evidence-audit.md:10`，仅作旁证。

### 1.2 已过 / 未过 / 未知（M3 起点）

| 维度 | 状态 | 说明与证据 |
|---|---|---|
| kernel × MTU1420 p1/p4 × MTU8920 p1（rules 0/10） | **已过** | 上述三门 + G-RULES-5；10 规则实测 PASS（`REPORT.md:13-18`） |
| userspace × MTU1420 p1（rules off） | **已过（仅限该轮未改后复测）** | M1 97.88%；M2 未复测 1420 两格（L2 suite 只跑 8920-p1，`L2.../REPORT.md`）→ 需要 R1 复测确认 |
| userspace × MTU1420 p4 | **未过** | 92.64%（M1）；M2 后未知 |
| userspace × MTU8920 p1 | **未过** | 47.8% → 44.49%，差距 >2×（`m2-perf-verdict:8-9`） |
| 规则 100 条 / 用户态规则开销 / 规则命中路径 | **未知** | 只有 10 条 kernel 未命中流量的规则开销；P5 §3.3 列 10/100 规则从未测（`p5-methodology-gaps.md:102-116`） |
| 小包 pps / UDP 丢包曲线 / 反向/双向 / 带载延迟 | **未知** | 默认 UDP cell 仅 1500 链路上 1420 载荷，且默认门只跑正向；M2 P0 仅加了可选诊断 cell（`PROTOCOL.md:114-127`；`m2-perf-p0-2026-12-18.md:22-26`） |
| DNS QPS / 延迟 / 缓存命中率 | **未知（无对标物定义）** | P5 §3.3 #4；`PROTOCOL.md:91-93` 标 `DNS-COUNTERPART=undefined`；只有单测/bench 文件（`internal/dns/dns_bench_test.go:172-310`）无同轮产品证据 |
| coord snapshot / server N peers 规模 | **未知** | `PROTOCOL.md:93` `L5-COORD-SNAPSHOT=blocked-manual`；PROTOCOL 有 L5 门（`L5-NFT-RULES`/`L5-THROUGHPUT` `:84-85`）但无运行证据 |
| 物理 NIC / 跨机 / WAN / netem / 64KiB / Darwin 真 utun | **blocked / 未知** | `PROTOCOL.md:87-93`：`PHYSICAL-NIC=blocked`、`PACKET-64K=blocked`（`internal/config/types.go:74-75` MTUMax=9000）、`DARWIN-REAL-UTUN=blocked`、`CACHE-OFF=blocked`、`SLAB-RX=blocked` |

### 1.3 方法论缺口（P5 摘要，[实测] 已有 harness 审计）

- 同轮纪律：一 round 同容器/同 server/同 MTU，Latin-square 轮转、每腿重建 + 2s cooldown、5s warmup 丢弃、3×10s iperf3 中位数；只允许同轮比值（`PROTOCOL.md:30-45`）。
- CPU 口径：主指标容器 cgroup v2 `cpu.stat` 差分 → cpu-s/GiB；旧 `/proc/stat` “CPU s/MiB sys” 口径作废（`PROTOCOL.md:46-58`）。
- A/A 噪声底：每 cell `max(|AA-median|,1%)`；候选增量不超过 floor 一律 INCONCLUSIVE，不得 PASS（`PROTOCOL.md:38-40`；`m2-perf-verdict:6` 实测 floor 2.0%）。
- P5 指出的 10 个未测维度（`p5-methodology-gaps.md:102-116`）：物理网卡/VPC/WAN、Linux 包长 sweep（64KiB blocked）、小包 pps、DNS QPS、10/100 rules、带载 p50/p95、CPU 归一口径、netem 丢包、反向/双向/多 peer/IPv6、Darwin 真 utun。
- M2 P0 已补：显式 `--base-dir`、反向诊断 cell、UDP 8920 诊断变体、`offload/status/overflow` 快照（`PROTOCOL.md:95-131`、`m2-perf-p0-2026-12-18.md:10-16`）；**仍未补**：每腿 pprof/计数器（TUN drain 命中、Bind batch 分布、GRO 拆分计数、syscall 数）、多 peer/IPv6/authed 腿、跨机/物理 NIC、DNS/coord/server 规模压测（P5 §3.3；audit §5 第 7-10 项）。

### 1.4 规则/render 微观数字（[实测] L1 微基准，非产品门）

- L1 优化后 `BenchmarkRenderNFTPolicy`：rules=0 ~390–610 ns/op、9 allocs；rules=10 ~3900–10700 ns/op（离群 10705）、123 allocs；rules=100 ~35.4–40.0 µs/op、1109 allocs；allocs/B 约减半；rules100 渲染净提速约 55–60%（`experiments/perf-race-2026-12-16/L1-kernel-policy/REPORT.md:29-35`）。
- 该数字只说明 **渲染函数** 成本，不是 per-packet nft 开销，也不是 G-RULES-5 产品门（同报告 `:35` 明示）。

---

## 2. 热路径代码走读（file:line，按包拷贝/分配/锁/系统调用/序列化）

### 2.1 userspace 数据面（carrier / device / bind / TUN）

| 位置 | 现状与热点 | 判定 |
|---|---|---|
| `internal/wg/carrier_userspace.go:30-45` | `Status()` 每次 `u.dev.IpcGet()` 生成整份 UAPI 文本再 `parseUserspaceStatus`（`:51-88` 对每行 `strings.Split`/字段解析，alloc 随 peer 数线性）；不参与数据面 | **[读代码推断]** 控制面/状态面热点，多 peer + 1s tick 时明显（见 §4.4） |
| `internal/wg/carrier_userspace.go:102-129` | `UpdatePeers`：`IpcGet` 全文解析已有 key（线性）→ `uapiPeerUpdates`（`device.go:213-254`，clone map/hex 编码）→ `IpcSet` | 控制面，低频；多次全量序列化 |
| `internal/wg/device.go:34-42` | `device.NewDevice(tdev, newBind(conf), logger)` 无 options；无队列/pool/worker 调优面；`New` 遍历 peers 组 UAPI（`:86-99,157-181`，预 Grow 单 buffer，已优化） | 热路径结构固定在上游 |
| `internal/wg/bind_linux.go:261-395` | `Open`：socket 7MiB BUF（`:50`、`:245-248`）、GRO/GSO env 开关（`:58-62,337-338`）、单 v4/v6 UDPConn + PacketConn，无 REUSEPORT/多 queue；rollback 重试最多 100 次（`:352-358`） | 配置期；监听面可扩展但非当前瓶颈 |
| `internal/wg/bind_linux.go:510-562` | **RX 主路径**：`rxMsgsPool` 复用 `[]ipv6.Message`（`:495-504` 归还时逐项清零），`ReadBatch` 走 recvmmsg；GRO 开时只读尾部 2 个 slot（`:521-523`，`IdealBatchSize/64=2`）；`observeRXQOverflows` 对每个消息解析 OOB（`:568-581`）；**每批一次 arena 分配** `make([]linuxEndpoint, numMsgs)`（`:543-545`），endpoint 逃逸被 peer 长期持有，无回收点；每包 `getSrcFromControl` 解析 cmsg 并 copy 源地址（`:558`、`:916-952`） | 每 batch 1 大 alloc；每包 OOB 解析 + 小 copy；RX GRO 拆分见下 |
| `internal/wg/bind_linux.go:815-853` | `splitCoalescedMessages`：每个 GRO 合并段 `copy(msgs[n].Buffers[0], msg.Buffers[0][start:end])`（`:839`），把 64KB 合并报文逐包复制到设备缓冲 | **[读代码推断]** Jumbo/UDP GRO 下明确 CPU/内存带宽热点；但 pprof 旧数据在 1420 TX-heavy 场景只看到 `receiveIP` 2.17%（`perf-gap/p4:37`），Jumbo 无 profile，需 R1 实测 |
| `internal/wg/bind_linux.go:635-722` | **TX 主路径**：`state` atomic.Pointer 无锁快照（`:640-651`）；`msgsPool` 取复用；connected IPv4 快路径（仅单静态 peer，`:76-83,665-671`）；GSO 时 `coalesceMessagesIovec`（`:750-803`）只 append buf 引用（零载荷 copy），`setSrcControl` 构造 OOB cmsg（`:954+`），`writeBatchAll` 循环 sendmmsg（`:724-736`）；EIO 自降级并重试（`:694-708`）；`putSendMessagesUsed` 只清已用项（`:477-489`） | 已按 M2-L2 优化到位；剩余是 API 层（offset 前置头空间）和 socket/内核发送成本（旧 1420 pprof `Syscall6/sendmmsg` 50.93% flat，`p4:37`，仅旧场景语境） |
| `internal/wg/bind_linux.go:593-633` | `ensureConnected4` 持 `b.mu` 做 connect；目标变更后 AF_UNSPEC 断开并**永久** `connectDisabled`，漫游无恢复（M2 报告已列出） | 需 per-peer/漫游语义补齐（R3） |
| `internal/wg/bind_linux.go:1193-1223` | 路由监听：任意 link/route/addr 事件清全部已注册 endpoint 的 src（粗粒度，靠 `ClearSrc`）；未注册 RX 学习到的 arena endpoint（M2-L3 §1(b) blocked） | 功能/边界，非吞吐热点 |
| `internal/wg/tun_coalesce.go:152-211` | **TUN Read wrapper**：首个包阻塞 `inner.Read`（传满 len(bufs)），之后用 `poll(2)` timeout=0 逐 slot `inner.Read`（`:193-211`），默认 drain=16（`tun_linux.go:51-80`，env `WOOBEAT_TUN_DRAIN`）；wrapper 自身无堆分配 | Linux TUN 读调用次数减少，但每次 `inner.Read` 仍触发上游 mutex+read syscall+copy；drain 是否填满无计数器 |
| `internal/wg/tun_coalesce.go:132-134` | **TUN Write 纯透传**：`return c.inner.Write(bufs, offset)`；上游 `NativeTun.Write` 持 `writeOpMu`、`handleGRO` 原地改写+按流 coalesce（copy payload），再逐包 `tunFile.Write`（`tun/tun_linux.go:335-370`、`tun/offload_linux.go:434,471,497`）；wrapper 看不到 vnetHdr/GRO 状态，writev 不可安全实现（`m2-perf-l3-2026-12-18.md:44-51`） | 写路径无批量 syscall（TUN writev 不能合并多包：一次 write_iter = 一个 skb）；需上游 fork 提供批量/GSO 写 |
| `internal/wg/tun_linux.go:230-266` | `openUserspaceLinux`：`tun.CreateTUN(name, mtu)` + 强制 coalescing 包装；无 `txqueuelen`/offload/queue 旋钮（M2 audit L3-7） | 平台可调面缺失 |
| `internal/wg/tun_darwin.go:23-35,70` | darwin batch=2 + 25µs 自适应窗；仅 fakeTUN 测试，无真 utun | `DARWIN-REAL-UTUN=blocked`（`PROTOCOL.md:91`） |

**上游对照（[读代码推断]）**：`device.RoutineReadFromTUN` 每 slot 从 `device.GetMessageBuffer()` 取 `[65535]byte`（`device/send.go:216-251`、`device/constants.go:31`）；`NativeTun.Read` 在 vnetHdr 开启时先读进单一 `readBuff`，再 `handleVirtioRead` copy 到 `bufs[0][offset:]`（`tun/tun_linux.go:50,395,451-476`）或 `gsoSplit` 逐段 copy（`tun/offload_linux.go:927,946,963`）；接收方向 `RoutineReceiveIncoming` 每 batch 用 `GetMessageBuffer()` 填满 65535B 缓冲并直接把 `bufs[i]=bufsArrs[i][:]` 交给 bind（`device/receive.go:86-122`），即 socket→device buffer 本身无 copy，但 GRO 拆分 copy 发生在 bind。`WaitPool` max=`PreallocatedBuffersPerPool=0` 表示无界增长（`device/pools.go:12-45`、`queueconstants_default.go:18`），sync.Pool 在 GC 期间可被清空导致重新分配 64KB 数组（[读代码推断] 需 profile/alloc 观测）。

### 2.2 kernel 路径与 nft/rules

| 位置 | 现状与热点 | 判定 |
|---|---|---|
| `internal/wg/carrier_kernel_linux.go:25-94` | 数据面完全在内核；Go 侧仅 bring-up 的 netlink LinkAdd/AddrAdd/wgctrl ConfigureDevice/LinkSetUp（控制面一次性） | 无 Go 数据面热点；kernel 门已 PASS |
| `internal/wg/carrier_kernel_linux.go:99-124,126-149` | `Status()` 每次 wgctrl Device dump（netlink）并构造 peers；`UpdatePeers` 先 dump 现网 peers 做 diff，再增量 `ConfigureDevice`（保留会话，`ReplacePeers=false`） | 控制面 O(N) per tick/变更 |
| `internal/wg/policy_linux.go:147-229` | 启动：路由表 51820、ip rules、cgroup 目录、nft 渲染+加载（`:193-198`）、启动本地 split-DNS（`:201-219`）、启动 /proc watcher（`:221-226`） | 配置期 |
| `internal/wg/policy_linux.go:290-378` | /proc watcher：250ms tick 只读 `loadavg` 第 5 字段 last_pid；PID 变化或每 8 tick（2s 兜底）才全扫；全扫 `os.ReadDir(/proc)` + 每个 PID `ReadFile(comm)`（`:356-378`） | 进程创建风暴时 O(procs) open/read；稳态 1 read/250ms（已从旧全扫优化，L1 报告） |
| `internal/wg/policy_linux.go:414-446` | **DNS observer 同步开销**：新域名解析 `onDNSResolve` 先线性 `MatchDomainRule`，再 `domainSetElems`，再对 v4/v6 各调一次 `nftAddElement` → 每次 **exec 一个 `nft` 进程**（`exec.Command("nft", args...).Run()`，`:423`；有 runner 时也 `runner.exec`）且发生在 DNS 回复前（`internal/dns/server.go:465-471` 同步调用 observer） | **[读代码推断]** 首次域名解析 p50 被进程启动+netlink 事务主导；批量/常驻 nft 通道是 DNS 门关键 |
| `internal/wg/policy_nft.go:206-375` | 客户端 nft 文本渲染：预 Grow、预渲染 mark 常量、无 fmt 热区；每 rule 调 `renderRuleExpressions`（`:533-607` 字符串拼装、CIDR `splitCIDRPrefixes` `:492-510`、app `fmt.Sprintf` `:597`、`strings.Join`）；启动时一次 `nft -f` | 渲染已优化（L1 微基准）；不是 per-packet 路径 |
| `internal/wg/carrier.go:18-34`、`docs/rules.md:26-57` | 内核快路径契约：marks 0x51820–0x51823、table 51820、nft output mangle 链：已标记/established 早 accept，新建连接按规则顺序 first-match；domain/app/L4/CIDR 规则由 nft 表达 | 是 kernel 门 PASS 的机制；改规则必须保序与语义 |
| `internal/wg/server.go:164-179` | `collectServerPeerAddrs`：每 peer 内 `appendUniqueAddr` 线性去重 O(k²)（k 为该 peer prefix 数，通常小）；`normalizeServerPrefix` 规范化 | 小规模 OK |
| `internal/wg/server.go:198-234` | `serverNftScriptForPeers`：复制 v4/v6 slice（`:201-206`）；relay rules（`:285-333`，按 pair 解析 fail-closed）；`writeServerIsolationDrops`（`:347-385`）：对每个源 peer 建 `own` map 并扫描全部唯一地址 `order`（`:361-384`），输出 N 条规则、每条含 O(N) 目标地址 | **[读代码推断] O(N²) 渲染/规则集体积**（规则条数 O(N)，但每条 dest 集合 O(N)，总元素 N×(N-1)）；无 100/1000 peer 实测 |
| `internal/wg/server.go:389-424` | `serverNftSignature` 重新调用 `collectServerPeerAddrs` + `serverRelayRules` 生成签名；`UpdatePeers` 每次先算签名（`server_linux.go:188`），变更时 `applyServerNFTForPeers` 又重算并渲染（`:265`） | 双份重复计算；O(N²) 在每次成员变更 |
| `internal/wg/server_linux.go:177-197` | `UpdatePeers` 持 `t.mu`：`reflect.DeepEqual`（O(N)）→ `carrierUpdatePeers`（wgctrl dump+set，O(N)）→ 签名→`applyServerNFTForPeersFn`（若变更）→ `updateServerDNSPeers`（重建 records/sources map，O(N)）；成员变更与 nft 重载串行 | 锁内执行外部命令与 fs/netlink；阻塞并发的 OnChange/Status |
| `internal/wg/server_linux.go:262-277` | `applyServerNFTForPeers`：`nft delete table inet woobeat_srv` 先删（`:264`）→ `nft -f -` 从 stdin 全量加载（`:265-272`）；**delete 与 load 之间存在无隔离规则窗口** | 需改为原子替换/单事务（保持隔离语义）；同时避免每次全量重算 |
| `internal/coord/http.go:130-132`、`cmd/labctl/server.go:166-170` | 注册成功（Created）后在同一 HTTP handler 内同步调用 `OnChange(reg.Snapshot())` → `tunnel.UpdatePeers`（wgctrl + nft 全量重载 + DNS 重建） | 注册尾延迟与快照查询/并发注册串行化；admin delete 同理（`http.go:308-320`） |
| `internal/rules/engine.go:264-314,330-366` | `Match`/`Decide`/`MatchDomainRule` 均线性扫描 rules；`DomainMatcher.matchNormalized` 精确 map + wildcard 后缀线性扫描（`:76-88`）；`RuleSet.MatchPrefix` 线性扫描 prefixes（`rules.go:97-107`）；Compile 后不可变、无锁 | 每次 DNS miss 至少一次线性 MatchDomain；`onDNSResolve` 再 MatchDomainRule 一次；R=100 时微秒级，但 100 规则扩展性应通过 bench 标定 |

### 2.3 DNS（客户端 split-DNS / 服务端 authoritative）

| 位置 | 现状与热点 | 判定 |
|---|---|---|
| `internal/dns/server.go:256-311` | UDP 单读循环：`ReadFromUDPAddrPort` → `tryFastQuery`（malformed/local/cache hit 同步 inline 回复）→ 需上游的进 `dispatchUDP`。**快路径单 goroutine 串行**：读、解析、cache 查询、写回都在同一 loop | **[读代码推断]** 单核 QPS 上限；cache hit pps 不能多核扩展 |
| `internal/dns/server.go:60-65,192-200,313-343` | 上游路径：worker 池 64、队列 256；`dispatchUDP` 从 pool 取 `[4096]byte` 并 `copy` 请求（`:314-316`）；队列满时阻塞读循环（背压，无丢弃计数）；worker 内重新 `handleQueryBuf`，**miss 路径 ParseQuery/cache 查两遍**（`:274` vs `:408-431`） | 队列/池化已有；双解析与单循环是优化点 |
| `internal/dns/server.go:407-478` | 全路径：`ParseQuery` → local zone（`localMu.RLock` 读 map 引用，无 copy）→ `cacheLookupInto`（RLock+copy）→ `decideRoute`（`engine.MatchDomain` 线性）→ `forwardInto` → 同步 observer（`:465-471`，内部 `ExtractAnswerIPs` 解析回复）→ `maybeCacheReply`（`:109-120` 再次 `ExtractAnswerIPs` 解析同一回复） | 回复被完整解析两次；observer 同步 nft exec 拉长 p95 |
| `internal/dns/cache.go:14,33-35,49-78,84-103` | key `makeCacheKey` 每次 `strings.ToLower(strings.TrimSuffix(qname,"."))` 产生新字符串分配（hit+miss+store 都调）；hit：RLock + `copy` + patcha ID；过期：RLock 失败后升写锁再查；store：写锁内 `make+copy` 整包，满 4096 条整表清空（`:98-101`） | 分配/写锁抖动；整表清空会造成瞬时 miss 风暴；无 LRU/过期清理 |
| `internal/dns/transport.go:50-77` | `forwardPlain` 每次查询 `net.Dialer.DialContext` 新建 UDP/TCP 连接、SetDeadline、读写、Close | **[读代码推断] 每 miss 一次 socket/connect/close 系统调用**，是 forward QPS 主成本 |
| `internal/dns/transport.go:82-180` | DoT：每 upstream 一条常驻 TLS 连接，但由 `pc.mu` 串行化一次一查询（`dotConnFor` 每查询 `fmt.Sprintf` key + 全局 dotMu）；失败重拨一次 | 并发 miss 到同一 DoT 上游完全串行 |
| `internal/dns/transport.go:182-241` | DoH：**每次查询** 新建 `http.Transport{DisableKeepAlives:true}` + TLS config clone + `http.Client`，无连接复用 | 最高成本路径；每次查询 TCP+TLS 握手 |
| `internal/dns/authoritative.go:175-187,227-282,409-487` | 服务端 DNS：UDP 快路径同样单循环（`:227-258`）；`tryFastQuery` 每次 `sourceAllowed` 线性扫 allowed prefixes（`:357-368`）；本地 zone map 查询无 cache（authoritative zone 是 map）；**非本地查询完全无转发缓存**，每次 `forwardUpstream` 新建 dialer/conn（`:447-487`）；worker 池共用 64/256 常量（`:159-167`） | 服务端权威查询可命中 map，但转发流量每包建连；多 peer 时 IsAllowed 线性 |
| `internal/dns/wire.go:16-28,32-90` | `ParseQuery` 用 `dnsmessage.Parser` + `q.Name.String()` + `ToLower` + `TrimSuffix`（分配 qname 字符串）；`ExtractAnswerIPs` 每次分配 `seen` map 与 ips slice；`build*Into` 复用调用方 dst 缓冲（好） | 每查询必有少量 alloc；热路径可缓存/复用 parser scratch（复杂度中） |
| `internal/dns/server.go:212-225` | `UpdateLocalRecords`：`normalizeRecords` 全量重建 map 后一次写锁替换（原子，O(N)） | 控制面变更时 O(N)，可接受；频繁快照更新时需关注 |

### 2.4 coord / snapshot / cmd/labctl

| 位置 | 现状与热点 | 判定 |
|---|---|---|
| `internal/coord/registry.go:50-67` | **单一 `sync.Mutex`** 保护 nodes/creds/version/snapshot cache；所有读写（含快照认证的只读 GET、状态持久化）串行 | 规模瓶颈总根因 |
| `internal/coord/registry.go:721-743` | `Authenticate` 持锁线性遍历所有 creds 做 `subtle.ConstantTimeCompare`，再线性找 node；每次 `GET /v1/snapshot`、`PUT /v1/endpoints` 都调用（`http.go:141-145,176-178`） | **O(N)/请求**；N 客户端以 PollInterval 轮询时服务端 O(N²/poll)；认证可改为 hash 索引/分桶（保持常量时间语义的前提下） |
| `internal/coord/http.go:135-162` | snapshot GET：先 `ETag()`（锁 1）→ `Authenticate`（锁 2）→ `SnapshotJSON()`（锁 3）；304 路径跳过 SnapshotJSON 但仍有 2 次锁+O(N) 认证；200 路径返回缓存只读 JSON（不复制，好） | 锁分裂 + 认证扫描是主要成本；ETag 与 snapshot 可同锁一次取 |
| `internal/coord/registry.go:763-776,792-875` | `SnapshotJSON` 首次/失效后 `json.Marshal(snap)` 并缓存（好）；`Snapshot()` 每次 `cloneSnapshot` 深拷贝 Peers+Endpoints+ObservedEndpoints+DNS map（`:854-875`）；`buildSnapshotLocked` 解析地址+排序 O(N log N)（`:805-852`） | 每次注册响应/OnChange 调用 Snapshot 触发深拷贝；管理员/注册量级下成本可接受但 O(N) |
| `internal/coord/registry.go:290-343` | `persistState`：`json.MarshalIndent`（缩进膨胀）→ temp 文件 0600 → `Write` → `f.Sync()` → `Close` → `Rename` → 打开目录 `Sync()`；整个过程在 `r.mu` 内调用（Register `:491`、SetNodeEndpoints `:666`、SetNodeObservedEndpoints `:711`、AddBootstrapHashes、ImportNode） | **锁内两次 fsync** → 所有快照查询/注册/端点上报尾延迟尖刺；高变更 peer 数下放大 |
| `internal/coord/registry.go:432-508,636-718` | Register：线性找 pubkey/节点（`:439-449`）、线性扫 bootstrap hashes（`:455-459`）、cloneNodes/cloneCreds（`:484-488`）、stateLocked 重建完整 state + 排序 creds（`:264-287`）→ persistState → invalidate snapshot；SetNodeEndpoints/SetNodeObservedEndpoints：线性找 node → cloneNodes 全量 → stateLocked → persistState → invalidate | O(N) 内存复制 + 全量 JSON/fsync 每次端点/成员变更；端点上报（客户端周期/服务器 30s）会反复触发 |
| `internal/coord/http.go:92-133,170-207` | 每次请求 sha256(token)、JSON Decode/LimitReader；`writeJSON` 用 json.Encoder 分配；`handleEndpoints` 成功后不调用 OnChange（符合设计：仅端点变化不重载 nft/peer）；`handleRegister` 在返回响应路径内同步 OnChange | 注册路径耦合重活 |
| `internal/coord/client.go:189-255,293-331` | Poll 用 `If-None-Match`；304 只返回版本（快）；200 额外 `io.ReadAll(8MB)` + `json.Unmarshal` + `SaveCachedSnapshot` 写文件（`:249-253`）；client HTTP Transport 复用连接（`NewClient:90-108` clone DefaultTransport，keep-alive 默认开） | 客户端侧 O(N) JSON + 文件写入仅版本变化时发生；轮询 QPS = N/PollInterval（默认 10s，`client.go:101-103`） |
| `cmd/labctl/up.go:184-219`、`cmd/labctl/up.go:220-240` | Poll onChange：`resolve` snapshot → `UpdatePeers`（单 server peer，userspace 会 IpcGet/IpcSet 全文，kernel wgctrl）；`UpdateLocalRecords` 重建 DNS map；direct 开启时 1s ticker 调 `tunnel.Status()`（userspace `IpcGet` 全量解析 O(N)）并 `directCandidatesFromSnapshot` O(N) | 多 peer + direct 模式下 1s 控制面负载明显（[读代码推断]） |
| `cmd/labctl/server.go:196-210,236-270` | 30s ticker `reportObservedEndpoints`：`tunnel.Status()`（kernel wgctrl O(N) dump）→ 逐 peer `registry.SetNodeObservedEndpoints`（**每个 peer 一次全量状态持久化+fsync**，循环 O(N) 次） | **[读代码推断]** N peers 时 30s 一次 N 次 fsync/锁内持久化，严重规模瓶颈 |
| `cmd/labctl/coordinator.go:204-223,290-348` | snapshot → peers/DNS 转换：每次线性解析/构造；`peersFromSnapshot` O(N)；`applySnapshotToConfig` 找 own O(N) + `peersFromSnapshot` | 可作为压测点，非首要 |
| `internal/coord/client.go:464-484` | `SaveCachedSnapshot`：`json.MarshalIndent` 缩进 JSON + `writeFileAtomic`（`internal/coord/http.go:503-539`）；每次快照版本变化一次磁盘写 | 客户端 O(N) JSON + 文件写，随 snapshot 大小线性 |

### 2.5 规则引擎（`internal/rules`）

- `Compile` 在启动时完成 Compile 后不可变（`engine.go:161-252`），运行期无锁、无分配（除输入规范化字符串）；`Match/MatchDomainRule` 遍历全部 entries（`:264-314`），每 entry 的 DomainMatcher exact map O(1) + wildcard 列表 O(S)，CIDR RuleSet 线性 O(P)（`rules.go:97-107`）。
- DNS 路由一次 miss：`decideRoute` → `MatchDomain`（`dns/server.go:380-395`）；随后 `onDNSResolve` 再次 `MatchDomainRule`（`policy_linux.go:431`）；**同一查询两次全规则线性扫描**（[读代码推断]）。R=100 时每次 µs 级，但高 QPS 下可观测；可按查询结果一并传 rule index 消除重复（候选优化）。
- 规则数量扩展性：编译期/启动期 nft 渲染有 `BenchmarkRenderNFTPolicyRules{0,10,100}`（`policy_nft_bench_test.go:70-72`），运行期 packet 匹配是内核 nft 线性规则序 + set 查找；`internal/rules/rules_bench_test.go` 有 Match/Decide/MatchDomain 微基准（`:16-83`）。没有 100 规则端到端流量数字（P5 §3.3 #5）。

---

## 3. 上游 wireguard-go 可行性（模块缓存源码核对）

模块路径：`$(go env GOMODCACHE)/golang.zx2c4.com/wireguard@v0.0.0-20261024220952-b3bc704ef0ee`（go.mod 固定版本；无 vendor/ 目录）。

### 3.1 API 阻塞点：具体类型/方法（[读代码推断]）

| 审计项 | 精确位置（模块内 file:line） | 为什么现有 API 卡住 | 仅 vendor/fork 要改什么 |
|---|---|---|---|
| **SLAB-RX / GRO 零拷贝** | `conn/conn.go:28` `type ReceiveFunc func(packets [][]byte, sizes []int, eps []Endpoint) (n int, err error)`；`conn/conn.go:39-75` `type Bind interface`；`device/receive.go:86-122` 分配 `bufsArrs []*[MaxMessageSize]byte` 并 `bufs[i] = bufsArrs[i][:]`；`device/receive.go:28-34` `QueueInboundElement.buffer *[MaxMessageSize]byte`；`device/receive.go:530` `PutMessageBuffer(elem.buffer)` | 接收 API 只有“每个 slot 一个固定 [][]byte”语义，没有 slab/offset/租约描述；设备层的 `QueueInboundElement` 持有 `*[65535]byte` 并要求归还到 `WaitPool`；GRO 合并包需要拆成多个独立包，bind 只能 copy 到其他 slot（woobeat `bind_linux.go:839`，上游 `conn/bind_std.go:226-278` 同构）。Tailscale 形态的 `Offset/Size` slab 无法经现有 `conn.Bind` 表达 | 方案 A（最小侵入）：在 `conn` 增加可选接口，如 `type SlabReceiver interface { ReceiveSlab(...) }` 或扩展 `ReceiveFunc` 返回轻量 `PacketRef{Slot/Offset/Size}`；同时改 `device/receive.go` 的 buffer 获取/归还（把 `*[MaxMessageSize]byte` 换成可租用 slab 或带 release 的 `messageBuffer`）；改 `device/pools.go` `WaitPool`（按 MTU 分级/slab 页）；实现方：`conn/bind_std.go:226-292` 与 woobeat `bind_linux.go:510-562,815-853`。方案 B（更激进）：直接改 `ReceiveFunc` 签名（会破坏所有 bind 实现与外部消费者，上游接受概率低） |
| **TUN staging copy** | `tun/tun_linux.go:49-50` `readOpMu` + `readBuff [virtioNetHdrLen+65535]byte`；`:451-476` `Read` 固定读入 `readBuff`；`:395` `copy(bufs[0][offset:], in)`；`tun/offload_linux.go:893-963` `gsoSplit` 内 `:927,946,963` 多处 copy | `tun.Device` 接口（`tun/tun.go:14-51`）无“直接读入调用方 buffer/带 header 预留”的约定；上游为支持 vnetHdr 解析统一走内部 `readBuff`，所有非 GSO 包都多一次 memcpy；GSO 拆分段也逐段 copy。woobeat wrapper 在 `coalescingTUN.Read` 外无权限改变内部布局 | fork `tun/tun_linux.go`：当 offset 足够大（`RoutineReadFromTUN` offset=`MessageTransportHeaderSize`，`device/send.go:222`；virtioNetHdrLen=10）时直接把 `virtioNetHdr+payload` 读进 `bufs[0][offset-virtioNetHdrLen:]`，解析 hdr 后对非 GSO 包返回 `sizes[0]=n-virtioNetHdrLen`、无需 copy；GSO 拆段仍可用同一首 buffer 的 offset 视图优化首段（其余段需要写头部+copy，可保留或做 iovec/scatter 视图，依赖 device 加密 API）；或者向 device 提供 `ReadRaw` 让调用方持有 header。新增 API 形状建议：`tun.Device` 可选接口 `ReadIntoUsingHeadroom(bufs, sizes, offset, reserved int)` 或直接改 `NativeTun.Read` 行为（保持签名不变，对 offset>=virtioNetHdrLen 走零拷贝快路径） |
| **TUN 写批量 / writev** | `tun/tun_linux.go:335-370` `Write` 持 `writeOpMu`；`handleGRO`（`tun/offload_linux.go:856-888`）原地改写 bufs（coalesce 时 copy：`:434,471,497`），然后 `tunFile.Write(bufs[bufsI][offset:])` 逐包写（`:359-369`）；`tun/tun.go:25-28` Write 接口 | TUN fd 一次 write_iter = 一个 skb/包，**writev 不能把多个独立 IP 包合并成一次入队**（M2-L3 已判定 `WRITEV-TUN=blocked`，`m2-perf-l3:44-51`）；woobeat wrapper 看不到 vnetHdr/GRO 表/toWrite，绕过上游会丢 GRO 或写坏 virtio hdr | fork 只能在 tun 层内做：提供批量提交接口（如 `WriteBatch` 复用 `handleGRO` 状态并对合并后的每个 superpacket 写一次；或者在 tun 层内部用 io_uring 提交多个 write）；不能靠在 `coalescingTUN` 层 writev 解决。可先补齐 offload 开关/观测，验证 GRO 是否实际合包 |
| **per-peer endpoint 注销 / 路由监听** | `device/receive.go:374,401,459,515` 和 `device/peer.go:279-288` `SetEndpointFromPacket` 把 ReceiveFunc 返回的 endpoint 存进 peer；`device/peer.go`/peer.go RemovePeer 流无 Bind 回调；`conn/conn.go:39-75` Bind 接口无 endpoint/peer 生命周期方法；`device/device.go:484-505` `startRouteListener(netc.bind)`；`device/sticky_linux.go:27-35` 仅接受 `*conn.StdNetBind`，`:110` 左右断言 `*conn.StdNetEndpoint` | woobeat 自建 `*linuxBind` 永远不启动上游 route listener（M2 已自建 netlink 粗粒度清除，`bind_linux.go:1193-1223`），且 RX 学习到的 arena endpoint 未注册（`m2-perf-l3:20-34` blocked）；`Bind` API 无法告知 bind “该 peer 被删/endpoint 被替换” | fork 方案：在 `device` 加可选接口检查，如 `type EndpointLifecycle interface { EndpointAdded(conn.Endpoint); EndpointRemoved(conn.Endpoint) }`，在 `SetEndpointFromPacket` 替换时通知旧/新，在 peer remove 时通知；或在 `Bind` 可选实现 `RouteListenerHooks` 通用化 sticky（不限定 `StdNetBind`）。woobeat 侧需在 `bind_linux.go` 增加 `unregisterEndpointByDst` + `device.go` 桥接（签名见 `m2-perf-l3:24-33`） |
| **device pool/队列/worker 调优** | `device/device.go:284-322` `NewDevice(tunDevice, bind, logger)` 固定签名；:310-322 固定 `NumCPU` 组 `RoutineEncryption/Decryption/Handshake` 与 1 个 `RoutineReadFromTUN`；`device/device.go:332-339` `BatchSize()` 取 bind/tun 最大值；`device/pools.go:49-66` `PopulatePools` 固定 5 个 WaitPool；`device/queueconstants_default.go:17-18` `MaxSegmentSize=(1<<16)-1`、`PreallocatedBuffersPerPool=0`；`device/constants.go:31` `MaxMessageSize=MaxSegmentSize` | 没有 options 注入 buffer 大小/预分配/队列深度/worker 数的入口；MTU 1420/8920 场景也按 65535B 分配每个 slot；无法按平台/链路调优 | fork `device`：增加 `NewDeviceWithOptions(tun, bind, logger, Options{BufferSize, PoolPrealloc, QueueDepth, Workers, ReadBatching})`（保留旧 API 默认值）；pool 按 MTU 选择 buffer class/cap（注意 UDP GRO/GSO superpacket 最大 64KB 仍需大缓冲，需设计“大包槽+小包池”或 slab 页）；`WaitPool` 预分配/上限及回收策略；若允许更多读取并发，考虑 tun multiqueue（见 §3.3） |

### 3.2 vendor/fork 建议路径与上游 PR 可行性（[意见]）

- **推荐路线（分阶段）**：
  1. **先上游小 PR**（低风险、可独立验收益）：(a) `tun_linux.Read` 在 headroom 足够时零拷贝读入调用方 buffer（`tun/tun_linux.go:451-476,395`）；(b) 通用化 sticky route listener / 可选 endpoint 生命周期接口（改 `device/sticky_linux.go:27-35` 与 `device/peer.go:279-288`、`device/receive.go:374,401,459,515`）；(c) `NewDevice` 可选 options（pool/queue）。上游仓库：https://git.zx2c4.com/wireguard-go/ （镜像 https://github.com/WireGuard/wireguard-go），MIT 许可（模块内 `LICENSE`，与 brief 「核 MIT/BSD」约束兼容，`brief.md` 决策区）。
  2. **同时准备本地 fork/vendor** 作为 Jumbo 门的兜底：在 repo 外或 `third_party/wireguard-go`（需 `go.mod` replace；当前无 vendor/，M2 约束 `go.mod/go.sum` 仅由 fork 决策项改，`m2-perf-audit:68-73`）。fork 最小 patch 集：`conn/conn.go`（可选 slab 接收接口）、`device/receive.go`+`device/send.go`+`device/pools.go`+`device/device.go`（slab/options/生命周期通知）、`tun/tun_linux.go`+`tun/offload_linux.go`（headroom 零拷贝读、可选批量写/offload 旋钮）。先用 pprof 证明每项收益再合入，避免大重写。
  3. **API 形状建议**：优先“可选接口 + 兼容旧路径”而不是破坏性改 `conn.Bind`/`tun.Device`（例如 `type SlabBind interface { ReceiveSlab(...) }`、`type EndpointListener interface { EndpointChanged(old, new conn.Endpoint) }`、`tun.Options`）；这样上游 PR 更可讨论，woobeat 也能对旧版回退。
- **上游 PR 可行性判断（[意见]）**：TUN 零拷贝读/可选 options/通用 endpoint 通知属于上游潜在可接受的小改（需带 benchmark 与正确性测试）；`ReceiveFunc` 签名/slab API 是跨所有 Bind 实现的大改，上游历来保守，近期接受概率低（与 M2 `SLAB-RX=blocked` 判断一致，`PROTOCOL.md:91`）。**不要等上游**：R2 并行准备 vendor 分支，若上游 PR 长期无响应，走本地 fork 验收门。
- **许可证/维护风险**：fork 后需跟踪上游安全修复、diff 保持小、把改动限制在 `third_party` 且用脚本固定基线版本；核心代码保持 MIT/BSD，不引入 GPL（brief.md 约束）。

### 3.3 替代路线成本/约束（[意见]，未实测）

| 路线 | 能解决什么 | 成本/约束 | 判断 |
|---|---|---|---|
| **io_uring**（https://man7.org/linux/man-pages/man7/io_uring.7.html） | 减少 socket/TUN read/write syscall 次数与延迟（multishot recv/provided buffers；TUN 走 read/write） | 需要内核支持且容器 seccomp 常禁用 io_uring；Go 无标准支持，需 raw syscall 或 cgo；只降 syscall，不消除 staging copy/65535B 池；与上游 device 接口仍需改造 | 中高成本、收益需先证明 syscall 占比（旧 1420 pprof sendmmsg 50% 但 Jumbo 不同）；放 R2 之后的实验分支，不先做 |
| **AF_XDP**（https://docs.kernel.org/networking/af_xdp.html） | 绕过内核网络栈收发外层 UDP，降低 per-packet 内核成本 | 需要 XDP program + UMEM/队列，绑定 NIC/驱动与队列，需要处理 ARP/路由/源地址、veth/容器与漫游兼容；复杂度极高、破坏性大 | 不适合作为默认实现；仅物理机/专用部署的可选实验，不在 M3 默认门 |
| **eBPF** | 可在 cgroup/socket 层做分类/统计/hook；不能替代用户态 WireGuard 加密数据面 | 仓库 docs 记录容器内 `BPF_PROG_TYPE_CGROUP_SOCK` 被拒 errno=22（`docs/rules.md:46-49` 附近），且需特权/内核版本；app 匹配已选择 cgroupv2 | 不作为数据面路线；可做观测/未来优化 |
| **TUN multiqueue**（`IFF_MULTI_QUEUE`，见 https://docs.kernel.org/networking/tuntap.html） | 多队列并行读/写，降低单 `readOpMu`/`writeOpMu` 竞争、增加并行度 | 需要多次 `open /dev/net/tun` + 每队列 fd，上游 `NativeTun`/`device` 只建一个读 routine 与单 TUN 对象；多队列与 per-peer 顺序队列（`RoutineSequentialSender/Receiver`，`device/send.go:477`、`receive.go:429`）交互复杂，单 TCP 流仍被 peer 顺序队列串行化 | 单流门（Jumbo p1）收益有限；多流/p4 可能有收益，需 fork；列 R3 可选实验 |
| **virtio-net header（vnet hdr）GSO/GRO** | 内核 TUN 已默认尝试开启（`tun/tun_linux.go:511-550`：IFF_VNET_HDR + TUNSETOFFLOAD TCP/UDP）；GSO 超级包减少读/写次数，GRO 合包写入 | 已由上游 CreateTUN 默认启用，woobeat 无开关/计数器（L3-7）；是否实际命中、对 8920 的影响未测；需注意容器内核/OrbStack 支持差异 **注意：实现中 TUN 侧 GSO/GRO 由 kernel 提供，需以实测确认启用** | **最便宜的先行验证**：R1 抓 offload 快照 + GRO/GSO env A/B + TUN drain 旋钮，再决定是否需要 fork 改 tun |
| **Smb/单拷贝优化（用户态）** | 减少 64KB 缓冲带来的 cache/内存带宽浪费、降低 GC 压力 | 需要改 device buffer 大小/池（fork）；风险是 UDP GRO/GSO 最大 64KB 超级包仍需大缓冲，需要分层/可变大小池设计 | 与 fork 同批做，优先级次于 TUN read copy 与 GRO split |

---

## 4. server / coord / DNS 规模分析

### 4.1 server nft 规则生成的 O(N²) 在哪（[读代码推断]）

- **函数与调用点**：
  - `writeServerIsolationDrops`（`internal/wg/server.go:347-385`）：对每个源 peer（N）构建 `own` map 并遍历全局 `order`（M 个唯一地址）拼 `dest`，复杂度 O(N·M)（每 peer 1 地址时 O(N²)）；输出 N 条 `iifname saddr {src} daddr {dest} drop`，每条含 O(N) 地址，脚本字节数 O(N²)（`nftAddrSet` `:434-439` 再次 `strings.Join` 复制）。
  - 调用链：`serverNftScriptForPeers`（`:198-234`）→ `applyServerNFTForPeers`（`server_linux.go:262-277`）；以及 `serverNftSignature`（`server.go:389-424`）重复 build `collectServerPeerAddrs`+`serverRelayRules`；`ServerTunnel.UpdatePeers`（`server_linux.go:177-197`）每次成员变更调用签名、变更时再渲染+执行 nft。
  - 启动/更新：`applyServerNFTForPeers` 先 `nft delete table inet woobeat_srv` 再 `nft -f -` 从 stdin 加载（`server_linux.go:264-272`）；每次成员变更全量重载，且 **delete→load 之间隔离 drop 缺失**（[读代码推断] 安全/性能双问题）。
  - 触发源：`handleRegister` 成功 `Created` 后在 handler 内 `OnChange`（`http.go:130-132` → `labctl/server.go:166-170` → `UpdatePeers`），因此新节点注册的 HTTP 尾延迟包含 wgctrl + nft 全量重载 + DNS 重建，且被 `t.mu` 串行化。
- 其他 O(N²)/O(N) 点：`appendUniqueAddr` 每 peer 内 O(k²)（`:181-188`，k 小可忽略）；`serverRelayRules` O(pairs)；`collectServerPeerAddrs` O(N)。
- **优化方向（[意见]）**：用 nftables 命名集合/verdict map 表达隔离，避免每源规则复制全量目的集合（例如为每个 peer 建集合 + 规则引用集合，或 `saddr @peer_i` + `daddr @peer_others` 的 map/集合复用；需用现有 server isolation e2e/单测验证精确集合语义，特别是重叠 prefix、fail-closed、relay 豁免）；`serverNftSignature` 与渲染共享一次 `collect` 结果；改为单次 nft 事务（flush table + 添加，或 `nft -f` 原子加载新表）消除 delete/load 隔离窗口；把 OnChange 从 HTTP handler 同步路径移出（异步 coalesce，但要保证“注册返回前 peer 已生效”的现有契约——需先读测试/文档确认，不能静默破坏）。
- **压测设计（[意见]）**：N = 1/10/100/500 peers × 每 peer 1 /32、每 peer 多 prefix、含 v6、relay paired；指标：`serverNftScriptForPeers` 渲染 ns/bytes、nft apply ms、内核规则集条目/内存（`nft list ruleset`）、注册 p50/p95、UpdatePeers p50/p95、隔离 e2e 正确性。目标建议：N=100 时渲染 <5ms、apply <50ms、规则集元素线性（O(N)）且隔离测试全绿；G-L5 门（`PROTOCOL.md:84-85`：drop-rule count ratio ≤0.1 vs baseline、无吞吐回归）先跑同轮基线再锁定。

### 4.2 snapshot / coord 规模（[读代码推断]）

- **序列化/缓存路径**：`Registry.SnapshotJSON`（`registry.go:763-776`）缓存 `json.Marshal(snap)` 直到 `invalidateSnapshotLocked`（`:778-783`），这是好的；`buildSnapshotLocked` 缓存（`:792-852`）只在失效后重建/排序；**但** `Snapshot()` 每次深拷贝（`:748-752,854-875`），`handleSnapshot` 每次 3 次锁（`http.go:147,141-145,153`），`Authenticate` O(N) 且与写持同一 `r.mu`（`registry.go:721-743`），`persistState` 锁内 `MarshalIndent` + `f.Sync` + dir `Sync`（`:290-343`）。`SetNodeEndpoints`/`SetNodeObservedEndpoints` 每次变更 full clone + full persist + invalidate（`:636-718`），server `reportObservedEndpoints` 每 30s 对每个 peer 各调用一次 `SetNodeObservedEndpoints`（`cmd/labctl/server.go:244-270`）→ N peers 产生 N 次全量 fsync/30s（且期间持全局锁）。
- **客户端侧**：`Client.Poll` 默认 10s；N 个客户端产生 N/10 QPS 到 `GET /v1/snapshot`，服务端每个请求 O(N) 认证 → 服务端总 O(N²/10s)；200 响应时客户端 `io.ReadAll`（上限 8MB）+ JSON + `SaveCachedSnapshot` 文件写（`client.go:232-253`）；快照体积 O(N)（Peers 数组 + DNS map；endpoints 开启时还要加 Endpoints/ObservedEndpoints）。
- **优化方向（[意见]）**：认证用 hash 索引（token hash 做 map key，仍用固定长度 hash；常量时间比较语义保留在 hash 后）、读路径用 RWMutex 或快照代际（读不阻塞读，只有 version 变化才换快照）、合并锁获取（一次拿 etag+json/认证）、`persistState` 用紧凑 JSON（schema 兼容）并在锁外 marshal/写/fsync（仅提交指针+version 在锁内，保证崩溃恢复顺序）、coalesce server observed endpoints 更新为单次批量提交；`Snapshot()` 返回不可变缓存或按需 copy-on-read 减少深拷贝。**注意状态文件兼容与持久性契约不得降级**（见 §6），任何异步/coalesce persist 需保留“返回成功后崩溃可恢复”的语义或在文档明确允许窗口。
- **压测设计（[意见]）**：N = 10/100/500/1000 peers；负载：(a) 稳态轮询 QPS = N/PollInterval（10s）到 200 QPS；(b) 200/304 比例（版本变化率 0/1%/10%）；(c) 突发注册 N 次、端点上报 N 次、admin 查询；(d) 快照大小/序列化 ns/内存。指标：GET 304/200 p50/p95/p99、注册/端点更新 p95、fsync 次数与锁等待、快照字节数。目标建议：N=500 稳态 poll 200 QPS 时 p95 <5ms（304 路径）、单次注册 p95 <500ms（含 wgctrl/nft 异步化后）、无 O(N²) 增长；先在 R1 用同机压测固定基线后可给硬门（不要把建议数字当已测得）。

### 4.3 DNS 规模与压测（[读代码推断] + [意见]）

- **转发热路径**：UDP 快路径在单 goroutine（本地/cache hit）；miss 进 64 worker/256 queue（队列满阻塞读循环）；`forwardPlain` 每查询新建 UDP/TCP socket（`transport.go:50-77`）；DoT 每 upstream 单连接串行（`152-180`）；DoH 每查询新 Transport/TLS（`182-219`）；服务端 authoritative 完全无转发缓存且每查询新建 conn（`authoritative.go:447-487`）；`decision` 与 `onDNSResolve` 各自线性扫 rules；nft observer 同步 exec nft（`policy_linux.go:414-445`）；回复被 `ExtractAnswerIPs` 解析两次（observer + maybeCacheReply）；cache key 每次分配字符串，满 4096 整表清空。
- **优化方向（[意见]）**：上游连接池/复用（plain UDP socket 池或每 upstream 长连接，保持 mark/路由语义；DoH 常驻 Transport + keep-alive；DoT 多连接池替代单连接锁）；miss 路径避免重复 ParseQuery/ExtractAnswerIPs；cache key 规范化一次、避免命中路径 ToLower 分配（qname 解析时已小写）、LRU/TTL 清理替代整表清空；observer 的 nft 更新合并为一次进程/批量脚本（v4+v6 同脚本）或 nftables 常驻连接/批量事务（**必须保持“DNS 回复前 sets 已生效”语义**，`docs/rules.md:39-44`，不能简单改异步）；authoritative 增加受限转发缓存（遵循 TTL/负面缓存小心语义）；UDP 快路径若需多核扩展可多 socket/SO_REUSEPORT 或 shard 读（需先实测单核上限，避免无证据改造）。
- **压测设计（[意见]）**：基准工具：本地 UDP DNS 压测（固定 query 集含 cache-hit/miss、A/AAAA、大小写、TTL=0、NXDOMAIN、truncated TCP fallback），并发 1/64/256；场景：(a) local authoritative 命中；(b) split-DNS cache hit；(c) cache miss → 本地固定上游（plain UDP/DoT/DoH）；(d) 规则 0/10/100 域名；(e) 新域名首次解析（含 nft observer）。指标：QPS、p50/p95/p99、错误率、丢包、CPU/并核、observer 延迟、上游连接数。对标物：必须定义同机同上游固定版本 dnsmasq/unbound（P5 §3.3 #4，`DNS-COUNTERPART=undefined`；建议 M3 固定版本并记录配置）；目标建议（先测后锁）：cache hit p95 <1ms、5k QPS 0 丢包且 CPU 随 QPS 近线性；首次 miss（带 observer）p95 <50ms 且对上游 RTT 增量可分解；100 规则 MatchDomain 不使 cache-hit 退化 >5%。

### 4.4 规则引擎与其他控制面规模（[意见]）

- rules：目标 0/10/100/500 规则 × 匹配/不匹配 × kernel/userspace；带载包长 64/512/1400/8920；指标：规则开销 ≤5%（G-RULES-5 扩展 100 条）、per-packet 吞吐/延迟、DNS MatchDomain 延迟、nft observer 首解析延迟。消除 DNS 路径双 Match 扫描。
- 控制面：server `reportObservedEndpoints` 30s 批量提交；`carrier_userspace.Status` 的 IpcGet 解析仅在 1s direct tick/状态查询发生，多 peer 时可缓存/增量；客户端 Poll 304 路径已轻，但 200 路径与 `UpdateLocalRecords` 重建 O(N)。

---

## 5. M3 性能 waves 建议

原则：每波一个可回滚 PR（或实验分支），验收必须是 **同轮黑盒 ≥95%**（同轮同机同路径同包长同工具，原生 kernel WireGuard 客户端为 95% 门），IT/FAIL/blocked 如实记录，不降门不美化（`plans/2026-12-18-m3-perf.md:21-24`、`PROTOCOL.md:73-93`）。

| Wave | 目标 | 范围（文件/面） | 验收门（同轮黑盒 + 诚实记录） | 预估收益/风险（[意见]） | 依赖 |
|---|---|---|---|---|---|
| **R1 基线、归因与压测面补齐** | 把“未知”变成数字：Jumbo/1420p4 瓶颈归因，补齐规则 100/小包/反向/DNS/coord/server 规模基线 | `experiments/perf-race-2026-12-16/scripts/**`、PROTOCOL.md、临时 pprof/观测（不改产品语义）；优先用现有 env 旋钮与 go bench | 同轮 Latin-square 全矩阵基线：kernel p1/p4/jumbo、userspace p1/p4/jumbo；A/A floor 记录；每腿 pprof/syscall/alloc/offload/drain 计数快照；新增 DNS/coord/server 压测脚本与基线；所有数字落 evidence 根 | 收益：决定后续投资，避免盲改；风险：低（只测不改）；注意机器串行 flock | 无 |
| **R2 TUN/device 路径与 fork 决策（最高杠杆）** | 消除 TUN staging copy / 不合理 65535B 池 + 提供调优面（先上游小 PR，后 vendor fork） | 上游候选补丁：`tun/tun_linux.go` headroom 零拷贝读；`device/{device,pools,receive,send}.go` options/pool/buffer class；woobeat `device.go`/tun 包装接线；fork 隔离在 `third_party` + replace（需显式决策改 go.mod/go.sum） | userspace：**G-USERS-JUMBO-95 ≥95%**、**G-USERS-95[m1420-p4] ≥95%**、m1420-p1 不回归 >A/A floor；CPU-s/GiB 不升；go test/-race/golden 全绿；环境/binary sha256 入证据 | 收益：直接瞄准 47.8%→95%（估需 >2×，单 TUN copy 未必够，需 R1 证据决定是否含 pool/slab）；风险：中高（fork 维护、内存/buffer 大小正确性、GSO/GRO 边界）；先做 R1 后仅合入有收益项 | R1（pprof 证据） |
| **R3 Userspace Bind 收口 + 端到端拷贝优化** | 用 R2 新 API 做 RX slab/GRO 拆分优化；补齐 connected IPv6、per-peer endpoint 注销、路由精确清理；可选 REUSEPORT/多队列 | `internal/wg/bind_linux.go`（+测试）、`device.go` 桥接、可能 `conn/device` 新接口；`WOOBEAT_UDP_*` 旋钮默认保持 | Jumbo/1420 p4 门保持 ≥95%；CPU/alloc microbench 不回退；per-peer endpoint 路由变化测试；多 peer/IPv6 诊断腿；`m2-perf-verdict` 中 blocked 项解除需有证据 | 收益：Jumbo 若 R2 不够则 R3 补（RX GRO copy、endpoint arena 回收）；风险：中（API/并发、endpoint 生命周期正确性）；REUSEPORT 收益无数据，列为可选尾项 | R2 API/证据 |
| **R4 内核路径守住门 + 规则 0/10/100 扩展** | 保持 kernel 三门 ≥95%；规则 10/100 开销 ≤5%；消除 DNS observer 每域名 exec nft 的同步延迟；修复 server nft O(N²) 与 reload 窗口 | `internal/wg/policy_linux.go`（nft 批处理、watcher 调优）、`policy_nft.go`、`server.go`/`server_linux.go`（集合化规则、原子 reload、签名共享；注意产品代码只读约束仅约束本研究报告 lane，实施 lane 需 owner）、`internal/rules` 双扫描消除 | G-KERNEL-95 三格保持 ≥95%；G-RULES-5 扩展到 rules=10/100（1420/8920）≤5%；规则命中路径与小包诊断；server N=100 隔离 e2e 全绿、nft 规则集/渲染规模近线性；nft reload 原子（无隔离空窗） | 收益：高工程性价比（DNS 首解析与 server 规模直接改善；kernel 已是门内主要做稳健性）；风险：中（nft 语法/语义、规则顺序/golden 测试、原子 reload 兼容） | R1（规则/render 基线）、server/DNS 压测面 |
| **R5 DNS / coord / server 规模优化** | 定义 DNS 对标与目标；连接池/缓存/观测优化；coord O(N) 认证与锁内 fsync 优化；server register/endpoint 热路径解耦 | `internal/dns/{server,cache,transport,authoritative,wire}.go`、`internal/coord/{registry,http,client}.go`、`cmd/labctl/{server,up}.go`、`policy_linux.go` observer 批处理 | DNS：同机同上游 dnsmasq/unbound 对标与 QPS/p95 门（先 R1 定）；coord：N=100/500 压测 p95 目标、无锁内长 fsync、状态文件崩溃恢复测试、ETag/304 语义不变；server：N=100 update/隔离门 + L5 门（`PROTOCOL.md:84-85`）；功能/单测/安全测试全绿 | 收益：大规模部署可用性/尾延迟，DNS cache-hit qps 提升；风险：中（DNS 语义/预回复 observer 顺序、coord 持久性/状态兼容、并发正确性） | R1 压测基线；R4 server nft 若共享文件需排期互斥 |
| **R6 方法论收口与跨平台** | 补 P5 剩余维度：物理 NIC/VPC/WAN、netem、小包/UDP/双向、带载延迟、macOS 真 utun（有环境则测，无则 blocked）、跨机对比 | harness/文档/experiments；不改变产品门定义 | 每格有同轮/同环境证据或明确 blocked；无证据组合不得用于 95% 裁决（P5 §4/§5）；macOS 真 utun 门若环境不可得如实 blocked | 收益：把“仅单机 veth 成立”明确边界；风险：低（测量）/环境受限 | R1（工具）、其余 wave 可并行诊断 |

**依赖顺序**：R1 →（R2 → R3）∥（R4 → R5）→ R6；R4 与 R2/R3 文件基本互斥（wg bind/tun/device vs kernel policy/server/rules/dns/coord），可并行但 bench 必须串行 flock（`PROTOCOL.md:24-28`）。每个 wave 结束先跑本 lane suite（显式 `--base-dir`，`PROTOCOL.md:108-113`），最终 final 同轮复跑四格并单独列出 Jumbo 门（`PROTOCOL.md:79-80`）。

**最先该做的 3 个便宜决定性实验（[意见]）**：
1. **Jumbo pprof 归因**（无产品代码改动；临时 build 或测试入口采 `runtime/pprof` CPU/allocs/goroutine/syscall 计数）：同一轮 userspace 8920-p1（wu/wu-base/knat）抓 profile，分解 crypto、TUN read/write syscall、TUN copy、bind GRO split/copy、socket sendmmsg/recvmmsg、GC/alloc；同时记录 `offload-*` 快照。结果直接决定 R2 fork 是否必须、改 tun copy 还是 pool。
2. **现有 env 旋钮矩阵 A/B**（零代码）：同一 binary 分别以 `WOOBEAT_TUN_DRAIN=16/64/128`、`WOOBEAT_UDP_GRO=0/1`、`WOOBEAT_UDP_GSO=0/1`（`tun_linux.go:51-80`、`bind_linux.go:58-62,337-338`）跑 8920-p1 与 1420-p1/p4 同轮 Latin-square；确认 drain 填满率/offload 实际命中，排除“改错旋钮”的风险。
3. **DNS 首解析与 nft observer 成本分解**（微基准/临时压测，不改语义）：测 cache-hit vs miss、本地 authoritative 命中、首次域名解析（同步 `onDNSResolve` 含两次 `nft` exec）的 p50/p95/QPS；同时对 server `RenderNFTPolicy` rules 0/10/100 的既有 bench 与 `serverNftScriptForPeers` N=10/100 做脚本规模/耗时微测。一次性量化 R4/R5 的收益上限，决定先做 observer 批处理还是 DNS 连接池。

---

## 6. 强约束（性能优化不得破坏的红线）

> 与 R3 lane 输出互为补充：本节列出性能视角必须守住的现有契约；R3 的安全/约束审计若有更严格条目，以更严格者为准，任何优化不得以降低隔离/兼容/诚实记录为代价。

### 6.1 默认隔离与 opt-in

- **peer 默认隔离 fail-closed**：server forward 链 drop 规则是默认行为；LAN direct 仅四开关同时开启才 opt-in（`docs/coord.md:178-188`）；hub relay `server.coord.relay-pairs` 默认空/默认关，仅白名单对且仅 server nft forward 生效，未知/重复名字 fail-closed（`docs/coord.md:127,239-284`；`internal/wg/server.go:282-333` 注释与实现）。优化 server nft 生成/集合化不得改变任何 (src,dst) 语义，尤其重叠 prefix、relay 豁免、删除节点同名继承语义；必须有隔离 e2e/单测覆盖。
- **DNS 隐私与泄漏**：`dns.redirect` 为 opt-in；DNS observer 必须同步在回复前把解析结果写入 nft sets/路由（first-packet race 契约，`docs/rules.md:39-44`、`internal/dns/server.go:465-471`）；缓存命中不重复触发 observer（`:424-431`）；日志不打印明文查询域名，只保留聚合计数器（`docs/rules.md:81-83`）。
- **平台边界不静默降级**：server 仅 Linux + kernel carrier，darwin 报错退出不降级 userspace（`docs/server.md:3,49-57`、`server_linux.go:33-35`）；darwin `carrier: kernel` 明确 `ErrUnsupportedCarrier`（`carrier.go:111-118`）；darwin app 规则无 Network Extension 明确失败（`docs/rules.md:60-70`）。性能改造不得引入“失败自动改走另一载体”。

### 6.2 协议/配置/状态兼容

- **WireGuard 协议与数据面语义不变**：不自创协议/不改密码套件（`brief.md` 决策）；UAPI/config YAML schema、MTU 范围 `1280..9000`（`config/types.go:73-89`）、carrier 解析（`types.go:262-287`）不改变默认。
- **固定常量/外部契约**：fwmark 0x51820/0x51821/0x51822/0x51823、PolicyRouteTable 51820（`carrier.go:18-34`）、客户端 nft 表名 `woobeat`（`policy_nft.go:15`）、server 表名 `woobeat_srv`/接口 `woobeat-srv`（`server.go:21-26`）、iptables/nft 规则顺序 first-match-wins 与 client golden 逐字节输出（`policy_nft_golden_test.go` 引用见 L1 报告）不得随意变化；bench 的 native fwmark parity 0x51820 必须保留（`PROTOCOL.md:60-65`）。
- **状态文件与持久化**：`/tmp/woobeat-state.json`、`/tmp/woobeat-server-state.json`（含 `kind`、ip_forward 原值、NAT 表名等）与 `coord.state-file` JSON 字段/格式要向后兼容（`docs/server.md:10,35`、`docs/control-api.md:139-166`、`docs/coord.md:94-107`）；coord `version` 单调递增、令牌/bootstrap 语义与持久化成功后才对外生效的契约（`registry.go:484-500`）不得削弱；优化写路径（紧凑 JSON/合并/异步）必须保证崩溃恢复等价并有测试证据。
- **快照/ETag/注册协议**：`GET /v1/snapshot` 的 ETag/304、`POST /v1/register` 响应、`PUT /v1/endpoints`、admin API、TLS 固定指纹与 loopback-only http 限制（`docs/coord.md:30-84`、`docs/control-api.md`、`client.go:61-99`）不变；snapshot 字段（peers/DNS/endpoints/observed_endpoints 的 expose/direct 开关语义，`registry.go:805-852`）不变。
- **依赖/许可**：核心 MIT/BSD 可闭源，GPL 仅隔离适配或对照（`brief.md`）；当前 `go.mod` x/net v0.39.0 等固定（`m2-perf-audit:7`），fork/replace 需专门决策，默认不新增依赖；不得把产品代码改动混进本研究报告 lane（本 lane 只写报告）。

### 6.3 测量与验收纪律（不得造数字）

- **同轮黑盒**：只允许同轮同机/同容器/同服务端/同路径/同 MTU/同包长/同工具的交错比值；跨轮绝对值不拼表（`PROTOCOL.md:30-45`；M2 verdict 环境注记 `m2-perf-verdict:9`）；M1 VOID 轮（`m2-perf-audit:6`）永不引用。
- **门与噪声**：`G-KERNEL-95`、`G-USERS-95`、`G-USERS-JUMBO-95`（单独判定、不平均、不被 kernel 掩盖）、`G-RULES-5`（≤5%）、`G-AA`（floor `max(|AA|,1%)`，未超 floor 一律 INCONCLUSIVE）、`L4-QPS`（≥1.05 且 >AA floor、p95 回退 ≤5%）、`L5-NFT-RULES`（drop-rule count ratio ≤0.1）、`L5-THROUGHPUT`（N=1/10/100 无超 AA floor 回退）按 `PROTOCOL.md:73-85` 执行；不降门、不美化、FAIL 如实记录。
- **blocked 记号**：`PHYSICAL-NIC=blocked`、`PACKET-64K=blocked`、`DARWIN-REAL-UTUN=blocked`、`SLAB-RX=blocked`（决议前）、`DNS-COUNTERPART=undefined`、`CACHE-OFF=blocked`、`L5-COORD-SNAPSHOT=blocked-manual` 等必须原样 record，不得用模拟/其他路径冒充（`PROTOCOL.md:87-93`）。
- **证据与口径**：M2 起验收必须显式 `--base-dir`/`--base-bin`（否则只是 A/A，`PROTOCOL.md:108-113`）；每腿证据落 `experiments/perf-race-2026-12-16/<LANE>/<run-id>/`、不覆盖旧证据；同机 flock 串行、不并行 bench（`PROTOCOL.md:24-28`）；CPU 主指标 cgroup v2（`PROTOCOL.md:46-58`）；binary sha256/provenance 缺失时该轮不得作门证据（audit §5-9）；残留进程需标记可疑（audit §5-10）。本 lane 自身禁止跑 bench/docker/长命令，仅静态读码与引用既有证据。

---

## 附：主要证据文件/行号索引

- 现状门：`experiments/perf-race-2026-12-16/final-integration/20261217T042821Z-Juns-MacBook-Pro-2/REPORT.md:13-30`
- M2 userspace 结论：`experiments/perf-race-2026-12-16/L2-userspace-bind/20261218T052208Z-Juns-MacBook-Pro-2/REPORT.md:13-30`；`experiments/m2-perf-verdict-2026-12-18.md:3-10`
- L1 规则渲染微基准/优化：`experiments/perf-race-2026-12-16/L1-kernel-policy/REPORT.md:3-35`
- M2 L2/L3 实现与 blocked：`experiments/m2-perf-l2-2026-12-18.md`、`experiments/m2-perf-l3-2026-12-18.md:20-51,73-78`
- P5 方法论缺口：`~/.notebook/project/gjuoun/woobeat/research/2026-12-16/perf-gap/p5-methodology-gaps.md:102-116,119-210`
- PROTOCOL 门/blocked/M2 增补：`experiments/perf-race-2026-12-16/PROTOCOL.md:30-93,95-131`
- 上游源码根：`/Users/junguo/go/pkg/mod/golang.zx2c4.com/wireguard@v0.0.0-20261024220952-b3bc704ef0ee/`（`conn/conn.go:28-75`、`device/receive.go:28-34,86-122,374-530`、`device/send.go:206-310`、`device/pools.go:12-66`、`device/device.go:284-339,484-505`、`device/sticky_linux.go:27-35`、`tun/tun.go:14-51`、`tun/tun_linux.go:49-50,335-370,395,451-476,511-550`、`tun/offload_linux.go:434,471,497,856-963`）
- 关联计划草案：`~/.notebook/project/gjuoun/woobeat/plans/2026-12-18-m3-perf.md`
