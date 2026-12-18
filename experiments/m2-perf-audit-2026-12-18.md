# M2-W1 perf 审计：P6 L2(userspace Bind) / L3(TUN/device) 待办对照

- 日期：2026-12-18
- 性质：只读审计，不跑 bench、不改产品代码；本文件是唯一写出物。
- 依据：P6 计划 `~/.notebook/project/gjuoun/woobeat/research/2026-12-16/wave4-direct/p6-perf-race-plan.md` §1.1(L2/L3)、§3.3/§3.4、§5.1；其上游差距清单 `research/2026-12-16/perf-gap/p4-linux-userspace-bind-counterpart.md` §4 第 1–9 项。
- M1 证据基线：`experiments/perf-race-2026-12-16/final-integration/20261217T042821Z-Juns-MacBook-Pro-2/REPORT.md`（同轮中位数：`G-KERNEL-95` 三 cell PASS、`G-RULES-5` PASS、`G-USERS-JUMBO-95[j8920-p1]=47.8% FAIL`、`G-USERS-95[m1420-p1]=97.88% PASS`、`G-USERS-95[m1420-p4]=92.64% FAIL`，overall FAIL）。同目录 `20261217T033822Z-*/VOID.md` 一轮因 `docker exec` 无 `-i` 致隧道未建，已作废，不引用其数字。
- 代码基线：`go.mod:8` x/net v0.39.0；wireguard-go `golang.zx2c4.com/wireguard v0.0.0-20261024220952-b3bc704ef0ee`（无 `vendor/` 目录，下文上游行号指该模块缓存内同版本文件）；woobeat 热路径文件见各行引用。

## 0. 结论先行

- **L2 大半已在 M1 落地**：SO_RXQ_OVFL 采集、equal-tail 内核门限规避、per-batch endpoint arena、GSO iovec 零拷贝发送、connected IPv4 快路径均已实现并有单测；剩余缺口是「暴露/开关/路由监听」而非采集本身。
- **L3 的 Linux TUN 读批处理已实现**（zero-wait drain=16），但写路径仍是透传、上游 staging copy 与 65535B 设备池未动；这些都卡在 wireguard-go `conn.Bind`/`tun.Device` API（P6 §5.1 `SLAB-RX=blocked`），不 fork 则无解。
- **Jumbo 47.8% 的归因目前测不出**：harness 缺方向拆分、offload 状态、overflow 读出与 drain 计数（见 §5）。M2 应先补 harness 归因面，再谈优化开关的 A/B。
- **派工按文件互斥、串行集成**：建议 M2-L2（独占 `bind_linux.go`）、M2-L3（独占 `tun_*.go`/`device.go`/`carrier_userspace.go`）、M2-P0（独占 `scripts/**`），顺序 P0 → L2 → L3 → final 复跑；fork/slab 另立决策项，不进本轮并行 lane（见 §3）。

---

## 1. L2 userspace Bind 逐项对照（P4 §4 第 1–9 项 + P6 §1.1 L2 行）

| # | 待办（原计划） | 判定 | 证据（文件:行） | 风险/备注 |
|---|---|---|---|---|
| L2-1 | RX GRO + recvmmsg 批量接收；GRO 解包零拷贝 slab | **部分** | GRO 开启：`internal/wg/bind_linux.go:262-266`（kernel≥5.12）；回读探测：`:290-305`；`ReadBatch` 批量读（Linux 下 x/net 走 recvmmsg，`golang.org/x/net@v0.39.0/internal/socket/socket.go:258`、`sys_linux.go:14`）：`bind_linux.go:490,505`；GRO 开时只读 2 个尾部 slot：`:487-490`；解包逐包 copy：`:797`（`splitCoalescedMessages`） | 批量与 GRO 已与 stock 持平；**零拷贝 slab 未做且 blocked**：上游 `conn.ReceiveFunc func(packets [][]byte, sizes []int, eps []Endpoint)`（模块 `conn/conn.go:28`）无 slab/offset 描述符，必须改 `conn.Bind` API（fork 或上游变更），P6 §5.1 已标 `SLAB-RX=blocked` |
| L2-2 | TX sendmmsg 批量 + GSO/iovec 合包 | **已实现** | `Send` GSO 分支：`bind_linux.go:649-651`；iovec 零载荷拷贝合包（只 append buf 引用）：`:735,753`；`UDP_SEGMENT` 设置：`:835-848`；分片上限 64：`:52,721`；`WriteBatch` 循环补写：`:682-693`；EIO 自动禁用 GSO 并以 `ErrUDPGSODisabled` 返回：`:652-677,919-925` | 无载荷 copy 已达 Tailscale 形态；仅 offset 前置头空间（Tailscale 的 `Send(bufs, ep, offset)`）无对应 API，本 lane 不需要 |
| L2-3 | `SO_RXQ_OVFL` 丢包遥测 | **已实现（采集）/ 部分（暴露）** | setsockopt：`bind_linux.go:250`；OOB 预留：`:61,172,182`；cmsg 解析：`:852-871`；wrap-safe 累计 tracker：`:118-146`；仅尾消息采样 observe：`:494-498,509-513`；对外 getter `RXQueueOverflows()`：`:541-545`。单测：`bind_linux_hotpath_test.go:191,362,395` | **仓内无生产调用方**（仅测试引用），`carrier_userspace.go` 的 `Status` 不读它，harness 也读不到每腿 delta；尾采样在 GRO 多消息时只看最后一条 cmsg，计数为下界 |
| L2-4 | UDP GSO equal-tail 内核规避（`neverGSOEqualTail` sentinel） | **已实现（内核门限版）** | sentinel 定义：`bind_linux.go:62-66`；合包预留与追加 1B 尾：`:708-768`（`coalesceMessagesIovecEx`/`finishGSOBatch`）；仅当内核 7.0.0–7.1.4 启用：`:968-979`。单测：`bind_linux_hotpath_test.go:84,451` | 与 Tailscale 的差异：Tailscale 可手动 knob 且 `batch<8` 不做 GSO，本实现无手动开关、小批等长仍合包+sentinel；M1 final 容器内核 `7.2.12-orbstack` 不在触发范围，该路径在 47.8% 那轮未生效（也未增加开销） |
| L2-5 | RX 热路径 per-packet endpoint 分配消除 | **已实现（arena 替代 cache）** | 每批一次 arena 分配：`bind_linux.go:516-537`（`make([]linuxEndpoint, numMsgs)`，源码注释说明 endpoint 会逃逸到 peer 故不能同步池化复用）；src 字节内联 `srcBuf`：`:148-152,888-905`；单测锁定 ≤3 allocs/64 包批：`bind_linux_hotpath_test.go:315-338` | 非原计划的单元素 cache 复用方案（逃逸语义不允许）；arena 随包数线性增长且被 peer 长期持有，无回收点，属结构性保留 |
| L2-6 | msgs 池化与 per-batch 清理成本 | **已实现** | TX/RX 双池：`bind_linux.go:111-112,167-186`（OOB 含 overflow 空间）；`putSendMessagesUsed` 只清已用项：`:444-456`。单测：`bind_linux_hotpath_test.go:339` | 旧测试助手 `bind_linux_test.go:40` 的 OOB 构造未含 `overflowControlSize`，只是测试侧滞后，不影响生产池 |
| L2-7 | connected UDP 快路径（含 IPv6） | **部分** | IPv4 已实现：单静态 peer 才启用 `bind_linux.go:69-76`；`ensureConnected4`：`:551-591`；`Send` 门控：`:623-629`。IPv6 与多 peer 走 unconnected：`:604-610,630-644` | 目标变更即 AF_UNSPEC 断开并**永久**退回 unconnected（`:581-590`），漫游 peer 无恢复；IPv6 静态单 peer 是否有同类收益无数据、harness 无 IPv6 腿（见 §5） |
| L2-8 | sticky pktinfo + 路由变化监听（route listener 清 src） | **部分** | pktinfo 收发已实现：`bind_linux.go:253-258,873-917`；`ClearSrc`：`:215-219`。但路由监听**未做**：上游 pinned 版本 `device/sticky_linux.go` 的 `startRouteListener` 仅对 `*conn.StdNetBind` 启动且断言 `*conn.StdNetEndpoint`，woobeat 在 `internal/wg/device.go:30` 传入自有 `*linuxBind`，永不启动；woobeat 侧 `bind_linux.go` 无任何 netlink 路由订阅（无 `RTMGRP`/订阅代码） | 路由变化时旧 SrcIfidx 不会被清，可能用过期源地址发包直至重握手换 endpoint；补法只能在 woobeat 侧自建 netlink 监听 + 调用 endpoint `ClearSrc`，或等上游给通用接口（见 §3 M2-L2 待办） |
| L2-9 | 多 socket `SO_REUSEPORT` + flow 固定 | **未做（可选）** | 每地址族单 socket：`bind_linux.go:321-359`；`listenConfig` 无 REUSEPORT：`:239-274`；`Send` 按地址族选 socket：`:593-610` | 纯 bind 内可做多 UDPConn 组（按 dst flow 选 socket），不需 fork `MultiSocketBind` API；但收益无实测依据（P4 §4#6 仅指 Syscall6 热点），且多 receive routine 与设备队列交互需验证，列为可选尾项 |
| L2-10 | GRO/GSO 运行期开关 + rebind | **未做（部分：EIO 自降级）** | 全仓无 env/knob 读取（`bind_linux.go` 内无 `Getenv/LookupEnv`）；GRO 在建 socket 时恒开（`:265`），offload 只在 Open 时探测一次（`:343,352`）；GSO 仅 EIO 后置位禁用且不自动恢复（`:652-661`） | 实验 A/B 只能靠重编二进制变体；harness 的 base/cand 双二进制恰好能支撑开关 A/B，但同一轮多旋钮矩阵需多二进制，见 §5 |

> 已有基础项（非缺口）：`SO_RCVBUF/SNDBUF` 7MiB+FORCE（`bind_linux.go:245-248`，与 stock/Tailscale 一致，P4 已注记调大已测过放弃）；`SetMark`/SO_MARK（`:402-425`）；Send 状态原子无锁快照（`:108,598`）。

## 2. L3 userspace TUN/device 逐项对照

| # | 待办（原计划） | 判定 | 证据（文件:行） | 风险/备注 |
|---|---|---|---|---|
| L3-1 | TUN 读批量（Linux） | **已实现（drain=16 非 128）** | 强制包装：`internal/wg/tun_linux.go:31-38,175`（`wrapCoalescingTUNForced(tdev, linuxCoalesceBatchSize=16, 0)`）；零等待读逻辑：`internal/wg/tun_coalesce.go:147-186`，额外槽位先 `poll(2)` 再读：`:188-206`，poller 复用实现：`internal/wg/tun_coalesce_unix.go:16-49`；广告 BatchSize 仍取上游 128 保 GSO 拆分不截断：`tun_coalesce.go:108-118` | 上游 `NativeTun.Read` 非 GSO 时一包一 syscall 且经 `readBuff` 中转 copy（模块 `tun/tun_linux.go:451` 起 `Read`/`handleVirtioRead`），wrapper 每个额外包多一次 poll+read；drain 上限 16 与设备 `IdealBatchSize=128` 不齐，8920 大包场景下能否填满 batch 取决于队列深度，无计数可证（见 §5） |
| L3-2 | TUN 写批量 | **部分（透传）** | woobeat 包装层纯透传：`internal/wg/tun_coalesce.go:127-129`。批量合包实际由上游完成：`NativeTun.Write` 的 GRO 表把多元素合为超级包（模块 `tun/tun_linux.go:335` 起、`tun/offload_linux.go:856` `handleGRO`），其余路径逐包 `tunFile.Write` | woobeat 无 writev 向量化写入、无包数上限控制；8920 下若上游 GRO 不合包（如异长 UDP），写 syscall 数=包数，此路径无 woobeat 侧可控旋钮 |
| L3-3 | TUN/设备层拷贝与缓冲池（slab/小包池） | **未做（blocked）** | 设备池仍为上游形态：每元素 `[65535]byte`、无上限 WaitPool（模块 `device/pools.go:51-60` `PopulatePools`、常量 `device/queueconstants_default.go` 的 `MaxSegmentSize=(1<<16)-1`）；`device.New` 仅透传 tun+bind（`internal/wg/device.go:29-36`），无池参数入口 | 8920 MTU 仍按 65535B 预分配元素；引用计数 slab/小包池需 fork device API（P6 §5.1 `SLAB-RX=blocked`），与 L2-1 同一阻塞项 |
| L3-4 | `device.New` 批处理/并发调优面 | **无调优面（现状即上游固定）** | `internal/wg/device.go:30`：`device.NewDevice(tdev, newBind(conf), logger)` 无 options；上游 `NewDevice` 固定队列与 NumCPU 工作池（模块 `device/device.go:284` 起），其 `BatchSize()` 取 bind 与 tun 的较大值（模块 `device/device.go:332-339`） | 任何队列深度/worker 数调整都需 fork 上游；本轮可动的只是 wrapper 对外广告的 BatchSize（谎报有截断 GSO 拆分风险，`tun_coalesce.go:103-107` 已注记） |
| L3-5 | `carrier_userspace` 与可观测性衔接 | **部分** | 仅状态/更新面、无数据面逻辑：`internal/wg/carrier_userspace.go:30-74`（`Status` 解析 IpcGet）、`:88-115`（`UpdatePeers`）；`Device` 结构体不保留 bind 句柄（`internal/wg/device.go:20-24`），carrier 无法读到 L2-3 的 `RXQueueOverflows()` | 要暴露 overflow/endpoint 统计，必须先改 `device.go` 的 `New` 保留 `*linuxBind` 并加 getter（跨 L2/L3 接口，见 §3 串行约束） |
| L3-6 | darwin coalescing（batch=2 自适应） | **已实现（域外）** | `internal/wg/tun_darwin.go:23-35,70`（batch=2、25µs 突发自适应窗，均标注 fakeTUN 数据、无 root 真 utun） | 与 Linux Jumbo 95% 门无关；`DARWIN-REAL-UTUN=blocked` 不变，M2 不应派工于此 |
| L3-7 | `openUserspaceLinux` 建 TUN 参数（offload/队列长度等） | **部分** | 仅 `tun.CreateTUN(name, mtu)` + 包装 + 地址/Up：`internal/wg/tun_linux.go:167-200`。IFF_VNET_HDR、`TUNSETOFFLOAD`（TSO/USO）、batchSize=128 全由上游 `initFromFlags` 决定（模块 `tun/tun_linux.go:525-550`），woobeat 无旋钮 | `txqueuelen`、TUN offload 开关、队列数均不可控；如需 A/B 必须绕过上游 `CreateTUN` 自建 fd，属新面 |
| L3-8 | 批量读写 syscall 下限（readv/writev/io_uring） | **未做** | TUN fd 读走普通 `Read`（wrapper 复用上游 `:163,194,215`），写走上游单 fd 写循环；无 `readv`/io_uring 代码（`internal/wg/tun_coalesce*.go`、`tun_linux.go` 全文检索无） | Linux TUN 无天然多包 read syscall（除 GSO 超级包拆分外），向量化收益主要在写侧 writev 合并多元素一次入队；可评估但需改 wrapper `Write` 自行 writev，绕开上游 GRO 表时须自理 virtio hdr |

---

## 3. M2 派工 lane 切分（文件归属互斥，串行集成）

原则：同一文件只有一个 owner lane 可写；跨文件接口变更由被依赖方先行合入。`bind_linux.go` 内部任务再多也只设一个 owner，内部串行排队，不拆并行 lane。

| Lane | 独占文件（仅本 lane 写） | 待办（对应编号） | 禁止碰 |
|---|---|---|---|
| **M2-P0 harness** | `experiments/perf-race-2026-12-16/scripts/**`、`PROTOCOL.md`（新证据子目录 M2 自行新建，不覆盖 M1 目录） | §5 全部补齐项：反向腿、offload/队列快照、overflow 读出通路（依赖 L2/L3 暴露 getter 后接入）、base/cand 强制显式、残留策略 | 任何 `internal/**` 产品代码 |
| **M2-L2 bind** | `internal/wg/bind_linux.go`、`internal/wg/bind_linux_rx_test.go`（新建）、`internal/wg/bind_linux_tx_test.go`（新建） | (a) RX：overflow getter 暴露到 `Device` 所需的 bind 侧方法 + 多消息 cmsg 全量 observe（L2-3 收尾）；(b) sticky 路由监听：bind 侧 netlink 订阅 + peer endpoint `ClearSrc` 通路设计（L2-8）；(c) GRO/GSO 运行期开关（env 或构造参数，二选一并落文档）（L2-10）；(d) 可选：IPv6 connected 试点、REUSEPORT 组（L2-7/L2-9，需先有反向腿数据再立项） | `internal/wg/device.go`、`tun_*.go`、`carrier_userspace.go`、`go.mod/go.sum`、既有 `bind_linux_hotpath_test.go`/`bind_linux_test.go`（只读，新增测试进新文件避免合并冲突） |
| **M2-L3 tun** | `internal/wg/tun_linux.go`、`internal/wg/tun_coalesce.go`、`internal/wg/tun_coalesce_unix.go`、`internal/wg/tun_coalesce_other.go`、`internal/wg/device.go`、`internal/wg/carrier_userspace.go`、新建 `internal/wg/tun_linux_test.go`（如需） | (a) `device.go` 保留 bind 句柄并向 carrier 暴露 `RXQueueOverflows` 等统计（依赖 M2-L2 的 getter 先合入）（L3-5）；(b) TUN 写侧 writev 评估与实现（L3-2/L3-8）；(c) drain 上限与 poll 策略的旋钮化（常量改构造参数，默认值不变）（L3-1） | `internal/wg/bind_linux*.go`、`tun_darwin.go`（冻结）、`go.mod/go.sum` |
| **M2-FORK 决策项（不进并行排期）** | 另行决议：`go.mod/go.sum` + fork 的 `conn.Bind`/`device` API 或上游 PR | L2-1/L3-3 的 slab 零拷贝接收与设备池（P6 §5.1 `SLAB-RX=blocked`） | 未决议前任何 lane 不得碰 `go.mod`、不得在 bind 内自造描述符 API 冒充 slab |

集成顺序：`M2-P0（可独立先行）→ M2-L2 → M2-L3（依赖 L2 getter）→ final 同轮全矩阵`。每 lane 自验：`gofmt -l` 空、`go build ./...`、`go vet ./...`、`go test -count=1 ./internal/wg/...`（含 `-race` 一轮）、linux/arm64 交叉编译；bench 由 orchestrator 串行统一跑（`flock`），lane 不自跑测速、只回传文件清单 + 测试结论行 + 证据目录。

## 4. 复测口径（与 M1/PROTOCOL 同口径，不新造门）

- **同轮交错**：一个 round = 同一容器 boot、同一 `wgsrv` kernel server（密钥/端口/MTU 不变）、全部被测 leg 各跑一次；循环 Latin-square 轮转全部 leg（`scripts/lib/suites.sh:13-19` `latin_order`），rounds = leg 数（≥3，final 用 4 腿 4 轮）；每腿重建接口/进程 + 2s cooldown，5s warmup 丢弃，3×10s iperf3 取中位数，保留原始值；**跨轮绝对值不拼表**。
- **flock 串行**：全部 bench 排同一把锁 `experiments/perf-race-2026-12-16/.perf-race.lock`，拿不到立即 exit 9（`PROTOCOL.md:26-28`）；不得与他人 bench 并行。
- **CPU 口径**：主指标为容器 cgroup v2 `/sys/fs/cgroup/cpu.stat` 的 `usage_usec/user_usec/system_usec` 差分 → `cpu_s_per_GiB_{total,user,system}`（`scripts/lib/measure.sh` `cgroup_cpu`）；进程 CPU 仅 userspace 腿（全 PID 求和，kernel 腿记 `n/a`）；`/proc/stat` 只作诊断逐字段拆分，禁止恢复旧 `total-idle-iowait` 口径。
- **8920 Jumbo 腿定义**：MTU 8920、veth 9000（`suites.sh:102,115` 与 `set_mtu`）、TCP `-P 1` 为唯一门格（`-P 4` 默认跳过，`PERF_JUMBO_P4` 强制时只作诊断）、同轮 `wu/knat` 比值对 `G-USERS-JUMBO-95 ≥ 95%` **单独判定**，不与 1420 平均、不被 kernel 结果掩盖；同时同轮报 `G-USERS-95`（1420 的 p1/p4 分列，M1 final 的 p4=92.64% FAIL 不可省略）、`G-AA` 噪声底 `max(|AA|,1%)`、lane 增量门（候选相对 base ≥+3% 或 `cpu_s_per_GiB` 降 ≥3% 且吞吐不回归，P6 §3.3/§3.4）。
- **原生腿公平项**：native kernel leg 必须 `fwmark 0x51820` 并落盘证据（`scripts/lib/legs.sh:167-174` 已实现）；每腿快照 nft/ip rule/conntrack/fwmark。
- **blocked 照旧标注**：`PHYSICAL-NIC=blocked`（单机 veth）、`PACKET-64K=blocked`（`internal/config/types.go:74-75` 的 `MTUMax=9000`）、`DARWIN-REAL-UTUN=blocked`、`SLAB-RX=blocked`（决议前）。
- **派工命令模板（示意，base 必须显式）**：

```bash
bash experiments/perf-race-2026-12-16/scripts/perf-race.sh \
  --lane L2 --suite userspace-bind --repo "$CAND_WORKTREE" \
  --base-dir "$BASE_WORKTREE" --mtu 1420,8920 --streams p1,p4 \
  --evidence-root experiments/perf-race-2026-12-16
# L3 同上仅 --lane L3 --suite userspace-tun；两 suite 共用 suite_userspace_common（legs: wu-base wu knat aa-wu-base）
```

## 5. 当前 harness 缺口（测 userspace Jumbo 腿的归因面）

已具备（不用重做）：`wu` 腿与 8920 cell 定义（`suites.sh:111-125,307-313`）、Latin-square/轮数、flock、cgroup CPU、ping 空载+带载 200 样本、fwmark 证据、`wait_tunnel` 的路由+握手就绪门（`legs.sh:62-87`，VOID 轮教训已修）、`docker exec -i` 落盘（`legs.sh:126`）。

还缺：

1. **M1 从未跑过 userspace lane suite**：证据目录只有 L1 与 final；`suite_userspace_common`（legs `wu-base wu knat aa-wu-base`）定义了但无 L2/L3 运行记录。final suite 的 legs 是 `koff kon10 knat wu`（`suites.sh:308`），没有 `wu-base/aa-wu`，故 final 轮只能报 `wu/knat` 门比，无法给「候选相对基线」的增量结论与 A/A 噪声底——M2 的 L2/L3 验收必须走 lane suite 而非 final。
2. **无反向/双向腿**：`run_iperf` 只有客户端→服务端单向（`measure.sh:38`），方向混杂使「L2 RX 解包 vs L3 TUN 读」无法拆分归因；需加 `-R` 反向 cell（与正向门分开判定，不入 95% 门）。
3. **UDP cell 写死 1420**：`suites.sh:123` 的 UDP cell 固定 `1500|1420`，无 8920 UDP/pps 扫描；L2 的 GRO/recvmmsg 归因（小包 pps、GRO 合包率）测不了大包路径。
4. **offload 状态不可见**：`leg_snapshots`（`measure.sh:71-78`）只有 nft/ip rule/conntrack/fwmark，无 socket 级证据——`UDP_GRO`/`UDP_SEGMENT` 实际开关、equal-tail 是否触发、socket 队列（`ss -u -i`、`netstat -s` 丢包段）都不落盘，看不到某腿到底走哪条路径。
5. **`RXQueueOverflows()` 无读出通路**：getter 已实现但无 labctl/status 出口（见 L2-3/L3-5），harness 无法记录每腿 overflow delta，SO_RXQ_OVFL 至今只有单测证据。
6. **旋钮不可注入**：`gen_lab_yaml`（`legs.sh:91-127`）只生成 carrier/mtu/rules；`linuxCoalesceBatchSize=16`、GRO 恒开、equal-tail 内核门控均无 A/B 通路。base/cand 双二进制（`perf-race.sh:236-247`）只能做「整二进制」A/B，且 `--base-dir` 省略时 base=cand 拷贝纯 A/A，易误读——M2 派工应强制显式 `--base-dir`。
7. **计数器缺失**：无 TUN 每 Read 包数/drain 命中、Bind 每批包数分布、无 pprof 落盘（`measure.sh` 只落 cpu.txt）；L3-1 的 drain=16 是否填满、L2-1 的 GRO 合包率均无法从证据回答。
8. **拓扑覆盖窄**：wu 腿恒为单静态 IPv4 peer、rules=0（`legs.sh:162-165`），connected 断开永久禁用（L2-7）、sticky 路由变化清 src（L2-8）、IPv6、多 peer 均无腿可测；sticky 项需要专门的「删默认路由/换源」扰动腿。
9. **provenance 不全**：M1 final 的 `env.txt` 中 `cand_sha=unrecorded` 且 `base=(==cand)`（`git_sha` 在挂载工作区取不到，`common.sh:65`）；M2 应强制记录二进制 sha256 进 manifest 并显式 base，`unrecorded` 出现时该轮不得作门证据。
10. **残留进程只告警不判 fail**：M1 final `env.txt` 的 `leftovers_post=PRESENT` 列出约两百个 iperf3 PID，脚本仅 WARN 后清理（`perf-race.sh:301-303`），且 `run_iperf` 每 rep 前 `pkill`（`measure.sh:28`）会掩盖累积；M2 应把 post-run 残留升级为该轮证据可疑标记，并逐 rep 后校验计数。

## 6. 建议的 M2 验收顺序（给 orchestrator）

1. 先派 M2-P0 补 §5 的第 2/4/5/6 项（反向腿、offload 快照、overflow 读出、base 强制显式），再跑一轮无代码变更的 userspace-suite 基线（`wu-base=wu` 同二进制 A/A + knat），确立 8920 的 A/A 噪声底与 `G-USERS-JUMBO-95` 起点。
2. M2-L2 与 M2-L3 按 §3 串行：L2 先落 getter 与开关，L3 再接 `device.go` 暴露与 TUN 写侧；各自以 lane suite（`--base-dir` 显式）验收增量门 ≥3% 且不回退 1420 两格。
3. 最后 final 同轮复跑四格（1420-p1/p4、8920-p1 的 koff/knat/wu），`G-USERS-JUMBO-95` 单独成行；`SLAB-RX`/`PHYSICAL-NIC`/`PACKET-64K` 维持 blocked，不以本轮结果改判口径。

### Notes

- 本审计未运行任何 bench 或测试命令，表中所有数字仅引用 M1 final-integration 的既有 REPORT；优化收益量级一律不预估。
- 上游 wireguard-go 行号基于模块缓存内 `v0.0.0-20261024220952-b3bc704ef0ee` 实际文件核对（`device/sticky_linux.go` 的 StdNetBind 门、`conn/conn.go:28` 的 ReceiveFunc 签名、`tun/tun_linux.go` 的 Read/Write/BatchSize），与 `go.mod` 锁定版本一致。
