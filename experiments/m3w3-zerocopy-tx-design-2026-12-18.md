# M3-W3 Lane D：Linux MSG_ZEROCOPY 发送用于 woobeat userspace WireGuard 热路径评估 — 2026-12-18

范围：仅做证据核查与设计评估，评估 Linux UDP + `sendmmsg` + `UDP_SEGMENT`（GSO）下 `MSG_ZEROCOPY` 能否降低 woobeat Jumbo 单流发送 CPU。**本 lane 未运行 Docker/bench、未跑长命令、未改任何 Go 代码、未做容器实测**；内核行为部分基于本地 Go/x-net 源码核对 + Linux `MSG_ZEROCOPY`/`sendmmsg` 已有知识，凡未实测项均在文中显式标注「需容器验证」。

## 0. 结论先行

| 问题 | 结论 |
|---|---|
| 是否可行方向 | **需先实验**（Conditional GO）：先做 4.3 的 3 个容器最小验证，再决定是否进 W3/W4 实现；当前不直接 GO |
| 发送接口 | `x/net v0.39.0` 的 `ipv4/ipv6.PacketConn.WriteBatch(ms, flags)` 把 `flags` 原样传给 `sendmmsg`，**发送侧不需要自写 raw syscall/sendmmsg**；但 flags 是整批级的，且 completion 读取必须另走 `recvmsg(MSG_ERRQUEUE)` |
| 最大结构性约束 | 必须改 fork sender 的 buffer 生命周期：现在 `SendBuffers` 返回后立刻 `PutMessageBuffer/PutOutboundElement/PutOutboundElementsContainer`（`third_party/wireguard-go/device/send.go:619-631`），而 MSG_ZEROCOPY 要求用户 buffer 在 completion 前不可复用；仅在 bind 内改动不可能安全实现 |
| 收益定位 | 只可能降低 sender 线程 `0.46–0.51 CPU_s/GiB`（由 W2 的 `0.50–0.54 s/s` 线程 CPU ÷ `约 1.05 GiB/s` 推得，见 `experiments/m3w2-perf-2026-12-18.md:63-67`）中的 **sendmmsg 用户 payload 拷贝部分**；不能消除系统调用/内核 GSO/veth/加密/TUN/等锁等待，且要付出 page pin/unpin、completion 回收与延迟释放的代价 |
| 若验证失败 | 若容器内核不支持 `MSG_ZEROCOPY + UDP_SEGMENT` 或 copy id 不能在一次 sendmmsg 批次内确定性关联，则本设计 **NO-GO**（不要用猜测映射硬上） |

## 1. 证据核查：Linux UDP + sendmmsg + UDP_SEGMENT + MSG_ZEROCOPY

### 1.1 本仓库热路径事实（已核对源码）

- 当前 bind 在 Linux v4/v6 各开一个 `net.UDPConn`，包在 `ipv4/ipv6.PacketConn` 中；`Open` 时探测 `UDP_SEGMENT` 可用性决定 TX offload（`internal/wg/bind_linux.go:320-335, 375-398`）。
- `Send(bufs [][]byte, endpoint conn.Endpoint)`：把多个 WireGuard 包（每个是 device 池中 `*[MaxMessageSize]byte` 的切片）用 `coalesceMessagesIovecEx` 组装成 `[]ipv6.Message`，每个 message 是一组 `net.Buffers` iovec + `UDP_SEGMENT` cmsg；GSO 单条消息最多 64 个 WG 包，并可能追加 1 字节 `gsoTailSentinel` 规避 equal-tail bug（`internal/wg/bind_linux.go:52-54, 68-72, 754-829`）。
- 发送通过 `writeBatchAll` → `pc.WriteBatch(msgs[start:], 0)`；`batchWriter` 接口目前不带 flags（`internal/wg/bind_linux.go:478-480, 698-738, 740-752`）。`writeBatchAll` 会把一次 `WriteBatch` 的返回 `n` 用于下一次切片重试，但 **错误时丢弃 `n` 只返回 err**（`bind_linux.go:740-752`）。
- `Send` 的 connected IPv4 快路只对「单 peer 且静态 endpoint」开启（`internal/wg/bind_linux.go:75-82, 597-641, 673-696`）；unconnected 模式每个 msg 都设 `Addr` 和 src control（`bind_linux.go:722-729`）。
- 发送侧 buffer 生命周期：`RoutineSequentialSender` 合并多个已加密 container 到 `bufs`（`third_party/wireguard-go/device/send.go:524-617`），调用 `peer.SendBuffers(bufs)`（`send.go:619`）→ `peer.device.net.bind.Send(buffers, endpoint)`（`third_party/wireguard-go/device/peer.go:116-144`），随后 **立即** 对所有容器元素执行 `PutMessageBuffer(elem.buffer)`、`PutOutboundElement(elem)`、`PutOutboundElementsContainer(c)`（`send.go:622-631`）。`elem.buffer` 来自 device `WaitPool`（`third_party/wireguard-go/device/pools.go:105-107, 144-150`），立即 Put 后会被下一个包复用/覆盖。
- 队列/池参数：`QueueOutboundSize=1024`、`PreallocatedBuffersPerPool=0`（默认不限增长，见 `third_party/wireguard-go/device/queueconstants_default.go:14-18`）；`MaxMessageSize=65535`（`third_party/wireguard-go/device/constants.go:31-32`）。`WaitPool` 在 `max>0` 时 Get 会阻塞等待 Put（`device/pools.go:36-84`），异步延迟释放必须保证 reaper 独立推进，否则有池耗尽死锁风险。
- 典型 batch shape（W1 stats）：`bind_tx_packets 4,162,097 / bind_tx_calls 216,332 ≈ 19.2 包/Send`，99.2% Send 走 GSO，`bind_rx_gro_splits=0`（单流上传 RX 小）（`experiments/m3w1-attribution-2026-12-18.md:50-55`）。即当前每次 `Send` 通常只有 **1 条 GSO message**（19 < 64 上限），但设计仍需支持多 message / 多 peer 情形。

### 1.2 MSG_ZEROCOPY 在 UDP/sendmmsg/GSO 下的语义（区分已核对与未验证）

**已从本地源码核对：**

- `golang.org/x/sys/unix` 已定义 `SO_ZEROCOPY=0x3c`、`MSG_ZEROCOPY=0x4000000`、`MSG_ERRQUEUE=0x2000`、`IP_RECVERR=0xb`、`SO_EE_ORIGIN_ZEROCOPY=0x5`、`SO_EE_CODE_ZEROCOPY_COPIED=0x1`（`golang.org/x/sys@v0.32.0/unix/zerrors_linux_amd64.go:404`、`unix/zerrors_linux.go:1674, 1968, 1983, 3226, 3234`）。x/sys 未提供 `sock_extended_err` 的 Go struct，需要按 cmsg data 自行解析（布局：`ee_errno u32; ee_origin u8; ee_type u8; ee_code u8; ee_pad u8; ee_info u32; ee_data u32`，在 amd64/arm64 为小端，用 `binary.NativeEndian`/小端校验）。
- x/net 的 `ipv4.PacketConn.WriteBatch(ms, flags)`（`golang.org/x/net@v0.39.0/ipv4/batch.go:108-120`）、`ipv6.PacketConn.WriteBatch`（`ipv6/batch.go:96-108`）把 flags 传给 `internal/socket.Conn.sendMsgs`（`ipv4/batch.go:113`），后者调用 `syscaller.sendmmsg(..., flags)`（`internal/socket/rawconn_mmsg.go:34-47`），最终 `syscall.Syscall6(SYS_SENDMMSG, s, hs, n, flags, ...)`（`internal/socket/sys_linux.go:19-26`）。**没有 per-message 发送 flags**：`socket.Message.Flags` 是接收元数据，`WriteBatch` 的 flags 是整批 sendmmsg 共用（`internal/socket/socket.go:219-239`、`msghdr_linux.go` 的 pack 也不写 per-msg flags）。若一个 `WriteBatch` 里混有想 zerocopy 和不想 zerocopy 的 message，只能拆成多次 `WriteBatch` 或 raw sendmmsg。
- 标准库 `net.UDPConn.WriteMsgUDP`/`WriteMsgUDPAddrPort` 无 flags 参数（Go 1.27.1 `src/net/udpsock.go:255-270`，内部 `writeMsg` 固定走普通 sendmsg 路径，`src/net/udpsock_posix.go:165-178`）；标准库不暴露 MSG_ZEROCOPY。
- x/sys 的 `unix.Recvmsg` 在底层 syscall 返回 errno 时直接 return，不会把已写入的 oob 长度带回（`golang.org/x/sys@v0.32.0/unix/syscall_linux.go:1549-1580`：`if n, err = recvmsg(...); err != nil { return }`；`syscall_unix.go:363-375` 才设置 `oobn`）。因此若运行内核的 `recvmsg(MSG_ERRQUEUE)` 对 zerocopy completion 返回 `-1`（哪怕同时填了 cmsg），直接用 `unix.Recvmsg` 会丢掉 cmsg——**必须在容器里验证 recvmsg 返回值/errno 与 cmsg 是否同时可得**（见 4.3 Step 1）；若确实是 -1+errno，需要 raw syscall 或检查 errno 后读取 msghdr 的 controllen。

**内核语义（需容器验证，不编造数字）：**

1. **开关与资格**：socket 须先 `setsockopt(SOL_SOCKET, SO_ZEROCOPY, 1)`；sendmsg/sendmmsg 带 `MSG_ZEROCOPY`。未开启或内核/协议不支持时 sendmsg 应返回错误（常见 `EOPNOTSUPP`/`ENOPROTOOPT`，精确 errno 需容器确认）。只有 UDP/TCP 等支持的路径有效；开启了 `IP_RECVERR`/`IPV6_RECVERR` 才能可靠收到 `IP_RECVERR` cmsg（cmsg level `SOL_IP`/`IPPROTO_IP` + type `IP_RECVERR`，v6 对应 `IPV6_RECVERR`；具体是否必须开需验证）。开启后同 socket 也会出现其他 ICMP/本地错误队列条目，必须按 `ee_origin == SO_EE_ORIGIN_ZEROCOPY` 过滤，不能让既有接收逻辑/设计误把 ICMP 错误当 completion。
2. **sendmmsg 与 copy id 粒度**：`sendmmsg` 对每个 mmsghdr 条目走一次内部 sendmsg；MSG_ZEROCOPY 是 sendmsg 级 flag，因此**每个成功提交的 zerocopy mmsghdr（即每个 GSO superpacket）预期获得一个独立 copy id**，不是每个 iovec/WG 包一个 id（一个 GSO message 多 iovec 共享同一个 zerocopy 引用，直到所有分片 skb 释放才完成）。这是设计的关键前提，但**必须验证**（尤其 UDP_SEGMENT + MSG_ZEROCOPY 组合是否支持、id 是否确实按 mmsghdr 递增）。若内核不支持二者组合，则只能非 GSO zerocopy（消息数变多，收益/开销需重估）或 NO-GO。
3. **completion 语义**：completion 通过该 socket 的 error queue 投递（`recvmsg(..., MSG_ERRQUEUE)`）；`sock_extended_err.ee_origin = SO_EE_ORIGIN_ZEROCOPY`，`ee_info` 为已完成的最小 copy id，`ee_data` 为最大 copy id（completion 可合并一个 id 区间； inclusivity 与区间语义需容器确认），`ee_code = SO_EE_CODE_ZEROCOPY_COPIED` 表示内核退化为拷贝而非 zerocopy（sendmsg 本身成功）。每个 id 表示该次 sendmsg 引用的所有用户页已不再被内核引用，之后才能安全复用/修改用户 buffer。小端读取按运行架构验证（amd64/arm64 LE；报告不要依赖 big-endian）。
4. **失败与部分发送**：`sendmmsg` 可返回已成功提交的 message 数 `n` 加错误（部分发送）；此时哪些 copy id 被消耗、失败的那条是否已经分配/消耗 id、是否产生 completion、错误时是否仍触发 `SO_EE_CODE_ZEROCOPY_COPIED`，都**不能假设**。因为用户拿不到 sendmsg 返回的 id、只能按「成功消息数顺序 == 连续 copy id」推算，任何失败也消耗 id/跳号都会破坏映射。必须用 Step 1 专项验证：成功→失败→再成功的 id 序列、部分发送的 n/errno、error queue 是否仍有对应条目。设计上必须准备 fail-safe（一旦 id 区间不符合预期，停止 zerocopy 并安全排空，不能释放不确定的 buffer）。
5. **回退与 errno**：除不支持外，内核在无法 pin/映射用户页、超出限制等情况下可能选择复制并仍成功，随后 completion 带 `SO_EE_CODE_ZEROCOPY_COPIED`；是否还有其他即时错误（`ENOBUFS`、`EFAULT`、`EMSGSIZE` 等）及 fallback 触发条件需按内核版本验证。无论是否 copied，应用都应按 completion 回收（copied 情况下 completion 仍会到，只是数据已拷贝，可以安全晚回收；也可在确认 copied 后提前释放，但保持统一语义更安全）。
6. **page pinning / RLIMIT_MEMLOCK**：现代内核（MSG_ZEROCOPY 自 4.14 起）用 get_user_pages/pin_user_pages 固定用户页，**不需要 mlock，通常也不受 RLIMIT_MEMLOCK 限制**；但这属于已知语义而非本机实测，需在目标容器验证（包括 cgroup 内存/长时 pin 计数、是否有 `RLIMIT_MEMLOCK` 或 `vm.max_map_count` 限制）。不要求 buffer 页对齐；但 8920 B 的 WG 包每个跨 3–4 个 4 KiB 页，一个约 64 KiB 的 GSO superpacket（约 19 个 iovec）会跨越约 17–20 页，pin/unpin 的页数是页粒度而非包粒度，且相邻池缓冲可能共享页——这是零拷贝替代用户拷贝后的新增固定成本，必须实测而不能假设净收益。
7. **多 socket / 多线程**：copy id 序列与 error queue 都是 **per-socket**（`struct sock`）资源，IPv4/IPv6 两个 socket 各自独立。wireguard-go 的 `RoutineSequentialSender` 是 per-peer 的（`device/send.go:524`），多 peer 会并发调用同一个 `linuxBind.Send`；`sendmmsg` 本身不返回 id，内核按实际进入 sendmsg 的顺序分配 id。**并发调用时应用无法仅凭各自返回值把 completion id 对应回自己的 batch**，因此 zerocopy 发送必须在每个 socket 上串行化「发 sendmmsg + 登记 id 序列」这一临界区（或改为 per-socket 专用发送 goroutine），并保证 error queue 只有一个 owner 读取。当前 bind 的 Send 是 lock-free 状态快照（`bind_linux.go:22, 644-662`），加锁会新增多 peer 争用；单流 bench 影响小，但产品多 peer 需评估或按 peer 数/路径门控。
8. **32 位 copy id 回绕与 error queue 容量**：copy id 是 32 位计数，长期运行会回绕，映射表必须用模 2^32 的有序窗口而不是绝对 id 等差（按当前约 19 包/Send、1.05 GiB/s 的量级，GSO message/send 率远低于包率，但具体回绕周期应据实测计算，不作预测）。error queue 中 completion skb 也有容量/内存记账上限；如果 reaper 不工作或消费慢，是否丢 completion/阻塞发送、以及是否受 `SO_RCVBUF` 等限制，**需容器验证**。设计上必须有独立 reaper 与高/低水位，不能依赖 sender 自己回收。

## 2. Go 生态现状与最小改动面

- **标准库**：`net.UDPConn.WriteMsgUDP` 无 flags（`src/net/udpsock.go:255-270`），无法直接发 `MSG_ZEROCOPY`；标准库也没有读取 error queue 的 API。
- **x/net v0.39.0**（根 `go.mod:8`、`go.sum:21`，wireguard-go fork `go.mod:7` 同版本）：`ipv4/ipv6.PacketConn.WriteBatch(ms, flags)` 的第二个参数就是 `sendmmsg` syscall flags（`ipv4/batch.go:108-120` → `internal/socket/rawconn_mmsg.go:34-47` → `sys_linux.go:19-26`）。因此 **发送侧可复用现有 `WriteBatch`，只需把 `writeBatchAll` 的固定 `0` 改为可选 flags（或新增带 flags 的 helper）**；`flags` 对整次 sendmmsg 生效，不能逐 message 混合，但当前典型一个 Send 只有 1 条 GSO message（W1 统计），所以粒度足够；若 Batching 变多或需要部分消息降级，拆多次 `WriteBatch` 即可，仍不需要自写 raw sendmmsg（除非验证发现 x/net 的 `RawConn.Write`/netpoll 对 MSG_ZEROCOPY 有额外问题）。
- **仍需自写的部分**：
  1. `listenConfig` 的 `Control` 里为 v4/v6 socket 设 `SO_ZEROCOPY=1`（当前 `bind_linux.go:269-304` 已给 `SO_RCVBUF/SO_SNDBUF/SO_MARK` 等做 setsockopt）；是否同时设 `IP_RECVERR`/`IPV6_RECVERR` 按 Step 1 验证结果。
  2. completion 读取：`unix.Recvmsg`/`RecvmsgBuffers`（或必要时 raw syscall）带 `MSG_ERRQUEUE`，在独立 reaper goroutine / pollable `SyscallConn` 上运行；注意 `unix.Recvmsg` 在 errno 非 0 时会丢 oobn 的实现细节（见 1.2）。
  3. fork sender 的 lease/所有权接口（见 3.2）。这不是 x/net flags 能替代的。
- **不需要改 `conn.Bind` 公共接口**：可用 fork device 包内的可选 interface + 类型断言，保持其他 bind/测试不受影响；若怕 interface 分散，也可加到 fork `conn` 包，但两种都要求改 `third_party/wireguard-go` 并登记 `UPSTREAM.md`（当前 fork 规则见 W2 报告 `m3w2-perf-2026-12-18.md:8-18`）。

## 3. 与 woobeat 现有结构结合的设计

### 3.1 关键约束与所有权模型

MSG_ZEROCOPY 后，当前 `SendBuffers` 返回即 `PutMessageBuffer` 的做法会立刻把被内核 pin 的 `*[MaxMessageSize]byte` 归还池并复写，直接数据损坏。因此必须把 **buffer 所有权** 从 sender 移交给 bind 的 completion 记录：

- sender 仍构造 `bufs`，但为每个 outbound element 建一个一次性 lease 回调（闭包捕获 `device`/`elem`/`container`），lease 被调用时执行今天的释放动作（`PutMessageBuffer(elem.buffer)`、`PutOutboundElement(elem)`；该 container 的最后一个 elem 释放时再 `PutOutboundElementsContainer(c)`）。注意 container 可跨多条 GSO message，需按 elem 计数或按容器引用计数，且确保每个 elem 恰好释放一次。
- 只对由 outbound element 池提供、带 lease 的批量路径启用 zerocopy；handshake/keepalive/cookie 这类 `SendBuffers([][]byte{packet})` 用临时/局部切片、没有池 lease（`send.go:142, 179, 186-200` 等），继续走普通 `Send` 复制路径，避免 GC 生命周期与 pin 冲突。
- `msgs` 的 iovec 元数据（`ipv6.Message` 及其 `Buffers` 切片）在 `sendmmsg` syscall 返回后即可清空复用（内核在 syscall 内已读取 iovec 并 pin 用户页）；需要保持的是 **payload 用户 buffer**，不是 iovec 描述符。因此 `putSendMessagesUsed`（`bind_linux.go:486-501`）可在 Send 返回后照常执行。

### 3.2 可选接口（fork 侧最小改动，和 W3 RX lease 解耦）

在 fork 的 `device` 包（例如 `device/send.go` 或新文件）定义可选接口并由 `RoutineSequentialSender` 类型断言，**不假设也不依赖并行 W3 RX lease 设计**：

```go
// 示意：fork device 包内可选接口；linuxBind 在 woobeat/internal/wg 实现即可满足（方法导出）。
type leasedSender interface {
    // SendLeased 接管所有 leases 的所有权：无论返回 nil 还是 error，
    // 每条 buf 对应的 lease 都必须由实现恰好调用一次（立即或 completion 后）。
    SendLeased(bufs [][]byte, leases []func(), ep conn.Endpoint) error
}
```

- `RoutineSequentialSender` 在已构建 `bufs` 后同时构建等长 `leases`；若 `bind` 不实现接口或 zerocopy 被关闭/不满足条件，则调用原 `Send` 并在返回后立即走原释放循环。若走 `SendLeased`，sender **不再**在 Send 返回后释放，而由 bind 保证（错误路径也必须释放，避免泄漏）。
- 接口也能做成 `leases []TxLease` 对象；用 `[]func()` 最小改动、闭包分配成本可接受（每 element 1 个闭包，但高频下需测分配；之后可改为池化 lease struct 避免 GC 压力；设计上不要先假设必须闭包）。
- `statBindTxPackets`/`timer` 语义：现有 sender 在 SendBuffers 返回后更新 `timersDataSent()`（`send.go:619-621`）；zerocopy 只是把 buffer 释放异步化，发送成功判定仍以 sendmmsg 接受为准，保留在 Send 返回路径。`peer.SendBuffers` 中 `txBytes.Add` 只在 `bind.Send` 返回 nil 时统计（`peer.go:136-143`），移植到 `SendLeased` 时保持相同返回值语义。

### 3.3 如何关联 completion 到 message 与 buffers

1. **coalesce 输出绑定关系**：`coalesceMessagesIovecEx` 当前按输入顺序把 `bufs[i]` 分组进 `msgs[base].Buffers`，每个 message 对应 `bufs` 的连续索引段 `[start,end)`（含 `gsoTailSentinel` 时哨兵是静态全局 slice，`bind_linux.go:68-72`，不需要 lease 也不可释放）。扩展 coalesce 输出或同步记录每条 message 覆盖的 buf 索引范围，后续把该范围内的 `leases[i]` 归到该 message 的 completion 上。
2. **copy id 序列登记**：对每个 socket 维护一个受锁保护的「待完成发送」队列。每次 zerocopy `WriteBatch` 成功提交 `n` 条 message，就把这 `n` 个 message 的 lease 组按发送顺序追加到队列，并记录应用侧序号；内核 copy id 初始基准未知，需在 Step 1 确认第一笔 id 和递增规则后建立映射（例如以第一次 completion 的 `ee_info` 校准基准，或用初始标定包；32 位 id 用模 2^32 窗口比较）。若某次 sendmmsg 部分成功，只登记成功的前 `n` 条；未提交的立即调用其 lease 释放。错误情况下是否消费 id 未验证前，必须把「失败响应」当作映射可疑，触发降级/排空而不是继续猜测。
3. **completion 处理**：reaper 在 error queue 上 `recvmsg(..., MSG_ERRQUEUE | MSG_DONTWAIT)`（通过 `SyscallConn` 或每 socket 一个 goroutine），解析 `IP_RECVERR` cmsg 的 `sock_extended_err`：
   - 仅处理 `ee_origin == SO_EE_ORIGIN_ZEROCOPY`；`ee_code == SO_EE_CODE_ZEROCOPY_COPIED` 记统计并正常释放；
   - 对完成区间 `ee_info..ee_data`（若确认是闭区间/可合并范围）：把队列头到对应 id 的所有 message lease 释放（每条 lease 恰好调用一次，重复/越界/未知 id 记错误并进入 fail-safe：停止 zerocopy、只排空已知队列，不释放不确定项）；
   - 其他 origin 的 error queue 条目记录/忽略，不能影响正常数据接收路径；绝不能阻塞 RX `ReadBatch`。

### 3.4 队列、水位、sender 阻塞策略

- 每个 socket 维护 `outstandingMsgs/outstandingBytes` 与待释放 lease 数量；**不要**让 sender 在 Send 内等待 completion（否则会把 completion 处理延迟反向压进单流关键路径，且 reaper/socket 故障时可能死锁）。推荐高低水位 + 丢弃 zerocopy 降级：
  - 初始安全上界可用现有 `socketBufferSize = 7<<20`（`bind_linux.go:49`，W2 记录请求生效值 `m3w2-perf-2026-12-18.md:65`）作为每 socket 在途 zerocopy payload 字节上限，配高/低水位（例如低水位恢复、高水位切普通复制路径，阈值需 Step 2 调参，不作性能预测）。
  - 超过高水位：本批走普通 `WriteBatch(..., 0)` 复制发送并在返回后立即释放 lease，同时在途 completion 继续排空；降到低水位再恢复 MSG_ZEROCOPY。这样 buffer 复用延迟和 pinned 内存都有界，也不阻塞 sender。
- 如果后续确认 `WaitPool` 有 `max>0`（例如 Android/iOS 配置），延迟释放会使池可用对象减少；reaper 必须独立于 sender 持续运行，且 `SendLeased` 不应持锁调用可能阻塞的 `Get`。
- 等待不在 sendmmsg 本身：若 socket 发送缓冲满，普通 sendmmsg 仍会阻塞（现状）；zerocopy 不改变此背压语义，但高水位降级确保不会因为 completion 延迟额外卡住 sender。

### 3.5 Close/Stop drain 与错误处理

- **部分发送**：当前 `writeBatchAll` 错误时丢掉 `WriteBatch` 的 `n`（`bind_linux.go:740-752`）；`SendLeased` 路径必须让它返回 `(sentMsgs int, err error)`（或逐次登记后才重试），从而只对未发送消息立即释放 lease、已发送消息保留到 completion。当前 GSO `EIO` 自动重试路径（`bind_linux.go:707-720`）在 zerocopy 模式下要特别小心：如果前一次尝试已有 message 进入内核，就**不能**用同一批 buffer 重试/二次 zerocopy，否则可能重复发送或二次 pin；建议 zerocopy 批次遇到 EIO 直接返回错误并释放未发送 lease、已发送等 completion，同时关闭该 socket 的 zerocopy（与现有 GSO-disable 重试解耦），或只在确认 `sentMsgs==0` 时允许原重试。
- **不支持/初始化失败**：Open 时 `setsockopt(SO_ZEROCOPY)` 失败（或内核无此选项）→ 该 socket 保持普通复制路径，接口仍可工作（`SendLeased` 直接普通发送并立即释放 leases）。首次发送返回不支持类 errno 且 `sentMsgs==0` → 关闭该 socket zerocopy、当前批走复制路径并返回 nil/正常错误语义；若 `sentMsgs>0` 则按部分发送处理并降级。
- **Close/Stop**：`linuxBind.Close`（`bind_linux.go:413-443`）现在直接关闭 v4/v6 socket；zerocopy 版本必须先停止新 zerocopy 发送、通知 reaper 退出，并在关闭 socket 前 **drain 完在途 completion**（调用所有 lease）。若超时仍有在途项，**不得**把它们 `PutMessageBuffer` 回池（内核可能还引用这些页）：应将相关 buffer/lease 放入隔离区保留 Go 引用（即使牺牲这部分内存）直到确认可释放或进程退出，并记录统计/告警；同时 reaper 退出后关闭 fd。`RoutineSequentialSender` 在 peer 停止分支（`send.go:550-566`）与错误返回时也要保证未交给 bind 或已交回的 lease 不泄漏/不重复释放。
- **错误队列与数据接收**：error queue 的读取与 `receiveIPWithOverflow` 的普通 `ReadBatch`（`bind_linux.go:514-570`）互不消费，但同一 socket 上并存的 ICMP 错误/常规数据需要验证不会因 reaper 阻塞 RX；reaper 用 non-blocking + netpoll 或独立阻塞 goroutine 均可，但每 socket 只允许一个 error queue 读者（多读者会乱序/竞争 completion）。

### 3.6 与现有 GSO batching 的交互

- `coalesceMessagesIovecEx` 的分组条件、equal-tail sentinel（`bind_linux.go:766-829`）不变；zerocopy 只改变 `WriteBatch` 的 flags 和 buffer 释放时机，不改变 UDP_SEGMENT cmsg 的构造（仍每个 base message 一个 `UDP_SEGMENT` + 每个 message 一个 `setSrcControl`）。需要验证带 sentinel 的 message（最后一个 iovec 仅 1 字节）在 MSG_ZEROCOPY+UDP_SEGMENT 下能否正常分段/接收；sentinel 是全局只读切片，kernel 只需读取，不加入 lease。
- 当前每次 `Send` 通常 1 条 GSO message（W1 统计 19.2 包/Send、GSO 99.2%），所以 batch-level flags 等价于当前消息级；若将来 sender 合并到 >64 包或 `WriteBatch` 一次包含多条 message，需要按 message 记录 lease 组（如 3.3），不能只做 batch 级单一回调（否则一条慢 message 会拖住整批 buffer，且部分发送无法精确释放）。
- `Send` 的 unconnected 路径（v6 或多 peer）也会走 `coalesce`（`bind_linux.go:698-721`）；zerocopy 可按 socket 同时支持 v4/v6，但初始回归建议先在 connected IPv4 快路（单静态 peer，`bind_linux.go:75-82`）验证，再考虑 v6/多 peer。

## 4. 预期收益与生效门槛

### 4.1 可能降低 0.46 CPU/GiB 的哪部分

- W2 诊断（`experiments/m3w2-perf-2026-12-18.md:63-67`）：1.05–1.08 GiB/s 时 sender 线程 wall `0.70–0.79 s/s`、线程 CPU `0.50–0.54 s/s`，其中约 `0.20 s` 左右是内核调用区间未占 CPU 的等待；`0.50–0.54 / 约 1.05–1.08` 即约 **0.46–0.51 CPU_s/GiB**（sender 线程口径）。W1 pprof（`m3w1-attribution-2026-12-18.md:20-48`）给出全进程 `sendmmsg`（x/net `WriteBatch/SendMsgs`）cum `26.39%`，其中 `Syscall6` flat 约 `30.97%`（含所有 syscall），且总 CPU 只有 `1.94 核/10`。
- **MSG_ZEROCOPY 能触及的只是 sendmmsg 内的用户态 payload 拷贝**（内核 `copy_from_iter` 把每个 iovec 的 WG 包内容拷进 skb；GSO 时是 10 多个 8.9 KiB iovec 的整段），把它替换为页 pin + skb frag 引用。它**不能**消除：
  - 系统调用进入/退出、iovec/mmsghdr 打包和 x/net 侧 `WriteBatch` 的 Go 开销；
  - UDP/路由/connected 快路处理、UDP_SEGMENT 的 skb 构造/分段、checksum、veth/net stack 软中断与 peer 接收；
  - crypto（W1 cum 59.62%）、TUN/checksum/gsoSplit（约 7.9%）、sender 等 container 锁/outbound channel/加密完成等待；
  - W2 里 sender wall 比线程 CPU 多出的约 0.2 s/s 阻塞等待。
- 所以不能把 0.46 CPU/GiB 或 26.4% 的 sendmmsg 全部视作可回收收益；真实可回收量 = 拷贝成本 −（pin/unpin + 映射/completion + reaper + 额外 cache/页表/软中断成本）。在 8.9 KiB 小包、每 GSO superpacket 跨约 17–20 页的情况下，pin/unpin 可能抵消相当一部分拷贝收益——**必须由 Step 2 在同一容器/同一 GSO 形状下实测决定**，本文不预测吞吐/CPU 数字。

### 4.2 可能新增的开销与风险

- 每个 iovec 的页 pin/unpin（get_user_pages/pin_user_pages）与页表/cache 开销；8.9 KiB 非页对齐缓冲导致跨页 3–4 页，且相邻缓冲可能共享页。
- completion skb/error queue 入队、中断/软中断唤醒、reaper 读取与 cmsg 解析；completion 合并虽减少条目，但高包率下仍有额外调度与锁。
- 延迟释放导致 outbound buffer/container/element 池占用时间变长；`PreallocatedBuffersPerPool=0` 时内存/峰值增长，`max>0` 时可能阻塞 Get 或耗尽。需要水位与降级。
- 多 peer 并发下的 per-socket 发送串行化锁，可能新增争用；error queue 容量/溢出与 32 位 id 回绕需处理。
- 正确性风险：部分发送/错误码路径、GSO EIO 重试、Close 时内核仍持有页、pool 复用；任何一个处理错都可能导致数据损坏或静默重传，因此必须 fail-safe 并先验证。
- 统计/行为变化：`SO_ZEROCOPY`/`IP_RECVERR` 设置失败不影响普通路径但要记录；copied fallback 比例要单独计数，避免把「内核悄悄回退」误判成零拷贝生效。

### 4.3 容器内 3 个最小可行性验证（先做，均不改产品代码）

所有步骤要求记录容器 `uname -r`、Go 版本、是否 veth/loopback、架构（amd64/arm64），并且只在容器内做，不动产品 bench。

**Step 1 — 语义/关联可行性测试（独立 Go/C 小程序，沿用本仓库 Go 依赖）**
- 建 UDP4 socket（可配 connected 与 unconnected），设 `SO_ZEROCOPY=1`（并测试加/不加 `IP_RECVERR`），用 x/net `ipv4.PacketConn.WriteBatch(ms, unix.MSG_ZEROCOPY)`（`ipv4/batch.go:108-120`）发送若干 GSO message（每个 message 4–8 个 iovec + `UDP_SEGMENT` cmsg，含 equal-tail sentinel 形状），接收端校验各分片内容/长度/checksum。
- 同时测：a) 一次 sendmmsg 多 message 是否每条 message 各得一个 copy id（不是每个 iovec）；b) completion 的 `ee_origin/ee_code/ee_info/ee_data` 区间语义与顺序；c) `recvmsg(MSG_ERRQUEUE)` 的返回值/errno 与 cmsg 是否能被 `unix.Recvmsg` 同时拿到（对照 1.2 的 x/sys 实现陷阱）；d) 小端解析正确性；e) 故意触发失败/部分发送（如过大 message/缓冲区受限）后成功发送，观察 id 是否跳号、失败条是否消耗 id、是否产生 completion；f) 无 `SO_ZEROCOPY` 时错误 errno；g) 测试 `SO_EE_CODE_ZEROCOPY_COPIED` 可观察性（若无法强制，记录触发条件）。
- **判定/门槛**：若出现任一情况则本设计对 GSO+sendmmsg **NO-GO 或需改设计**：(1) `MSG_ZEROCOPY + UDP_SEGMENT` 直接返回不支持/EINVAL；(2) 一次 sendmmsg 的 id 不能确定性映射到已提交 message（包括失败/部分发送路径）；(3) completion 无法通过 Go 可用的 recvmsg 路径可靠读取（含 errno 时丢 cmsg）；(4) recvmsg 返回语义导致无法区分 completion 与普通错误。若全部通过，记录可用的 flags/所需 setsockopt、calibrate 初始 id 的方法和错误处理规则。

**Step 2 — 同形状微基准（容器内 sender A/B，不接整个 WireGuard）**
- 用 Step 1 验证过的参数，在相同发送路径（veth/loopback 或 bench 同容器网络）以当前典型形状（约 19 个 8920 B iovec/ GSO superpacket、单 message/Send 或多 message 批次）跑两组：普通 `WriteBatch(..., 0)` 与 zerocopy（含 error queue reaper 和 lease 回收），并测不同 batch/window、不同 buffer 页对齐情况、不同内核/路径。
- 量测 sender 线程 CPU/batch、wall/batch、reaper CPU、页 pin 开销（pprof/perf 可用时）、completion 延迟与 error queue 是否溢出，并用 `getrusage`/Go CPU profile 分开 user/sys。
- **判定/门槛**：zerocopy 在计入 reaper 与 pin 后，sender 侧每 GiB CPU 或每 batch wall 必须稳定优于普通路径（超出本机 A/A 噪声；具体阈值由基准自身 A/A 校准，不预设数字），且 completion 延迟不会让缓冲池水位频繁触及高水位、无 error queue 丢条目/溢出、无 throughput 回退。若收益在噪声内或新增 CPU 抵消拷贝收益，则 **NO-GO**，不要进入 Step 3。

**Step 3 — 最小集成原型 + 正确性/回退验证（Linux 容器，独立开关，不改默认路径）**
- 仅在 Step 1/2 通过后实现 3.2 的可选 lease 接口 + bind 的 zerocopy/reaper/水位/降级与 Close drain，默认关闭（env/flag），在 Linux 容器跑 `go test ./...`（含 race）与针对性单测：部分发送/错误/回退、GSO EIO 不重复发送、Close/peer stop 在 completion 未到时隔离而非回池、双 socket/多 peer 并发、id 回绕模拟、`SO_ZEROCOPY` 不支持时自动退回普通路径。
- 再做小规模同轮 A/B（baseline wu vs zerocopy wu，同机同轮，多轮取中位），观察 retransmits（W2 已记录无序 TX 的 4162 retransmits 教训，见 `m3w2-perf-2026-12-18.md:10-18, 67`）、CPU 分布与吞吐，并核对 stats 计数。
- **判定/门槛**：无数据损坏/重传恶化/race/泄漏；关闭 zerocopy 时行为与现在完全等价；打开后在同轮 A/B 中相对 baseline 有稳定、超过 A/A 噪声的收益且 CPU 下降落在 sender/sendmmsg 而非转移到 reaper/softirq。否则回滚并维持 NO-GO。任何未验证项（尤其内核版本差异）不得带到产品默认路径。

## 5. 结论与未验证项

**结论：需先实验（Conditional GO）。** 方向上 MSG_ZEROCOPY 只针对 sendmmsg 用户拷贝这一小块，且必须同时改 fork sender buffer 生命周期、bind completion reaper 与 Close 排空，工程/正确性成本高；在 Step 1/2 之前不能给出 ROI，也不应直接合入。若容器 Step 1 发现内核 `UDP_SEGMENT + MSG_ZEROCOPY` 或 sendmmsg copy id 映射不可靠，应直接 NO-GO（不要降级为猜测映射）。

**未验证项清单（必须由容器实验关闭）：**
1. 目标内核版本对 `MSG_ZEROCOPY + UDP_SEGMENT` + `sendmmsg` 的组合支持及精确 errno；
2. 每个 mmsghdr/GSO superpacket 是否严格一个 copy id、初始 id 与递增/回绕行为、completion `ee_info/ee_data` 区间语义及顺序；
3. 部分发送/失败/回退路径是否消耗 id、是否产生 completion、`SO_EE_CODE_ZEROCOPY_COPIED` 触发条件；
4. `recvmsg(MSG_ERRQUEUE)` 在 Go `unix.Recvmsg` 下的返回值/errno 与 cmsg 可得性（当前源码显示 errno 时丢 oobn）、是否需要 `IP_RECVERR`/`IPV6_RECVERR`；
5. error queue 容量/溢出/内存记账、completion 延迟与 reaper 开销；
6. page pin/unpin 在 8920 B 缓冲上的实际成本、RLIMIT/cgroup 限制（现代内核预期不需 mlock/RLIMIT_MEMLOCK，但未实测）；
7. 真实收益：零拷贝是否真能降低约 0.46–0.51 CPU_s/GiB sender 开销中的拷贝部分，而不是把成本转移给 reaper/软中断或引入水位阻塞。

## 证据索引

- 现有性能/归因：`experiments/m3w2-perf-2026-12-18.md:36-67`（W2 Jumbo 与 sender 计时诊断）；`experiments/m3w1-attribution-2026-12-18.md:20-55`（pprof 与 stats）。
- bind 发送/热路径：`internal/wg/bind_linux.go:49-82, 170-201, 269-335, 375-443, 478-501, 597-752, 754-895`。
- fork sender/buffer 生命周期：`third_party/wireguard-go/device/send.go:37-99, 524-652`；`device/peer.go:116-144`；`device/pools.go:15-150`；`device/constants.go:31-32`；`device/queueconstants_default.go:12-19`。
- Go/x-net/x-sys 对照：Go 1.27.1 `src/net/udpsock.go:255-270`、`src/net/udpsock_posix.go:165-178`；`golang.org/x/net@v0.39.0/ipv4/batch.go:108-120`、`ipv6/batch.go:96-108`、`internal/socket/rawconn_mmsg.go:34-47`、`internal/socket/sys_linux.go:19-26`、`internal/socket/socket.go:219-239`；`golang.org/x/sys@v0.32.0/unix/zerrors_linux.go:1674, 1968, 1983, 3226, 3234`、`unix/zerrors_linux_amd64.go:404`、`unix/syscall_linux.go:1549-1580`、`unix/syscall_unix.go:363-375`。
