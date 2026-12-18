# M2-W4 NAT 研究：重绑定感知与协调式探测最小方案

> Lane: woobeat M2-W4 NAT（只读研究，未改代码）。基线: 本工作区 M1 后状态（B1 候选上报 + B2 LAN 直连）；既有研究 '~/.notebook/project/gjuoun/woobeat/research/2026-12-16/wave4-direct/w4a-magicsock-disco.md'、'w4b-woobeat-direct-design.md'；Tailscale 参考克隆 '/tmp/w4a/tailscale' @ 'b9dd394a8f1f5c41df740d33a57aeb64cac0c12e'（rev-parse HEAD 核验一致）。核心约束（brief 给定）: **kernel carrier 的 UDP socket 归 wireguard.ko，用户态碰不到；userspace carrier 可换 peer endpoint 热更新。**

## 结论先行

- **推荐形态 A′（快照触发的直连 peer endpoint 试探）**：服务端在协调器内读 srv 侧各 peer 的当前 endpoint（WireGuard roaming 学到的、即该 peer WG socket 的公网映射视角），写回快照的每节点候选集；快照 version 变化同时触发双端按**确定性排序**逐个试探直连 peer 的候选 endpoint，以握手成败作判据。kernel 与 userspace 两条 carrier 都支持这条路径（见 §0 表），不需要新探测协议、不需要独立探测 socket。
- **NAT 重绑定感知现状有三个缺口**（§1）：①本地接口地址变化只在快照 version 变化时才被重新采集上报（'cmd/labctl/up.go' 的 'reportEndpoints' 只在初次 + Poll onChange 时跑，'internal/coord/client.go' 'Poll' 只在 version 变化时回调），无人 bump version 时可永远不报；②自身公网映射（IP 不变端口变）本地无信号，唯一反馈环是 srv 观测再经快照回告——而 srv 侧 endpoint 当前根本没被读出来（'PeerStats' 无 Endpoint 字段，两 carrier 的 Status 都丢弃了它）；③对端映射变化靠直连 peer 握手 stale 被 watchdog 删除（已有，'cmd/labctl/direct.go' 15s/30s/60s），但删除即回落 hub '/24' 路由、A↔B 仍被 srv nft 隔离 drop，不是「自动恢复直连」。
- **M2-W4 最小可交付范围 = 三件套**（§4）：(1) endpoint 刷新机制修复（周期重采、变化才报）；(2) srv 观测 endpoint 回告进快照；(3) tracker 支持「按候选队列试探 + endpoint 切换时重置试探时钟 + last-good 恢复」。全部只动直连 peer，**永不试探 hub peer endpoint**。
- **分支条件**：若 kernel carrier 试探被判不可行（判据见 §4.2，代码层已可行、风险在流量窗口），范围收窄为：kernel 节点只上报 LAN 候选、只被动接收直连（roaming 自愈入站），试探只在 userspace↔userspace peer 对间启用；(1)(2) 两 carrier 照常交付。

---

## 0. 前提核对：两条 carrier 现在到底能做什么（M1 后代码）

| 能力 | kernel carrier（wireguard.ko） | userspace carrier（wireguard-go） |
|---|---|---|
| 热更新 peer endpoint | 能。'kernelPeerConfigs' 在 endpoint 非零时设 'pc.Endpoint'（'internal/wg/carrier.go:195-197'），增量下发 | 能。'uapiPeerUpdates' 已输出 'endpoint=' 行（'internal/wg/device.go:182-230'，非零才发）——W4B 审计时（旧基线）此行缺失，现已补齐 |
| 清空 endpoint | 不能。'Endpoint=nil' 表示不改，只能 remove peer 或指新值 | 不能。零值不发 'endpoint=' 行 = 不改，同上 |
| 读当前 peer endpoint（roaming 后值） | 数据在手但被丢弃：'wgtypes.Device.Peers[].Endpoint' 存在，'kernelCarrier.Status()' 只取握手时间/Tx/Rx（'carrier_kernel_linux.go:99-122'），'PeerStats' 无 Endpoint 字段（'carrier.go:41-54'） | 同样丢弃：'IpcGet' 输出含 'endpoint=' 行，'userspaceCarrier.Status()' 只解析 public_key/握手时间/tx/rx（'carrier_userspace.go:28-71'） |
| 同 socket 发非 WG 探测包（Disco 式） | 不可能。socket 归内核，用户态只能配置 peer、不能发包 | 理论可（Linux 已有自研 'bind_linux.go'），但 darwin 走默认 bind，且要与 wireguard-go 收包路径分流——成本见 §2 形态 C |
| 候选来源现状 | 两 carrier 共用：本地接口 unicast 地址 × 实际 listen port（'internal/wg/tun_linux.go:238-266' 'EndpointCandidates()' → 'candidates.go' 过滤 loopback/link-local/组播）。**不含任何公网映射** | 同左 |

- 协调面已就位：'PUT /v1/endpoints' 上报（'internal/coord/client.go:259'）、'SetNodeEndpoints' 变化才 bump version 并持久化（'internal/coord/registry.go:586-622'）、快照按 'ExposeEndpoints' 门控下发（'registry.go:722-725'）、直连选择已有「同子网优先、否则排序第一」（'cmd/labctl/direct.go' 'selectDirectEndpoint'，同子网 = IPv4 /24、IPv6 /64）。
- srv 与协调器**同进程**（'cmd/labctl/server.go:54-158'：registry + coord HTTP 都在 srv 进程内），srv 进程能直接读自己 WG device 的 peer endpoint 并写回 registry——§2 的观测回路不需要新通道。
- B2 watchdog 现状（'cmd/labctl/direct.go'）：直连 peer 从未握手 15s 删除、握手后 stale 大于 30s 删除、删除后 60s cooldown；1s ticker 靠 'Status()' 的 LastHandshake 驱动。

---

## 1. 问题 1：NAT 重绑定感知——客户端靠什么信号察觉

### 1.1 先分清「变的是谁的什么」

| 变化类型 | 本地接口地址变吗 | WG listen socket 变吗 | 对端实际影响 |
|---|---|---|---|
| 本地接口 IP 增删（换网/VPN 进出） | 变 | port 不变 | 已上报候选过期；新候选若不重报则无人可达 |
| 自身 NAT 公网映射变（IP 不变端口变 / IP 变） | **不变** | 不变（本地 socket 没动） | 对端按旧公网地址发来的包到不了；自己出站包源地址变了 |
| 对端 NAT 公网映射变 | 不变 | 对端 socket 不变 | 自己按旧地址发握手/数据石沉大海；对端若先发包，见 roaming 自愈 |

kernel carrier 拿不到「socket 远端变化」是对的——本地 socket 从头到尾没变，变的是 NAT 设备上的映射表。用户态能观测的信号只有三类：**接口地址表、WG 对 peer 的状态（握手时间/计数器/当前 endpoint）、对端发来的认证包的源地址（roaming）**。

### 1.2 现有信号盘点（按变化类型）

**信号 S1：本地接口地址变化 → 重采候选。** 'EndpointCandidates()' 每次现枚举接口，机制没问题；问题在**触发点**：'reportEndpoints' 只在 up 时跑一次 + 'Poll' 的 onChange 回调里跑一次，而 'Poll' 明确只在 snapshot version 变化时回调。即：**本机换网、但全网无人 bump version → 新候选永远不上报**，直连对端只能用过期地址试探、watchdog 删除后进 60s cooldown 反复失败。纯触发缺口，与 carrier 无关，修法见 §4 WP1。

**信号 S2：对端公网映射变化 → roaming 自愈（若对端先发）/ 握手 stale（若自己先发）。**
WireGuard built-in roaming：任一**认证通过**的入站包，其源地址即成为该 peer 的新 endpoint。userspace 源码可见 'peer.SetEndpointFromPacket'（wireguard-go 'device/peer.go:282' 附近、'device/receive.go' 多处调用）；kernel wireguard.ko 同语义（官方文档 Built-in Roaming，逐行未在本 lane 核）。含义：

- 对端映射变了、且对端**先向你发包** → 你的 carrier 自动把 peer endpoint 更新为新源地址，**直连自愈，零探测**。两 carrier 都自动生效。
- 对端映射变了、且只有你先发 → 你向旧地址发的握手无人应答，LastHandshake 变 stale → B2 watchdog 删直连 peer（已有路径）。删除后流量回 hub '/24'，A↔B 在 srv 被隔离 drop——**「感知到了，但恢复不了」**，因为新地址还没进快照。恢复要等 §2 的候选更新 + 重新试探。

**信号 S3：自身公网映射变化 → 本地无直接信号，只有间接反馈环（现状两条都断/不可靠）：**

| 反馈环 | 原理 | 现状 |
|---|---|---|
| S3a hub peer 握手 stale | 自己向 srv 发包的源地址变了，不影响自己→srv 方向（出站包创建映射，回复沿映射回）。自己映射变化对 hub 链路基本无感；静默无流量时映射超时才是 stale 常见原因，与重绑定无关 | 不能作可靠信号，不采用 |
| S3b srv 观测回告（**唯一能拿到「我的 WG 公网地址现在是什么」的环**） | srv WG device 里我方 passive peer 的 endpoint 是 WG 按 roaming 从我方入站包学的 = 我的 WG socket 经 NAT 后对 srv 方向的公网源地址。srv 写回快照，我就知道自己新的公网候选 | **断**：srv 侧 Status 不读 endpoint；registry 无该字段；快照无此视角 |

S3b 精度边界（必须写进 brief）：该观测值是「对 srv 方向」的映射。端点独立映射（full-cone 类）下对任何对端成立；地址/端口依赖型映射（symmetric 类）下对 peer 方向不成立，只能当**投机候选**排在已验证地址之后试探，失败即弃。Tailscale 用发往多台 DERP/STUN 的观测区分两种情形（'net/netcheck/netcheck.go:322' 及 'MappingVariesByDestIP'），单 hub 只能观测一个方向——这是最小方案明确接受的精度损失。

**信号 S4：peer endpoint 视角切换。** 一旦 'PeerStats' 补上 Endpoint 字段（两 carrier 数据都在手，§0），端点变化在下一次 Status 轮询（1s ticker）即可察觉：

- srv 视角：S3b 的数据源；
- 客户端视角：直连 peer 的 endpoint 被 roaming 改写 = S2 自愈事件，可据此记 last-good，试探失败切回；
- 客户端视角的 **hub peer** endpoint 变化 = srv 换地址（srv 侧 NAT 重绑定/换 IP），靠快照 'Server.Endpoint' 更新装上——与「试探」严格分开（红线见 §2.2）。

### 1.3 小结（Q1 直接答复）

- 「变化时上报」现状的盲区不在通道（PUT + change-only bump 已完备），在**采集触发**（S1 周期未接）与**采集内容**（只有接口地址，缺 S3b 的 srv 观测公网地址）。
- kernel carrier 虽然拿不到 socket 远端，但不需要：所需信号（握手 stale、peer 当前 endpoint）都是 wgctrl 'Device()' 轮询能拿的，只是现在没读 endpoint 字段。**补一个字段，kernel 的感知与 userspace 拉平**。

---

## 2. 问题 2：协调式探测的最小方案——三形态对比与推荐

### 2.1 三形态

| | 形态 A：临时切 endpoint 试探（WG 握手即探测） | 形态 B：独立探测 socket（另开 UDP 端口发 probe） | 形态 C：同 socket Disco（userspace-only） |
|---|---|---|---|
| 做法 | 把直连 peer 的 endpoint 逐个切到候选上，用「窗口内握手是否成功」判活；入站恒由同一 WG listen socket 接收 | 另起 UDP socket + 自有小协议向候选发 probe，通了再喂给 WG endpoint 切换 | 在 userspace 'conn.Bind' 层分流：非 WG 包截下做 disco ping/pong，WG 包照常；探测与数据同 socket/同 NAT 映射 |
| kernel carrier | **可行**。Endpoint 热更已有；试探不需碰 socket | 可行但无用（见风险） | **不可行**。socket 归内核，无分流点 |
| userspace carrier | **可行**。UAPI endpoint 行已有 | 可行但无用 | 可行（Linux 自研 bind；darwin 默认 bind 要新写，处理非自研 bind 时的探测面） |
| 结论的映射一致性 | 与真实数据面完全一致（就是 WG 本身） | **不一致**：独立 socket 源端口与 WG 不同，依赖型 NAT 下映射不同；probe 通 不等于 WG 地址可达。Tailscale 把 disco 与 WG 放同一 magicsock socket 正是为此（'wgengine/magicsock/rebinding_conn.go'） | 一致（同 socket） |
| 对现网连通影响 | **有窗口**：试探期该直连 '/32' 流量走被切去的（可能错的）endpoint，黑洞直至超时切下一个/切回 last-good；hub 与其他 peer 不受影响 | 无窗口——但结论不可信，等于没探测 | 无窗口：验证前双发/镜像，失败不影响中继面 |
| 新协议/状态机 | 无新包协议；tracker 加候选队列状态 | 新 probe 协议 + 端口/防火墙面 + 与 WG 状态对账 | 全套：加密 ping/pong、TxID、bestAddr 信任窗、双发镜像、bind 两平台实现 |
| 失败模式 | 耗尽则删直连 peer 回 hub 路由（现行 watchdog 语义） | probe socket 映射误导选路、误判后切错 endpoint | bind 分流 bug 吞 WG 包 = 数据面故障；复杂度高 |

### 2.2 推荐：形态 A′（A 的受控版）——快照即协调信号，不建新通道

快照 version 是已有全网广播点（Poll 至多 10s 到双端），且**候选集相同 + 排序规则相同 = 双端试探顺序相同**，天然同步。skew（一至两个 Poll 周期内一路先动）由试探窗口覆盖：先切方先向对方新候选发握手，对方 listen socket 不变、入站恒可达，其回复按 roaming 学到先发方源地址——**单边先动也能成**；双边同动只是加速 NAT 双向开洞（endpoint-dependent filtering 时双方各发各的握手即可）。

**候选优先级（确定性规则，双端一致）：** ① 同子网 advertised（现有逻辑第一）；② srv 观测公网地址（新增源，仅 'ExposeEndpoints' + 'DirectPeers' 双开时下发）；③ 其余 advertised（排序后）。

**状态机落在现有 directTracker 上（'cmd/labctl/direct.go'）：**

- 每 peer：有序候选队列、当前下标、last-good endpoint、当前 endpoint 切入时刻。现状隐患：'Observe' 在 Poll 路径把 'st.peer' 直赋为新 desired 却不重置 'addedAt'，endpoint 切换后旧时钟继续计 stale——新地址可能被旧账立刻判死，试探版必须在 endpoint 变化时重置时钟。
- 判活：切入后窗口内（沿用 never-handshaked 15s / stale 30s，或试探单设更短窗；15s 足够覆盖数次握手发起 + Poll skew）出现该 peer handshake → 成功，记 last-good，停探。
- 失败：切下一候选；耗尽则先切回 last-good 再试一窗，全败才删 peer 进 cooldown。**不得跳过 last-good**：旧地址重新生效（抖动恢复）是常见情形。
- 触发仅两类：(a) 快照变化使候选/期望变化；(b) 当前直连 handshake stale 且队列有未试候选。无变化无 stale 永不试探，杜绝周期 churn。

**红线（brief 硬约束）：**

- 只试探**直连 peer（'/32'）**，**永不试探 hub peer**：srv endpoint 单值无候选集，切错即断协调与出口。srv 换址只认快照 'Server.Endpoint'。
- 每 peer 至多一个试探在飞；不并行扫多 peer（避免 UpdatePeers 抖动与握手风暴）。
- 黑洞窗口量化口径：单候选至多 15s、N 候选最坏约 N×15s 期间该 '/32' 不通（hub 正常；该 peer 经 srv 是否可达取决于既有隔离语义）。这是 A 相对 C 的真实代价，换零新协议。

**srv 观测回路（WP2）形态：** srv 进程周期读本机 Status（补 Endpoint 后），按 public key 对到 registry 节点，写入新字段（如 'ObservedEndpoint'，校验/持久化/门控仿 Endpoints 路径 'registry.go:172-177,722-725'）。下发须注明暴露面：观测公网地址对全网快照接收者可见（沿用现有全量广播与门控，不新增 peer 对过滤模型）。映射级变化时 srv 视角随我方下一包入站即更新（roaming），回路惰性、无需周期保活；观测值滞留时试探失败即弃，无害。

### 2.3 为什么不选 B / C

- **B（独立探测 socket）**：独立 socket 的 NAT 映射与 WG 不同（按源端口/目的地分化），结论与 WG 可达性不等价，且要新开端口、协议与状态对账。唯一保留用途「判 IP 存活」由快照 + 握手即可回答。**不做。**
- **C（同 socket Disco）**：Tailscale 完整形态（disco ping/pong、bestAddr + trustBestAddrUntil、心跳 3s、信任 6.5s、sessionActiveTimeout 45s、CallMeMaybe 同步——'wgengine/magicsock/magicsock.go:4361-4395'、'endpoint.go'）。它在 userspace 可行、kernel 不可行，选它即劈成两条实现路径且要改造 bind 分流面。单 hub + LAN 优先场景不值。**留作 spike 准入项（NAT 穿透成明确需求且 B 已稳定），本轮不启动。**

---

## 3. 明确不做清单（Q3 前半，含依据与重启条件）

| 不做项 | 依据 | 何时重议 |
|---|---|---|
| 自建 STUN 服务 / 完整 netcheck | srv 观测已给「WG socket 公网映射」一个方向的等价观测，零新服务；STUN 增量只剩多方向判 symmetric——单 hub 无第二观测点，判了无处用。Tailscale STUN 链复杂度见 'net/netcheck/netcheck.go' | 需判别对称 NAT 并针对选路、或引入第二观测点（如第二 srv）时 |
| UPnP / NAT-PMP / PCP 端口映射 | 部署是内网/VPS（管理员可控），无家庭网关可谈判；引网关协议 = 攻击面 + 平台差异（W4A §6.3 同判） | 节点大量在家用网关后且拒绝手动转发时，须单独立项评审安全面 |
| DERP（多区域中继 + 测速选 home） | 只有一个 hub，选路问题不存在；且现行 A↔B 经 hub 本就被隔离 drop（Wave1 语义），DERP「中继保底」与该语义冲突，不是加组件能解决的。注意 **hub 回退 不等于 DERP**；是否给直连对放行 peer 转发是独立产品开关（W4B B1/B2 之分），不在 NAT lane 拍板 | 多 hub/多区域立项时 |
| Disco 完整版（加密 ping/pong + bestAddr + 双发镜像 + peer-relay + MTU/寿命探测） | kernel 无分流点 → 双路径实现；其收益（无窗口切换、按延迟选路）单 hub + LAN 优先无量级收益（W4A §6.1 四件套另有绑定条件） | 出现「切换窗口不可接受」实测证据，或纯 userspace 化时 |
| 对称 NAT 保证穿透 / 生日悖论端口猜测 / TURN | 映射按目的地分化时任何候选试探无效，须中继而非穿透；端口猜测无界成本（W4A §6.3「勿自创」） | 需求升为「任意 NAT 可达」时议题升级为中继方案，而非探测精度 |
| 探测 hub peer / 周期性全量再探测 | hub 单 endpoint 无候选集（红线）；无变化时再探只有 churn（上游以 change-only bump 防抖） | — |
| 用协调 TCP 源地址当 UDP 候选 | 协调是 TLS/TCP，其 NAT 映射与 WG UDP 映射无关（端口不可互用），只能给 IP 弱信号，引入会被误当可达地址。候选端口必须来自 WG socket 视角（advertised listen port 或 srv 的 WG 观测） | — |

---

## 4. 推荐 M2-W4 最小可交付范围（Q3 后半）

### 4.1 默认范围（kernel 试探判定可行时）——三工作包

| WP | 内容 | 落点文件 |
|---|---|---|
| WP1 endpoint 刷新机制 | 'reportEndpoints' 从「初次+onChange」补「周期重采（建议 30s 或与 PollInterval 同节拍）」，重采后变化才 PUT。覆盖 S1 缺口。协调协议零改动 | 'cmd/labctl/up.go' 触发点；可与现有 direct ticker 合并节拍 |
| WP2 srv 观测回告 | ① 'PeerStats' 加 Endpoint（kernel 取 'p.Endpoint'、userspace 解析 IpcGet 'endpoint=' 行）；② registry 加观测字段（校验 host:port、持久化、仅双开关时下发、变化才 bump）；③ srv 周期读 Status 回写 | 'internal/wg/carrier.go'、'carrier_kernel_linux.go'、'carrier_userspace.go'；'internal/coord/registry.go'、'types.go'；'cmd/labctl/server.go' |
| WP3 协调试探状态机 | tracker 候选队列 + 确定性排序（同子网 > srv 观测 > 其余）+ 切换重置时钟 + last-good 回切；ticker 现只在 add/remove 时 UpdatePeers，试探切换须为「endpoint 变了也下发」的新信号 | 'cmd/labctl/direct.go'、'coordinator.go'（'directPeersFromSnapshot' 出队列而非单值）、'up.go'（ticker 下发条件） |

验收核心：双 netns + SNAT 路由器模拟映射漂移后至多两个 Poll 周期内直连自愈恢复（srv 观测路径）；kernel/userspace 矩阵各一遍；全程 hub 链路与隔离零回归（srv drop counter 口径沿用既有 e2e）。

### 4.2 分支条件：kernel 路径何时判「不可行」→ 收窄

代码层已可行（§0）。判不可行只剩产品/风险层，两条任一触发即收窄：

1. **流量窗口不可接受**：派工前产品确认「直连 '/32' 黑洞至多 15s/候选、hub 不受影响」可接受；不可接受则 kernel 不试探。
2. **kernel endpoint 热更在目标环境行为异常**（UpdateOnly 不生效/重置会话）：须 WP3 前置在容器内以 kernel carrier 实测（切 endpoint 后读回 + 握手恢复），不过才算不可行，不预设。

收窄后范围（userspace 试探 + refresh 照常）：

- WP1、WP2 两 carrier 照常（观测与刷新与试探解耦，kernel 同样受益于 S1/S3b）。
- WP3 仅 userspace 启用试探；peer 对含任一 kernel 节点时直连只用同子网 advertised 单候选（现行 B2 行为），kernel 入站保持 roaming 自愈——即「kernel 只被动、userspace 主动」。是否试探由本端 carrier 类型本地判定，无需协议改动。

---

## 5. 可直接转派工的 brief（汇总 §4）

**目标**：NAT 映射漂移时直连可自愈恢复；不建 STUN/DERP/Disco；不动隔离语义与 hub peer。

**WP1（先行，独立可合）**：'cmd/labctl/up.go' 的 'reportEndpoints' 增周期重采（建议 30s），保持变化才 PUT。单测/验收：接口地址在无 version 变化时被重采上报；e2e 中途增删客户端接口地址，快照候选在 35s 内更新。

**WP2**：'PeerStats.Endpoint' 两 carrier 填充；registry 观测字段（host:port 校验、持久化、仅 'ExposeEndpoints && DirectPeers' 下发、重复写不 bump）；srv 周期读 Status 回写。验收：客户端经 SNAT 后快照出现 srv 视角公网地址且与 SNAT 出口一致；旧 state 文件兼容。

**WP3（kernel 预检过后合）**：tracker 候选队列 + 确定性排序 + 切换重置时钟 + last-good 回切 + ticker endpoint 变更下发；红线：不碰 hub peer、单飞、仅事件触发。E2E 矩阵：kernel+userspace × （映射漂移自愈 / 候选全错回落 / 关闭 direct-peers 回隔离），沿用 srv drop counter 与 ping 断言。

**非目标（派工明示）**：§3 七项不得顺带实现；A↔B 经 hub 放行仍是独立产品开关，不在本 brief。

---

## 6. Blocked / 未实测

- kernel wireguard.ko roaming 逐行行为、UpdateOnly 改 endpoint 是否保留会话：未实测（只读 lane），WP3 前置预检须容器内 kernel carrier 验证（§4.2-2）。userspace 侧 roaming 有源码锚；kernel 侧引官方 Built-in Roaming 语义。
- srv 观测在地址依赖型映射下的命中率：无实测，不引任何外部百分比；WP2 验收记录自测口径（漂移几例、几例经观测候选恢复）。
- 快照全量广播下观测公网地址的可见面沿用现有门控，未做 peer 对级过滤（W4B 已记此债）；要 peer 对粒度须另立协调面改造。
- WG 握手重试精确常量（kernel 侧）未核：窗口沿用 woobeat 自有 15s/30s 口径，不依赖上游常量。

## 7. 来源索引

- 本仓：'internal/wg/candidates.go'、'carrier.go'（含 :195-197）、'carrier_kernel_linux.go:99-122'、'carrier_userspace.go:28-71'、'device.go:182-230'、'tun_linux.go:238-266'；'internal/coord/types.go'、'registry.go:586-622'、'client.go:259' 及 Poll；'cmd/labctl/up.go:148-170' 及 direct ticker、'direct.go'、'coordinator.go'、'server.go:54-158'；'experiments/wave4-b1-e2e-2026-12-16.md'、'wave4-b2-e2e-2026-12-16.md'、'wave5-userspace-b2-e2e-2026-12-16.md'。
- 既有研究：'wave4-direct/w4a-magicsock-disco.md'（§6 取舍）、'w4b-woobeat-direct-design.md'（§3 A/B/C、§6.2 STUN-lite、§5.3 kernel 粗粒度切换推论）。
- Tailscale b9dd394：'wgengine/magicsock/magicsock.go:926,1317,4361-4395'、'endpoint.go'、'rebinding_conn.go'、'net/netcheck/netcheck.go:322'。
- wireguard-go（本仓 pin b3bc704ef0ee）：'device/peer.go:282'、'device/receive.go'；wgctrl 'wgtypes.Peer.Endpoint'。
