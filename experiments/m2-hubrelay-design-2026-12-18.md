# M2-W3 Hub 中转设计报告（2026-12-18）

范围：服务端显式 opt-in 的 client-to-client hub 中转。默认行为不变（A↔B 隔离），仅对白名单节点对在 `woobeat_srv` 的 forward 链开洞，并保留 nft 计数审计。本报告只做设计与依据整理，未改产品代码。

## 结论摘要

1. 开关放在 `server.coord.relay-pairs`，值是**无序节点名对**列表（不是全局布尔、不是公钥对）；默认空 = 关。仅服务端使用，**不下发快照给客户端**，客户端零改动。
2. nft 改造采用**在现有聚合 isolation drop 之前插入双向 relay accept 规则**，而不是从 drop 集合里减地址；relay 规则带 `counter` 和稳定 `comment` 标签，drop 规则格式保持不变。relay accept 只匹配 `iifname "woobeat-srv" oifname "woobeat-srv"`，不经过 egress masquerade。
3. 审计继续读 nft 表：relay forward 按 `woobeat-relay:<family>:<from>-><to>` 注释找行读 `packets`；isolation drop 按源地址找 drop 规则读 `packets`。热更新沿用现有 `ServerTunnel.UpdatePeers` 的签名重生成路径，但 `serverNftSignature` 必须纳入解析后的 relay 规则。
4. 文件归属按 config / nft 核心 / 文档样例 / e2e 四条互斥 lane 划分；`internal/coord`、`cmd/labctl`、客户端路径明确不改。

---

## 1. 开关形状

### 1.1 配置字段

推荐 YAML 形态（放在服务端 `coord` 块内，沿用 `expose-endpoints` / `direct-peers` 的短横线风格）：

```yaml
server:
  coord:
    relay-pairs:
      - [alice, bob]
      - [alice, carol]
```

- 字段名：`server.coord.relay-pairs`。
- Go 结构：`internal/config/types.go` 的 `CoordConfig` 增加 `RelayPairs []RelayPair`；`RelayPair` 两个规范化节点名 `A`、`B`。
- 解析：`internal/config/yaml.go` 的 `parseYAMLServerCoord` 新增 `case "relay-pairs"`，同步更新 `unknownKeyErr` 的允许键列表。
  - 必须是序列，每项是恰好两个标量字符串的序列；拒绝命令节点、边说字符串、非 2 元组。
  - 每个名字用现有 `normalizePeerName`（与 `coordinator.name` / `peers[].name` 同一套小写 DNS label 校验），不接受 `alice:bob` 这类拼接字符串，避免解析歧义。
  - 规范化：对每对按字典序排序（`alice,bob` 与 `bob,alice` 等价），拒绝自配对（`alice,alice`），去重。
- 默认值：字段缺省或空列表 = 关闭，生成的 nft 脚本与今天逐字一致；无需额外 `relay: false` 开关，空 allowlist 即默认拒绝。
- 配置变更生效方式：与现有 `coord.*` 开关一致，`labctl srv` 启动时只读一次配置（`cmd/labctl/server.go` 的 `config.LoadFile`），改配置需重启服务端；本波不做配置文件热重载。

### 1.2 白名单粒度：节点名对（推荐）

| 方案 | 判断 |
| --- | --- |
| **节点名对（采用）** | 运维可读，和现有配置里的身份一致：`coordinator.name`、`peers[].name`、DNS 记录都用节点名；`peersFromSnapshot` 也把节点名写进 `config.Peer.Name`，nft 渲染时可直接按名字解析到当前活跃 peer 的 `/32`。推荐。 |
| 公钥对 | 密码学身份更精确，但配置里要粘贴 44 字节 base64，且节点重注册换密钥后容易静默失效；操作成本高于当前威胁模型。暂不采用。 |
| 全量布尔开关 | 无法满足"指定节点对"；一旦打开会让所有新注册节点自动形成 full mesh，违背默认拒绝和最小权限，也无法按对审计。拒绝。 |

解析时机与 fail-closed 语义：

- nft 渲染时用**当前活跃 peer 列表**把名字映射到地址（`collectServerPeerAddrs` 已有按 peer 收集 v4/v6 的逻辑，只需同时保留 `peer.Name`）。
- 任一名字当前没有对应 peer（尚未注册、已删除、重命名）时，不为该对生成任何 accept 规则，**保持隔离**；不报错阻断服务端启动。这样预配置白名单可以先于节点注册写入，也避免节点下线后留下空规则。
- 若运行期出现重名 peer（理论上配置校验和 registry 都禁止），按 fail-closed 跳过而不是把地址集合合并放行。
- 名字重用风险：管理员 `DELETE /v1/nodes` 后，新节点用剩余 bootstrap token 重新注册同名节点会继承该名字的白名单。M2-W3 接受这个运维约束（与 DNS 名、`direct-peers` 的节点名语义一致），并在 `docs/coord.md` 注明：白名单按节点名匹配，节点删除后同名重建视为继承授权。若以后需要密钥级钉扎，再加可选公钥约束，不放进本波。

为什么放 `server.coord` 而不是顶层 `server`：本功能服务 coordinator 场景（直接连接失败后的 fallback 语义），节点对身份来自 coordinator 节点名；放在 `server.coord` 与 `expose-endpoints` / `direct-peers` 的服务端授权开关同层。没有 coordinator 的静态 peer 服务端保持现状隔离，不引入隐式中转入口。若未来要支持静态模式，再把解析移到 `server` 层并复用同一套名字解析即可。

### 1.3 不下发快照，客户端零改动

**结论：不需要在 snapshot 下发 relay 信息，客户端也不需要知道自己被中转。**

依据：

- 客户端在 coordinator 模式下本来就只有**一个 server peer**，其 `AllowedIPs` 是整个 pool（`cmd/labctl/coordinator.go` 的 `serverPeerFromSnapshot` 与 `applySnapshotToConfig`）：A 发给 B 的包本来就走 WireGuard 隧道交给服务端加密；B 侧的 server peer `AllowedIPs` 也是整个 pool，所以能接受源地址为 A 的路由包。中转路径的唯一障碍是服务端 forward 链的 isolation drop，不是客户端路由或 peer 配置。
- 直连失败 fallback 时，客户端删除 A→B 的 `/32` 直连 peer，流量自然回到 server peer（pool 路由），这一步已经存在（`cmd/labctl/up.go`、`cmd/labctl/direct.go`）。服务端只要在白名单对之间放行 forward，A→B 立即通；反过来关掉 relay，drop 规则重新生效，客户端同样不需要知道。
- 路由与 peer 决策都在服务端 nft forward 链完成，客户端没有需要切换的分支；`cmd/labctl/up.go` 的 poll apply 路径只处理 server peer、直连 peer 和 DNS，保持不动即可。
- 不建议现在加 `Snapshot.RelayPeers` / `relay_pairs` 字段：
  1. 下发会让每个节点看到全量中转策略（类似 `expose-endpoints` 关心的信息暴露），而本波客户端并不需要；
  2. 会进入 `Registry.snapshotConfigHash` 和版本/ETag 变化路径（`internal/coord/registry.go`），平白增加快照兼容与缓存失效测试；
  3. 对数据面行为零收益。若以后前端要展示"我这对被中转"，优先走 Admin API 或单独确认后再议。

因此 `internal/coord/types.go`、`internal/coord/registry.go`、`internal/coord/http.go` 均无需修改；relay 配置也不进入 `snapshotConfigHash`。

---

## 2. nft 规则改造

### 2.1 现有规则与插入点

当前 `internal/wg/server.go` 的 `serverNftScriptForPeers` 生成 `table inet woobeat_srv`：

- `input`：只放行 `woobeat-srv` 上 53/tcp+udp 的隧道 DNS。
- `forward`（`type filter hook forward priority filter`）：
  1. `writeServerIsolationDrops` 为每个源 peer 生成一条聚合 drop：`iifname "woobeat-srv" ip saddr <src> ip daddr <其他 peer 地址并集> counter drop`（IPv6 同理），N 个 peer 只需 O(N) 条规则。
  2. egress 放行：`iifname "woobeat-srv" oifname <egress> ct state established,related accept`，然后无条件 `iifname "woobeat-srv" oifname <egress> accept`。
- `postrouting`（`type nat hook postrouting priority srcnat`）：`oifname <egress> masquerade`。

### 2.2 开洞方式：在 isolation drop 之前插入 relay accept（采用）

对每个规范化节点对 `(alice, bob)`，若两端都在当前活跃 peer 中，则按族生成**双向**规则，插在 isolation drop 规则之前：

```nft
iifname "woobeat-srv" oifname "woobeat-srv" ip saddr 10.191.0.2/32 ip daddr 10.191.0.3/32 counter comment "woobeat-relay:ip:alice->bob" accept
iifname "woobeat-srv" oifname "woobeat-srv" ip saddr 10.191.0.3/32 ip daddr 10.191.0.2/32 counter comment "woobeat-relay:ip:bob->alice" accept
```

- 只对同一地址族生成规则；IPv6 对应 `ip6 saddr ... ip6 daddr ...` 和 `woobeat-relay:ip6:...` 注释。
- 一个 peer 有多个前缀时，按源集合 × 目的集合用现有 `nftAddrSet` 渲染；每对只生成一条源规则（同族合并），但服务端配置/coordinator 目前保证每个 peer 恰好一个 host prefix。
- 排序确定性：节点对按规范化 `(A,B)` 排序，每对先 `A->B` 再 `B->A`，族内地址排序；保证同样输入生成同样脚本，便于签名和测试。
- 选择 accept 前置而不是从 `writeServerIsolationDrops` 的目的集合里减去对端地址：
  - 非白名单流量仍命中原有聚合 drop 规则，语义和现有测试完全不变（`TestServerNftScript` 里统计 ` drop` 行数、精确断言 daddr 集合都不受影响）；
  - 白名单流量直接命中自己的 accept 规则，能留下**按方向、按对**的 forward 计数；减法方案只有剩余 drop 计数，审计不到"确实走了中转"；
  - 避免处理地址重叠/多 peer 共享前缀时的集合减法边界，未知名字自然没有 accept 规则，fail-closed。
- 规则加 `oifname "woobeat-srv"`：中转数据包进入隧道接口、目的地址是 B 的隧道地址，内核连通路由又把它从 `woobeat-srv` 发回 B。限定出接口为 `woobeat-srv` 可保证规则只作用于隧道内转发，即便路由异常也不会把隧道 IP 放行到 egress 网卡；限定 `iifname "woobeat-srv"` 保证只放行来自隧道的源包。

forward 链最终顺序：

1. relay accept（白名单对、双向、带 counter+comment）
2. isolation drop（原有聚合规则、`counter drop`，格式不变）
3. egress established/related accept
4. egress accept

### 2.3 与 egress NAT 的顺序

- nft hook 顺序上，`forward`（priority filter）在 `postrouting`（priority srcnat）之前；relay accept 在 forward 链最前面，先于隔离 drop 和 egress accept。
- relay 包的 `oifname` 是 `woobeat-srv`，不会命中 `postrouting` 里 `oifname "<egress>" masquerade`，因此**不做源地址改写**：B 看到的源地址仍是 A 的隧道地址，回包目的地址仍是 A，经 B 的 server peer（pool 路由）发回服务端后再命中反向 relay accept。如果被 masquerade 成服务端隧道地址，B 的回包会发给服务端自身而不是 A，中转会断。
- 不需要在 `postrouting` 加任何 relay 规则，也不需要改 `input` 链（DNS 仍只看 `iifname woobeat-srv`）。
- 现有 `server.egress` 校验只要求非空；若把 egress 配成 `woobeat-srv`，masquerade 会命中 relay 包导致故障。实施时建议在 `validateServerMode` / `validateServerCoord` 侧补一条明确拒绝（或在文档注明），防止误配。

### 2.4 计数命名与审计可见性

- relay accept 规则使用 nft **匿名 `counter` + 规则 `comment`**：`comment "woobeat-relay:<family>:<from>-><to>"`，例如 `woobeat-relay:ip:alice->bob`。注释 token 无空格、名字已规范化为小写 DNS label，`nft list table inet woobeat_srv` 会把 `counter packets N bytes M comment "..."` 打印在同一行，用固定字符串 grep 即可定位。双向各自独立计数，便于证明某一方向的转发。
- 不给 relay 用 named counter：comment 方案不需要在表级声明 counter 对象，也避免 nft 名字转义/重名问题，和现有匿名 counter 的使用习惯一致。
- isolation drop 保持现有 `counter drop` 行格式不变（不加 comment、不拆成按对规则），现有测试和 e2e 对 `drop` 行的解析不受影响；一个源 peer 的 drop counter 聚合该源所有未放行目的地，白名单对不再出现在该源的 daddr 集合里。

### 2.5 热更新路径

现成先例：`ServerTunnel.UpdatePeers`（`internal/wg/server_linux.go`）已经封装了原子热更新：

1. 锁 `t.mu`，先比较 `peersList`；
2. `carrierUpdatePeers` 更新 WireGuard peer；
3. 若 `serverNftSignature(t.conf, next)` 与 `t.appliedNFTSig` 不同，调用 `applyServerNFTForPeersFn(t.conf, next, nil)`——内部先 `nft delete table inet woobeat_srv` 再 `nft -f -` 整表重建；
4. 更新 DNS，最后提交 `peersList`；任一步失败保留旧 `peersList`，下次 poll 重新收敛。

relay 改造不需要新机制，但有两个关键点：

- `serverNftSignature` 目前只拼接 `serverEgress` 和每个 peer 的地址；**必须把 relay 的有效解析结果纳入签名**（例如按当前 peers 解析出的规范化 relay 规则集合，或 canonical 白名单 + 每个 peer 的 `Name` + 地址）。否则节点重命名（地址不变）或白名单节点注册/删除后，签名可能不变而跳过 nft 重载；现有测试 `TestServerUpdatePeersSkipsUnchangedNFTAndNoop` 正依赖只看地址的跳过逻辑，需要扩展覆盖"改名但 relay 解析变化 → 重载"。
- `applyServerNFTForPeers` 是删表重建，因此**每次 nft 重载都会把 relay 和 drop 的计数器归零**。这是现有行为，e2e 在节点变更/重启后必须重新取 baseline，不能跨重载做 delta 断言。
- `relay-pairs` 本身来自静态配置，改它仍需重启 `labctl srv`；重启后 `BringUpServer` 重新生成脚本并重置计数器。coordinator 快照变化驱动 `UpdatePeers` 时，relay 规则按最新活跃 peer 自动增删。

---

## 3. 审计：forward/drop 计数在 e2e 中如何读取断言

现有 e2e（`scripts/server-m2w2-e2e-linux.sh`、`scripts/server-b2-userspace-direct-e2e-linux.sh`）的惯例是：

```bash
dcsh 'ip netns exec wgsrv nft list table inet woobeat_srv'
# 再 grep 规则行，awk 取 packets 字段
```

实施时沿用同一模式，但按新规则拆成两类 helper：

1. **relay forward 计数**（按方向）：
   - 定位：`nft list table inet woobeat_srv | grep -F 'woobeat-relay:ip:alice->bob'`。
   - 读取：`awk '/packets/ {for (i=1;i<=NF;i++) if ($i=="packets") {print $(i+1); exit}}'`（与现有 `srv_drop_packets` 相同）。
   - 规则不存在时 helper 返回空，正好用于断言"relay 关时规则不存在"。
2. **isolation drop 计数**（按源 peer）：
   - 现有 m2w2 的 `srv_drop_line` 用 `grep -F 'ip daddr 10.191.0.3'` 找 alice 的 drop 行；开启 alice↔bob 后 bob 地址会从 alice 的 daddr 集合里消失，这个 helper 会失效。
   - 新 helper 只按源地址 + `drop` 定位（每个源每个地址族只有一条聚合 drop 规则）：`index($0,"ip saddr 10.191.0.2") && /drop/`，再取 `packets`。断言非白名单流量时用这个计数。
3. **规则存在性**：
   - `nft list table inet woobeat_srv | grep -F 'woobeat-relay:ip:alice->bob'` 有/无，分别证明开洞/恢复隔离。
   - 可顺带 grep 整行打印到日志，作为计数证据。

断言方式（所有 before/after 必须在同一段无 nft 重载的稳态内）：

- relay 开 + 直连关：A→B ping 前记录 `relay(alice->bob)`、`relay(bob->alice)`、`iso(alice)`、`iso(bob)`。ping 成功后断言两个 relay 计数都增加（请求命中 `alice->bob`，回包命中 `bob->alice`，delta ≥ ping 次数或至少 > 0），`iso(alice)`/`iso(bob)` delta 为 0。
- 非白名单对：A→C ping 失败后断言 `iso(alice)` delta > 0（且不存在 `woobeat-relay:ip:alice->carol`）；同时 A↔B 的 relay 断言仍成立。
- relay 关 / 隔离恢复：断言 relay 注释行不存在；A→B ping 失败；`iso(alice)`（或对应源）delta > 0。
- 方向性：分别测 A→B 与 B→A，避免只验证单向规则；IPv4 是 coordinator pool 的默认场景，IPv6 用 `internal/wg` 单测覆盖渲染顺序与族正确性。
- 计数器读取的是 packets（可同时日志记录 bytes 与整行原文）；nft 重载/服务端重启后计数器从 0 开始，按上述方式重新取 baseline。

---

## 4. 文件级实施清单（互斥归属）

所有文件只归一个 lane，避免并行修改冲突；未列出的文件不改。

| Lane | 文件 | 改动 | 互斥说明 |
| --- | --- | --- | --- |
| **A. 配置解析** | `internal/config/types.go` | 定义 `RelayPair`，`CoordConfig` 增加 `RelayPairs []RelayPair` 及注释（默认空 = 关闭） | 不碰 yaml 解析和 wg |
| A. 配置解析 | `internal/config/yaml.go` | `parseYAMLServerCoord` 解析 `relay-pairs`（严格 2 元组、`normalizePeerName`、排序规范化、去重、拒绝自配对），更新 unknown-key 允许列表 | 同上 |
| A. 配置解析 | `internal/config/coord_config_test.go`（或新 `relay_config_test.go`） | 解析成功/默认关/非序列/元组长度错误/非法名字/自配对/重复与顺序规范化/未知键提示 | 只改配置测试 |
| **B. nft 渲染与热更新** | `internal/wg/server.go` | `serverNftScriptForPeers` 在 isolation drop 前输出 relay accept 规则；名字→peer 地址解析（fail-closed）；`serverNftSignature` 纳入解析后的 relay 规则；保持 drop 行输出不变 | 唯一修改 nft 生成逻辑的文件 |
| B. nft 渲染与热更新 | `internal/wg/server_test.go` | 新增 nft 脚本测试：默认关与旧输出一致；白名单开洞在 drop 之前且双向/双族；非白名单仍 drop；未知/重名 fail-closed；规则顺序与 counter/comment 文案；drop 行数统计不回归 | 只改 wg 单测 |
| B. nft 渲染与热更新 | `internal/wg/server_update_linux_test.go` | 签名变化触发 nft 重载（relay 解析结果变化、节点改名、节点注册/删除）；无变化仍跳过；失败不提交的既有行为回归 | 同上 |
| **C. 文档与样例** | `configs/server.yaml.example` | `coord` 示例块追加注释化的 `relay-pairs: []` 示例与默认关说明 | 只改样例 |
| C. 文档与样例 | `docs/coord.md` | 增加 "Hub relay" 一节：开关、节点名对语义、默认关、restart 生效、不改变客户端/快照、审计计数器、节点名重用约束；更新 Boundaries 中"无 hub relay"表述 | 只改文档 |
| C. 文档与样例 | `docs/server.md`（可选小改） | 如服务器章节列出 coord 开关，补充 relay 默认关说明 | 与 A/B/D 不重叠 |
| **D. e2e 验收脚本** | `scripts/server-m2w3-hubrelay-e2e-linux.sh`（新建） | 三节点 netns 场景：relay 开/关、非白名单、独立方向计数与 drop 计数 helper、规则存在性断言、teardown 清理 | 新建独立脚本，不改旧 m2w2/wave5 脚本 |

明确不修改（保持边界）：

- `internal/coord/types.go`、`internal/coord/registry.go`、`internal/coord/http.go`：快照格式、版本、ETag、Admin API 均不变。
- `cmd/labctl/server.go`：`effectiveConf` 已保留 `conf.Server.Coord` 并传入 `BringUpServer`；无需新增接线。
- `cmd/labctl/up.go`、`cmd/labctl/direct.go`：客户端零改动；直连失败删除 `/32` peer 后自然回落到 server peer。
- `internal/wg/server_linux.go`：`UpdatePeers` 与 `applyServerNFTForPeers` 路径已满足需求；只通过 `server.go` 的脚本/签名函数变化生效（若实施时需要日志打印 relay 规则数，再单独归属，避免并行改此文件）。
- `internal/wg/policy_nft.go` 及客户端策略/测试：客户端 nft 表与分流规则不动。

---

## 5. 验收场景表

前置：Linux netns + kernel carrier，server coordinator 模式（`server.coord`），节点 alice=10.191.0.2、bob=10.191.0.3、carol=10.191.0.4；"直连关"指服务端/客户端 `direct-peers` 关闭（或客户端不建 `/32` 直连 peer），流量必经 server peer。

| # | 配置 / 前置 | 操作 | nft 与行为断言 | 覆盖目标 |
| --- | --- | --- | --- | --- |
| 1 | 默认：无 `relay-pairs`；A、B 在线；直连关 | A→B ping；检查 nft 表 | ping 失败；表中无 `woobeat-relay` 行；`iso(alice)`/`iso(bob)` 计数增加；生成的脚本与改动前逐字一致（单测覆盖） | 默认关、向后兼容 |
| 2 | `relay-pairs: [[alice, bob]]`；直连关；A、B 在线 | A→B 与 B→A ping | 双向 ping 成功；`woobeat-relay:ip:alice->bob` 与 `woobeat-relay:ip:bob->alice` 均存在且 packets 增加；`iso(alice)`/`iso(bob)` 的 drop 计数在 ping 前后不变 | relay 开 + 直连关通 |
| 3 | 同 #2，增加 carol 在线（不在白名单对中） | A→C、C→A、B→C ping | 均失败；对应源的 isolation drop 计数增加；表中无 `alice->carol`/`carol->alice`/`bob->carol` 等 relay 行；A↔B 仍成功且 relay 计数增加 | 非白名单对不受影响 |
| 4 | 先按 #2 启动并确认 A↔B 通；随后移除 `relay-pairs` 重启 `labctl srv`（保持相同密钥/接口/地址，客户端配置不变） | 等待客户端重新握手/可通信；A→B ping；检查 nft 表 | 表中不再有 `woobeat-relay` 行；A→B ping 失败；`iso(alice)`（或 A→B 方向对应源）drop 计数增加；服务重启后计数从 0 起重新取 baseline | relay 关隔离恢复 |
| 5 | 白名单预配置 `[[alice, bob]]`，bob 尚未注册；A、C 已注册 | 注册 bob 触发 `UpdatePeers`；检查 nft；再删除 bob（Admin DELETE）触发 `UpdatePeers` | 注册后 nft 重载并出现 `woobeat-relay:ip:alice->bob`/`bob->alice`，A→B 可通；删除后 relay 行消失、隔离恢复、drop 计数可增长；重载后计数器归零 | 动态节点 + 签名/热更新收敛 |
| 6 | 单测：静态 IPv6 peers `fd00::2/128`、`fd00::3/128` 白名单 vs 非白名单；以及多 peer 混合族 | `serverNftScript` 单测 | 白名单生成 `ip6 ... woobeat-relay:ip6:...` accept 且在 `ip6 ... counter drop` 之前；非白名单保持聚合 drop；无自隔离规则；无重复/非确定顺序 | IPv6 与规则渲染回归 |
| 7 | 直连开（可选回归，保持现有 m2w2/b2 场景） | A↔B 建立直连 peer 后 ping | ping 走直连；server drop 计数不增加；接入 relay 规则不改变直连路径行为 | 不影响现有 direct-peers |

实现后建议的本地验证顺序（实施 lane 执行，本报告未执行）：

```bash
gofmt -l internal/config internal/wg
go test ./internal/config ./internal/wg -count=1
GOOS=linux go vet ./internal/config ./internal/wg ./cmd/labctl
GOOS=linux go test -c -o /tmp/woobeat-wg-linux.test ./internal/wg
# Linux 有 Docker/netns 时运行新 e2e：
# bash scripts/server-m2w3-hubrelay-e2e-linux.sh
```

---

## 6. 风险与边界备注

- **名字即授权**：白名单按规范化节点名匹配；删除节点后同名重新注册会继承白名单。文档明确此运维语义；不引入公钥钉扎以保持配置可读性。
- **配置非热更新**：`relay-pairs` 改值需重启 `labctl srv`；节点注册/删除经 coordinator 热更新自动重算 nft。
- **计数器归零**：nft 整表重建会重置 relay/drop 计数，e2e 断言必须在无重载窗口内取 before/after。
- **egress 误配**：`server.egress` 若等于 `woobeat-srv`，postrouting masquerade 可能改写 relay 源地址；实施时在配置校验拒绝或文档警告。
- **IPv6**：coordinator pool 目前 IPv4-only，IPv6 relay 仅通过 nft 渲染单测保证；不扩展 pool。
- **不改变既有隔离承诺**：无 `relay-pairs` 时脚本与今天一致；Direct peers 仍是旁路，不经服务端，因此其不可见于服务端审计的既有边界不变。
