# Wave5 darwin 服务端定版决策（2026-12-16）

**结论：选 (a) — 服务端 Linux-only。** darwin 上运行 srv 明确报错并指到 docs/server.md；(a) 不做新数据面，只把既有拒绝做成可审计的平台定性。

## 依据（读现有实现，非臆测）

- **Linux 服务端是三件套耦合，不是单点开关：** internal/wg/server_linux.go 硬要求 carrier: kernel（否则 ErrUnsupportedCarrier）、server.egress 非空、root，然后 openKernelCarrier → 读写 /proc/sys/net/ipv4/ip_forward（仅 0→1 时记录原值，见 decideIPForward）→ applyServerNFT 装入独立表 woobeat_srv（input 53 放行 / forward peer 隔离 drop + tunnel→egress accept / postrouting masquerade，见 server.go 的 serverNftScriptForPeers）→ 权威 DNS。UpdatePeers 同样按 carrier→nft（签名 diff）→DNS 三段串行。
- **darwin 只有客户端形态：** tun_darwin.go 的 BringUp 建 utun、ifconfig 设地址、按 AllowedIPs 装路由、起 wireguard-go Device，carrier 恒为 userspace；validateDarwinCarrier（carrier.go）显式拒绝 carrier: kernel，不静默降级。policy_darwin.go 只做客户端 split-DNS 动态 /32 路由，全仓无 pf 代码（pfctl/anchor/net.inet 在非测试代码零命中）。
- **既有拒绝点只有一个：** server_other.go（构建标签 !linux）在 validateServerMode 后返回 ErrUnsupportedServer；cmd/labctl/server.go 的 srv 原样打印该错误。
- **服务端定义即 egress：** README 现行定性为客户经宿主出口上网 + 服务端自身应答隧道名；概念文档把 hub 互通列为二期、隔离为默认。故去掉 egress NAT 的 server 不是同一产品的小改，而是新语义（见 (b)）。

## 三条路径的代价

| 路径 | 新代码面 | 与现有 ip_forward/nft 语义差异 | 安全面 |
|---|---|---|---|
| (a) 维持 Linux-only（选） | 仅错误文案一处 + 文档；无新数据面 | 零差异：Linux server 仍 kernel carrier + ip_forward 记录/还原 + woobeat_srv 整表删除 | 最小：darwin 不建接口、不改系统转发开关、不静默降级 |
| (b) userspace hub（否） | 新 server_darwin.go bring-up、tunnel 拦截包装、IP 分类/conntrack 或代理、隔离策略、State/teardown/热更新接线、放宽 server 配置校验（kernel/egress 必填）、cmdSrv 的 kernel 字面量、root 真机 e2e | 无 NAT 时 peer→公网源地址是私有隧道地址、无回程，egress 定义失效；应用层 TCP/UDP 代理又会改变 ICMP/分片/入站连接等语义。peer↔peer hub 还与现行隔离（可解析≠可达）冲突，需另立路由/隔离规格 | 应用层转发面自研：误投递/串话即跨 peer 泄漏；若改走内核转发则须开 net.inet.ip.forwarding 且无 pf 拦截，等于把 Mac 变全网路由器 |
| (c) pf 锚点 NAT（否） | (b) 的 userspace 终止 + pf 子系统：pfctl anchor 装载/整锚清空、启用状态留存与还原、主规则集冲突检测、崩溃残留清理、net.inet.ip.forwarding 记录/还原（仓内皆无） | pf 不是 nft 独立命名空间表：anchor 需主规则集引用且 pf 已启用才生效，用户主规则可覆盖或遮蔽；无独立 forward 链，pass 规则打在入接口；不存在仅 delete table 式独立回滚 | 启用/触碰全局 pf 是宿主级防火墙变更（可能锁死或放开整机），与客户端工具的最小足迹相悖；需目标 macOS 版本真机验证（仓内 real-utun 仍标 blocked） |

### 为何 (b) 不能算现有 userspace carrier 小改

可复用的是真的：carrier_userspace.go 已实现 Carrier 接口（Status/UpdatePeers 经 IpcSet 差分、Close），device.go + tun_darwin.go 已有建 utun、UAPIFromConfig、路由安装，tun_coalesce_* 亦有包装 tun.Device 的先例。**但这些只证明能终止 WireGuard peer 并热更新名单，不证明能做 hub：** Carrier 接口没有包平面钩子，wireguard-go 在 Device 内部独占 tun 的 Read/Write 循环；应用层 hub 必须拦截明文 IP 包并自研分类、状态、回程、MTU/分片与隔离，这是新建数据面的量级。仅复用 carrier 能得到的“server”只剩“peer 拨入 + 仅访问服务端 DNS”，对外无 egress、不做 hub，相对 Linux 服务端是删定义而非移植。

## 落地 (a)

- internal/wg/server_other.go：bring-up 错误明确提 Linux（三件套：kernel carrier + nft NAT + ip_forward）并指 docs/server.md，仍包装 ErrUnsupportedServer（现有测试按 errors.Is 断言不受影响）。
- docs/server.md（新建）：Linux-only 定性、部署形态、up/srv 对照表、egress/NAT/ip_forward 行为、与协调开关的关系、darwin 实际报错样例。
- README.md：Server mode 节加链到 docs/server.md。

## 后续重开条件

重开须满足对应项，而不是以 carrier 可用为由：

1. 产品上出现 darwin 托管 egress 节点的明确需求（而非仅 darwin 做客户端），且接受新增数据面的维护成本；
2. 对 (b)：先有规格回答隔离/回程/NAT 替代/ICMP/分片语义，并有 root 真机原型通过 peer 隔离、无串话、崩溃 teardown、性能不劣于基线四项验收；
3. 对 (c)：先在目标 macOS 版本证明 anchor 可在不改主规则集、不改变 pf 启用状态下装载与整锚回滚，且与用户已有 pf 规则共存的行为有测试；
4. 若仅立项 intranet hub（peer↔peer 中继、无 egress），按新功能独立评估 (b)，不借用 server 语义。
