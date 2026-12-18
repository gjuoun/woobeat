# Wave5 down 全量清理审计 (2026-12-16)

范围: Linux client (kernel / userspace+policy)、Linux server (kernel)、darwin client。
方法: 逐项读 BringUp 创建点、Close 路径、CleanupLeftovers 残留路径与 state 字段后对表。本 lane 只补 down 残留清理缺口，不改 up/Close 语义；容器实测归后续 e2e lane。

## 结论摘要

- 缺口已补: 进程已死时 down 靠 state 文件即可删接口、connected 路由、policy 路由表 51820、按完整规则规格删 fwmark ip rule、删 nft 表 (woobeat / woobeat_srv)、删 woobeat-app-* cgroup、server 按记录还原 ip_forward、删两份 state 文件。
- 幂等: 重复 down 不报错 (exit 0 并注明已清理); 两份 state 都缺失时不要求 root、不报错。
- 精确匹配: 只删 woobeat 自有产物 (表名 woobeat / woobeat_srv、表号 51820、pref 5180-5185+fwmark 规格、接口名 woobeat / woobeat-srv、cgroup 前缀 woobeat-app-)，不碰他人规则。
- 已知残留 (有意不动，见表尾): route_localnet=1、sing-box 外部产物、darwin 动态 /32 路由、coordinator 缓存文件。

## 路径 A: client kernel，无 policy (simple CIDR)

| 创建物 | 创建点 | 正常 Close | 进程已死时 down | 残留结论 |
|---|---|---|---|---|
| wireguard 接口 woobeat + 地址 (connected 路由随地址) | carrier_kernel_linux.go openKernelCarrier netlink LinkAdd/AddrAdd | kernelCarrier.Close LinkDel | CleanupLeftovers -> cleanupClientLeftovers deleteLink (ip link del dev woobeat，仅精确名) | 无 |
| 设备 fwmark 0x51820、UDP 监听 socket | wgctrl ConfigureDevice fwmark | 随 LinkDel 消亡 | 随 ip link del 消亡 | 无 |
| connected 路由 (AllowedIPs 中 local 外的条目，state.Routes 记录) | tun_linux.go BringUp AddIPRoute | Tunnel.Close 逐条 DeleteIPRoute | cleanupClientLeftovers 逐条 ip route del dev woobeat，已消失不报错 | 无 (注: 他人预置的同名路由若被 BringUp 以 exists 通过记入 routes，Close/down 亦会删，与既有语义一致) |
| policy nft 表 / ip rule / 路由表 51820 | 不创建 (needsLinuxPolicy 为假) | 不涉及 | cleanupPolicyLeftovers 无条件尝试删 inet woobeat 表与 5180-5185 完整规格 rule (缺失容忍)；51820 flush 仅 state.RouteTable==51820 时 (本路径记录 0，跳过) | 无 |
| state 文件 /tmp/woobeat-state.json | cmd/labctl/up.go SaveState | up 信号路径 RemoveState | down RemoveState | 无 |

## 路径 B: client kernel / userspace + policy

userspace 差异仅接口创建: tun.CreateTUN(woobeat) + ip address add + ip link set up，进程死则 TUN fd 关闭、接口自动消失，down 的 ip link del 容忍缺失。

| 创建物 | 创建点 | 正常 Close | 进程已死时 down | 残留结论 |
|---|---|---|---|---|
| 接口 woobeat (kernel netlink 或 userspace TUN) + 地址 | openKernelCarrier / openUserspaceLinux | kernelCarrier.Close LinkDel / userspaceCarrier.Close dev Down + tdev.Close | ip link del dev woobeat (缺失容忍) | 无 |
| 路由表 51820 default dev iface | policy_linux.go startLinuxPolicy ip route replace table 51820 | linuxPolicy.Close FlushIPRouteTable(51820) | state.RouteTable==51820 才 ip route flush table 51820 | 无。state 在 BringUp 成功后统一写 route_table，缺记录=未装 policy 的保守跳过 |
| ip rule pref 5180-5185 (5184/5185 仅 FullTunnel) | BuildIPRuleSpecs + ip rule add pref N Args | Close 按已存 lp.ipRules 逆序 ip rule del pref + 完整 Args | 按常量重建全量规格逆序删: 5185 lookup 51820; 5184 lookup main suppress_prefixlength 0; 5183 fwmark 0x51823 lookup 51820; 5182 fwmark 0x51822 lookup main; 5181 fwmark 0x51821 lookup 51820; 5180 fwmark 0x51820 lookup main。缺失容忍 | 无。同 pref 同 mark 但 lookup 不同的他人规则不误伤 (规格必须全中) |
| nft 表 inet woobeat (含动态 timeout set) | policy_linux.go applyNFT (先删旧表) | Close exc.Command nft delete table inet woobeat (nftLoaded 时，报错计入 firstErr) | runner.exec nft delete table inet woobeat，缺表容忍并审计输出 | 无 |
| split-DNS 监听进程 (up 进程内 dns.Server) | startLinuxPolicy dns.NewServer | policy.Close dnsSrv.Close | 随 up 进程死亡自动消亡；down 不按端口杀进程，只对 state.PID 发 SIGTERM (活着时) | 无 |
| /proc 进程 watcher、cgroup 目录 /sys/fs/cgroup/woobeat-app-<app> 及被移入的进程 | setupAppCgroups + watchProcCgroups | Close 停 watcher，按 lp.appCgroups 把 cgroup.procs 写回 root 后 rmdir | cleanupAppCgroupLeftovers 按前缀 woobeat-app- 扫描 cgroupRoot，先移回 procs 再删目录 (state 无 app 名单，故靠前缀精确匹配 woobeat 自有目录) | 无 (非空删不掉留待下次 down；他人 cgroup 不动) |
| route_localnet=1 (conf/all) | DNS redirect 且 Listen 非 127.0.0.1/0.0.0.0 时写入，无 orig 记录 | Close 不还原 (既有行为) | down 不还原: 全局开关且无原始值记录，还原为 0 可能破坏他人配置 | 残留: 保持 1。需后续 lane 记录 orig 或文档提示 |
| connected 路由 (非 FullTunnel 时 AllowedIPs 条目) | BringUp AddIPRoute | Close 逐条删 | cleanupClientLeftovers 逐条删 (跳过 local 内条目不入 state) | 无 |
| state 文件 | SaveState (含 RouteTable) | RemoveState | RemoveState (up 若 Close 失败提前退出未删 state，down 兜底删) | 无 |

## 路径 C: server kernel (labctl srv)

| 创建物 | 创建点 | 正常 Close | 进程已死时 down | 残留结论 |
|---|---|---|---|---|
| 接口 woobeat-srv + 地址 | BringUpServer openKernelCarrier(serverInterfaceName, fwmark=0) | closeLinux carrier.Close LinkDel | cleanupServerLeftovers deleteLink 仅 woobeat-srv 精确名 (netlink)，缺失不报错 | 无 |
| ip_forward 0->1 | server_linux.go decideIPForward: 仅当原值 0 时写入 1 并记录 orig=0 指针；原值 1 不动、不记录 | closeLinux origIPForward 非 nil 才写回并置 nil | cleanupServerLeftovers 仅 IPForwardOrig 非 nil 且 ==0 才还原。记录为 1 的 (损坏/外来 state) 不动 | orig=1 场景保持 1 (正确，原值即 1)；orig=0 已还原 |
| nft 表 inet woobeat_srv | applyServerNFTForPeers | closeLinux deleteServerNFTTable (缺表不报错) | 仅表名精确 woobeat_srv (空记录回退默认 woobeat_srv) 才 nft delete table inet woobeat_srv；外来表名不动。缺表容忍 | 无 |
| 权威 DNS 监听 (tunnel IP:53，srv 进程内) | BringUpServer dns.NewAuthoritativeServer | ServerTunnel.Close dnsCloser.Close 后 closeLinux | 随 srv 进程死亡消亡；活着时 down 向其 PID 发 SIGTERM (新增与 client 对称) | 无 |
| server state /tmp/woobeat-server-state.json | cmd/labctl/server.go SaveServerState | srv 信号路径 RemoveServerState | down 独立处理: CleanupLeftovers(server state) + RemoveServerState，缺失不报错 | 无 |

## 路径 D: darwin client (仅对照，非本 lane Linux 目标)

| 创建物 | 创建点 | 正常 Close | 进程已死时 down | 残留结论 |
|---|---|---|---|---|
| utun 接口 + connected/explicit 路由 | tun_darwin.go BringUp | Close policy.Close + DeleteRoute 逐条 + carrier.Close | CleanupLeftovers 删 state.Routes (已消失容忍，本 lane 补) | state 内路由无残留 |
| 动态 DNS /32 路由 (policy dynHost) | policy_darwin.go onDNSResolve AddRoute | darwinPolicy.Close 逐条删 | 不在 state 中，down 不删 | 残留: darwin 崩溃场景动态路由需人工 route delete 或重启后由系统回收。不在 Linux down 范围 |
| server state (darwin) | 不创建 (srv 仅 Linux) | 不涉及 | CleanupLeftovers(server) 返回 ErrUnsupportedServer，down 记错误状态 | 显式拒绝，不静默成功 |

## down 命令行为矩阵

| 情形 | 行为 | exit |
|---|---|---|
| 两份 state 均缺失 | 打印 already cleaned (no woobeat state found)，不要求 root | 0 |
| 只有 client 或只有 server state | 只处理存在的一份，另一份按缺失跳过 | 0 (清理出错为 1) |
| client 进程存活 | SIGTERM 等待退出 (Close 自行清理)，随后仍跑 CleanupLeftovers+RemoveState 兜底 (up 若 Close 失败未删 state 时尤其需要)，全部容忍重复删 | 0 |
| server 进程存活 | 同 client (本 lane 新增: 此前只在 client 内联路径注释称由信号路径处理，server PID 从不被 down 发信号) | 0 |
| 进程存活但 10s 不退出 | 打印 did not exit，继续按 state 清理残留 | 0 (清理本身出错为 1) |
| 进程已死 | 靠 state 独立清理 (下两节)，不依赖原进程 | 0 |
| state 损坏 (parse 错误) | 打印错误直接退出，不尝试部分清理 | 1 |
| 非 root 且有 state | 保持原提示 sudo + exit 77 | 77 |
| 带参数 | 用法错误 | 2 |

## 本 lane 补齐的缺口 (改后文件)

- cmd/labctl/down.go: 双 state 独立加载 (缺失不报错、损坏报错、均缺失 exit 0 注明已清理)；server 与 client 进程同等 SIGTERM+等待；信号成功后仍跑 leftover 兜底一次 (up/srv 进程 Close 失败未删 state 时收口)；downSignalTimeout 为 var 供测试。
- internal/wg/state.go: cleanupServerLeftovers 精确匹配 (表名 woobeat_srv、接口 woobeat-srv、orig 仅 ==0 还原)、isAlreadyGoneErr/isMissingNFTTable 容忍缺失、新 cleanupClientLeftovers (路由逐条删+错误语义、仅 woobeat 接口删、坏路由报错)。
- internal/wg/policy_linux.go: cleanupPolicyLeftovers 重建全量规格删 5180-5185 (此前仅按 pref 删且走 exec.Command 不经 Runner)、表号 51820 才 flush (此前任意 table>0 都 flush)、nft 删表走 Runner 审计、新增 cleanupAppCgroupLeftovers 前缀扫描；moveCgroupProcsToRoot 与 Close 共用；cgroupRoot 改 var 供测试 fixture。
- internal/wg/tun_linux.go: CleanupLeftovers 改走 cleanupClientLeftovers + deleteClientLink (ip link del woobeat，缺失容忍); 此前对任意接口名 DeleteLink 且路由删除错误被吞。
- internal/wg/tun_darwin.go: 路由已消失容忍 (幂等)，坏路由仍报错，server 拒绝语义不变。
- 未改: server_linux.go Close 与 BringUp 语义 (审计确认全覆盖，仅 route_localnet 类残留见下)；sing-box 无任何代码创建路径 (README 载其为 /tmp 外部对照实验二进制)，down 不碰其产物，e2e 若用 sing-box TUN 由该进程自理。

## 明示残留 (down 不处理，归后续 lane / 人工)

1. net.ipv4.conf.all.route_localnet=1: policy 创建、无 orig 记录、Close/down 皆不还原。建议后续在 policy state 补 orig 或在 Close 还原为创建前值。
2. sing-box 规则集/接口: woobeat 代码从不创建，down 不得按猜测的表名删除。e2e 中若 sing-box 残留由实验脚本自理。
3. darwin 动态 DNS /32 路由: 不落 state，崩溃残留无法由 state 还原决定。
4. coordinator 状态/缓存文件 (cmd/labctl serve 与 coord state-file): 非隧道产物，down 不删。
5. BringUp 以 route already present 通过的他人预置路由: Close/down 按 state 记录删除，与既有语义一致，未改。

## 验证

- 单测: internal/wg/state_test.go (server 精确匹配/外来不动/幂等、client 路由与接口、外来接口不删、坏路由报错、state JSON 往返含 ip_forward_orig=0)、internal/wg/policy_cleanup_linux_test.go (精确 argv 8 条、表号不对不 flush、缺失全容忍、cgroup 前缀清理与 procs 移回)、cmd/labctl/down_test.go (loadDownState 缺失/存在/损坏、无 state 幂等 exit 0、参数 exit 2、信号已死 pid 速返)。
- go test ./... -count=1、GOOS=linux go vet ./...、gofmt 干净。容器内真实 ip/nft/netlink 验收归后续 e2e lane。
