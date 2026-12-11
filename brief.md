# brief: wireguard-lab —— 实验性自研 VPN 后端（可二次开发，不发明新协议）

日期：2026-12-11。发起人：Jun。前置调研（已完成，先读）：
- /tmp/wireguard-mesh-research-2026-12-11/research.md（mesh 产品分流能力结论）
- /tmp/wireguard-client-research-2026-12-11/research.md（许可证/A-B 结论：换算法不充分、换载体才充分）

## 决策（已定，不要推翻）
- 不自创协议：数据面加密用现成 WireGuard 协议实现（wireguard-go 或 boringtun），抗检测靠外层载体（REALITY/WSS/TLS 等）与包长/头部整形，不碰密码套件。
- 前端以后用 NSH 模板（Jun 有现成模板），本轮不做前端、不做 Tauri，只做后端核心可运行骨架。
- 语言：后端 Go 为主（生态对 TUN/规则/跨平台的支撑最成熟）；Rust 仅在评估 boringtun 嵌入时作为选项说明，不双线开工。
- 许可证纪律：实验 repo 本地学习可宽松；但代码结构上保持「核 MIT/BSD 可闭源、GPL 组件（sing-box/wireguard-tools）只能隔离在适配层或仅作对照实验」，在 README 写明每块的许可证出处。

## 本轮目标（实验骨架，一次跑通）
在本 repo 建 Go module，交付：
1. 最小客户端后端：能创建一个 WireGuard 接口（优先方案：内嵌 wireguard-go 的 conn 设备 + TUN fd；若本机权限/平台不允许，退方案用 wireproxy/tun2socks 桥接并在 README 写清取舍），支持从配置文件读 peer（公钥、endpoint、AllowedIPs）。
2. 规则转发最小版：按 destination CIDR 分流（走隧道 vs 直连），接口预留 per-app 钩子（进程名匹配，桌面端允许先只做 Linux/Windows 的 stub + 文档说明 macOS 限制）。
3. 对照实验脚本：能用 sing-box（endpoints[type=wireguard] + detour 链到 hysteria2/vless）或 mihomo 跑同一个节点做基准对照，记录连通性与延迟到 experiments/ 笔记。
4. 管理面接口预留：给以后 NSH 前端用的本地控制 API 草案（HTTP 或 unix socket，二选一写进设计文档），本轮只落接口定义与一个健康检查端点，不做全套 CRUD。

## 约束
- ~/code/gjuoun/wireguard-lab 新建 repo，第三方参考代码 clone 到 ~/code/<org>/<repo> 不进本 repo（Jun 的既有规约），实验对照二进制不入库。
- 不留 .bak 备份文件；改动直接做完读回复核。
- 本机已装 Go 1.27.1、Rust 1.100；mihomo/sing-box 本机未装，对照实验需要时自行下载到 ~/code 或 /tmp，不要提交二进制。
- macOS arm64 本机验证 TUN 需要管理员权限时，脚本要显式提示，不要静默失败；跑不通就在实验笔记里如实记录阻塞点与错误原文。
- commit 沿用 Jun 的英文祈使风格（feat:/chore: 等），单个逻辑变更一个 commit；本轮做完不要 push 远程（等 Jun 看过）。

## 验收（要能当场复现）
- `go build ./...` + `go vet ./...` 通过。
- 客户端后端能对一个真实 WG peer（实验节点自备：可用 wg-easy 起的服务端或既有云主机节点，密钥不入库、用 env/本地未跟踪文件）完成握手并通 ping，走分流规则后直连流量不受影响。
- experiments/ 有一份对照笔记：裸 WG vs 外层载体（REALITY 或 WSS）连通性/延迟对比，数字来自实测不是抄文档。

## 开放决策（写进 plan 的 Risks/Questions，不要私自扩大范围）
- wireguard-go 内嵌 vs tun2socks 桥接的最终取舍（按本机验证结果定）。
- 配置格式：沿用 WG conf（.conf）还是自研 YAML（mihomo 风格）——倾向先支持 .conf 互通，YAML 作扩展。
- 控制 API 选 HTTP 还是 unix socket。
