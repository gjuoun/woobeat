# M3-W4 验收：kernel/rules + server nft

- 日期：2026-12-18 · 波次：M3 W4（kernel/rules + server nft）
- 范围：两条 lane 的集成 + 集成期修复（harness、e2e、lint 收口）
  - Lane A：server nft near-linear isolation + atomic reload → experiments/m3w4-server-nft-2026-12-18.md
  - Lane B：DNS observer single-exec batching + double MatchDomain elimination → experiments/m3w4-dns-observer-2026-12-18.md
- 基线：main（M3 W3 完，7774661）

## 改动摘要

- server nft：共享 collect model（signature 与 renderer 同源，只 collect 一次）；隔离渲染改为命名集合
  （wb_peers_v4/v6 + 每 peer 专属集合 wb_peer_i_*），每 peer 一条 return，每 family 一条 counter drop；
  脚本字节/分配随 N 近线性（旧渲染 O(N²)）。
- server nft apply：delete+create 单次 nft -f 事务（失败回滚，表不存在时回落 create-only），消除
  delete→load 之间无隔离规则的空窗。
- DNS observer：decideRoute 只 MatchDomainRule 一次并传 ruleIdx；Linux policy 不再二次 match；
  observer 仍在 reply 前同步执行。
- 集成期修复：
  - perf-race harness：server-coord wait_tunnel 用 wg show all latest-handshakes（srv 腿接口是 woobeat-srv）；
    L5-NFT-RULES 按 PROTOCOL 只在 peers100 判（其余 cell INFO）。
  - 新 e2e：scripts/server-m3w4-n100-isolation-e2e-linux.sh（N=100 命名集合隔离）。
  - 旧 server e2e 的 drop counter 解析适配命名集合渲染（family drop 行替代 per-peer 行）。
- 说明：OnChange 顺序调查结论 NOT-A-CONTRACT（W4 lane A 报告；W5 Lane B 复核），本波未改 OnChange。

## 门（W4 验收）

| 门 | 证据 | 结果 |
|---|---|---|
| G-KERNEL-95（m1420-p1 / m1420-p4 / m8920-p1） | L1 kernel-policy 同轮：中位 99.83 / 99.69 / 97.73 | PASS |
| G-RULES-5（rules 10/100，全部 cell） | L1：中位 -4.37% ~ 3.40%（门槛 ≤5%） | PASS |
| N=100 隔离 e2e | server-m3w4-n100-isolation-e2e-linux.sh：100 peers 起、alice↔bob 隔离 drop（counter 0→4）、drop_rules=1、wb_peers_v4 覆盖 100 地址 | PASS |
| hubrelay e2e | server-m2w3-hubrelay-e2e-linux.sh（适配后重跑）：default-off / relay-on / nonwhitelist / restart-off / dynamic 五 phase 全 ok、teardown clean | PASS |
| 规则集近线性 | bench：脚本字节 N=10/100/500 = 2859 / 21489 / 105924（旧 2698 / 165868 / 4.17MB）；ns/op 10.6us / 236us / 3.10ms（旧 8.62us / 395.96us / 8.27ms） | PASS |
| L5 门（server-coord：L5-NFT-RULES / L5-THROUGHPUT） | L5 server-coord 同轮（run 20261218T182854Z）：L5-NFT-RULES[peers100] cand/base drop 规则数比 0.01（100→1 条）；L5-THROUGHPUT peers1/10/100 中位回归 -1.14 / +0.46 / -0.08（AA floor 1.39 / 1.23 / 1.00）；L5-COORD-SNAPSHOT blocked-manual（TLS bootstrap 超 harness 范围，由 internal/coord 测试覆盖） | PASS |

## 测试

- scripts/check.sh：OK（gofmt、vet、linux/darwin/windows cross build+vet、go test ./...、bash -n、golangci-lint 0 issues）
- Linux 容器 go test ./...：全部通过（internal/wg + internal/dns 182 pass，5 个环境条件 skip）
- 语义等价：TestServerNftIsolationSemanticsEquivalent 等单测覆盖重叠/重复/单 peer/relay 场景
- nft 实测探针（lane A）：delete+invalid 单次 nft -f 回滚确认；swap 成功；缺表回落成功

## 集成备注

- L5 harness 第一次实跑暴露 wait_tunnel 读 wg0 的 bug（srv 腿接口 woobeat-srv）；修复后缩短烟测与全量跑均通过。
- 旧 e2e 的 drop counter 语义从 per-pair 行改为 family 行（共享计数器）；各脚本断言（delta 增减）保持成立。
- hubrelay restart-off 原有一条方向性断言（A->B ping 后 iso(bob) 不变）在共享计数器下必然误报（iso 行不分方向，两次读数同一行）；该断言已删除（restart-off 保留 A->B ping 失败 + 共享计数器上升 + relay 行消失三项检查），删除后全量重跑五 phase PASS。
- lane A 已知 caveat：exclusive-set 的 disjoint-check 是 O(peers×prefixes) 扫描（仅检查无拷贝），输出与分配线性；
  极端嵌套前缀会放大 exclusive 片段数（有界，记录在案）。
