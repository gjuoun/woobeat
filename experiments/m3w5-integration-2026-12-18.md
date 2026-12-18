# M3-W5 验收：DNS scale + coord scale

- 日期：2026-12-18 · 波次：M3 W5（DNS forwarding plane scale、server/coordinator scale）
- 范围：两条 lane 的集成 + 集成期修复（harness、lint 收口）
  - Lane A（dns）：transport 连接池复用、miss 路径单次解析、LRU 驱逐 → experiments/m3w5-dns-scale-2026-12-18.md
  - Lane B（coord）：Authenticate hash 索引 O(1)、RWMutex、fsync 出锁、端点批量持久化 → experiments/m3w5-coord-scale-2026-12-18.md
- 基线：M3 W4 完成态（named-set isolation + atomic reload + DNS 单次匹配）；W5 门均为同轮同机 cand(W5 integrate) vs base(W4)。

## 改动摘要

- DNS transport：plain UDP/TCP 连接池（{network,addr,mark} key，单查询借出、成功才回池、失败丢弃、复用连接非超时失败重试一次）；DoH 单缓存 http.Transport keep-alive；DoT 每上游 4 连接池（每连接一次一问，无 pipeline 混帧）；AuthoritativeServer.Close / Server.Close 关闭池内连接。
- DNS miss 路径：ParseQuery 结果（parsedQuery）贯穿 fast path，只解析一次；ExtractAnswerIPs 不再重复执行；cacheLookupNormalized 跳过 key 归一化复用。
- DNS cache：LRU 顺序驱逐（lastUsed 序号），语义/TTL 不变。
- coord registry：mu 改 RWMutex；Authenticate 走 credIndex hash 查找 + 常量时间比较（O(1)，与 N 无关）；新增 snapshotAuthenticated 单次 RLock 完成鉴权+ETag+304/200；Snapshot() 锁内拷贝 header、锁外 clone。
- coord persist：writeMu 串行写、fsync 在锁外执行（EndpointUpdatePersist 4.84/4.96ms，旧 6.52/6.30ms）；新增 SetObservedEndpointsBatch 一批一 fsync（ObservedEndpointsBatchN）。
- 集成期修复：
  - perf-race harness：base-dirty 的 git_dirty 调用补 `|| true`（非 git 的 --base-dir（如 LayerFS workspace）下 git status 退出 128 会掀翻整 run；与 cand 侧守卫一致）。
  - lint 收口：删除两条 lane 重构留下的死函数（dns cacheLookupInto、coord snapshotLocked），golangci-lint unused 归零。

## 门（W5 验收）

- L4-QPS（dns suite 同轮，run 20261218T185640Z）：**FAIL（harness 负载伪影，见下）**。12 cells：tcp-hit/udp-hit 六格 median delta −0.04% ~ +0.13%（INCONCLUSIVE，均在 AA floor 1% 内）；miss 六格中 udp 三格 ≈0（INCONCLUSIVE）、tcp-miss-r10/r100 ≈0（INCONCLUSIVE）、tcp-miss-r0 −2.71%（FAIL，p95 +11.55%）。
- 根因：dnsload 以固定速率发压（默认 DNS_QPS=1500），base 与 cand 实际完成量均为 ~1500.0 qps（p50 ~0.14ms，离饱和远），≥5% 改善门在此负载下结构性不可测。另注 tcp-miss-r0 后两轮 cand 出现真实劣化（r2/r3 qps 1457.9/1382.6、p50 0.65/0.70ms，base 同轮仍跑满），疑似持续 TCP miss 负载下连接池与上游 stub 的交互（r10/r100 与 udp-miss 未复现），列为 follow-up 调查项，不掩盖。改善证据在 bench 层（DNSServerUDPForward allocs 25→6、ns/op −15%；transport 复用消除每查询 dial）。follow-up：把 DNS_QPS 提到饱和点（或加 max-throughput 模式）后重跑 L4，协议层面单独修订，不在本波追 PASS。
- 出处注记：该 run 后处理阶段被 SIGTERM（rc=143）打断，raw 数据完整收齐 108/108，summarize 手动补跑生成 summary/REPORT（env.txt 已注记）。

- L5 server-coord（同轮 cand=W5 vs base=W4，run 20261218T192206Z）：L5-THROUGHPUT peers1/10/100 **PASS**（per-round 回归 −4.97…−2.26 / −9.43…+5.66 / −5.08…−0.59，AA floor 1.87 / 1.10 / 3.27，中位均为负即 cand 更快）；L5-COORD-SNAPSHOT blocked-manual（同 W4，TLS bootstrap 超 harness 范围，internal/coord 测试覆盖）。
- L5-NFT-RULES[peers100] 单项 FAIL（比值 1.0）：W5 未改 nft 渲染，base 已是 W4 的命名集合（每 round base=cand=1 条 drop 规则），10x 削减在 W4 已对前基线证明、本波为持平无回归。该门字面规则 FAIL，如实记录。

## 测试

- scripts/check.sh：OK（gofmt、vet、linux/darwin/windows cross build+vet、go test ./...、golangci-lint 0 issues）
- Linux 容器 go test ./...：全部通过
- 编排者自验（不采信 lane 自报）：两 lane 工作区 host darwin go test ./internal/dns/ 与 ./internal/coord/ -count=1 均 PASS；bench 抽测方向一致（coord Authenticate N=10/100/500 扁平 0 allocs、EndpointUpdatePersist ~4.7-5.4ms；dns ParseQuery/ExtractAnswerIPs/SplitServerCacheHit/AuthoritativeLocalLookup 均跑通）
- lane bench（100x，见各 lane 报告）：Authenticate 225ns/1.90µs/10.25µs → 63.75/75.42/70.42ns（0 allocs）；EndpointUpdatePersist 6.52/6.30ms → 4.84/4.96ms；dns DNSServerUDPForward 199µs/25 allocs → 169µs/6 allocs

## 集成备注

- L4 首跑因 harness git_dirty 未守卫秒退（exit 128），修复后重跑；失败 run 目录已删，不算证据。
- W6 方法论收口见 experiments/m3w6-closeout-2026-12-18.md：小包 64B userspace G-USERS-95 367%（knat 塌陷至 16.23 MiB/s）、512/1400 平价触顶、反向诊断健康（wu 496 vs knat 297 MiB/s）；gated cells 全 PASS 无回归（rounds=2 注记在该报告）。
