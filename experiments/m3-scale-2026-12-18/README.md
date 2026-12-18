# M3 scale microbenchmarks — DNS / coord / server (W1 lane S)

- 日期：2026-12-18 · lane：M3-W1 S（规模微基准与 runner，供 orchestrator 串行跑基线）
- 依据：`experiments/m3-research-perf.md` §2.2–§2.5、§4.1–§4.4、§5 R1 与「最先该做的 3 个便宜决定性实验」#3；只加 bench 代码与本目录，未改产品代码。
- 纪律：**orchestrator 串行运行、勿并行**（与其它 bench/压测同时跑会污染数字）；同轮同机同路径比较，不跨机比绝对值。

## Cells（benchmark 一览）

| # | Benchmark（文件） | N / 子 bench | 测什么 | 对应病灶 |
|---|---|---|---|---|
| 1 | `BenchmarkServerNftScriptForPeers`（`internal/wg/server_bench_test.go`） | n=10/100/500，每 peer 1 个 /32 | `serverNftScriptForPeers` 渲染耗时/alloc + `script-bytes` metric | §4.1：每源 peer 一条 drop、每条携带 O(N) 目的集 → 脚本字节 O(N²) |
| 2 | `BenchmarkServerNftSignature`（同上） | n=10/100/500 | `serverNftSignature` 耗时/alloc + `sig-bytes` metric | §4.1：每次成员变更先算签名、变更时再渲染（双份 collect） |
| 3 | `BenchmarkAuthenticateN`（`internal/coord/scale_bench_test.go`） | n=10/100/500 | 每次 `Authenticate` 成本（命中最后一节点凭据；扫描无早退恒全量） | §4.2：单锁内 O(N) 常量时间扫描，每 GET/PUT 一次 → 服务端 O(N²/poll) |
| 4 | `BenchmarkSnapshotJSONN`（同上） | n=10/100/500 | 缓存命中路径 `SnapshotJSON`（已 warm，只测锁+返回缓存字节）+ `bytes` metric | §4.2：缓存命中应近常数；字节数随 N 线性 |
| 5 | `BenchmarkSnapshotCloneN`（同上） | n=10/100/500 | `Snapshot()` 深拷贝（cloneSnapshot）成本 | §4.2：每次 Snapshot() 全量 clone Peers/DNS/endpoints |
| 6 | `BenchmarkEndpointUpdatePersistN`（同上） | n=10/100 | 一次变更的 `SetNodeEndpoints`：clone + MarshalIndent + 文件 fsync + 目录 fsync（全在 registry 锁内） | §4.2：锁内两次 fsync；server 每 30s 对每 peer 调一次 → N 次全量 fsync/30s |
| 7 | `BenchmarkParseQuery`（`internal/dns/scale_bench_test.go`） | 单 query | wire 解析（Parser + Name.String + ToLower 分配） | §2.3：每查询必有少量 alloc |
| 8 | `BenchmarkExtractAnswerIPs`（同上） | 单 A 应答 | 应答解析（每调用一个 seen map）；回复路径被解析两次的单次成本 | §2.3：observer + maybeCacheReply 各解析一遍 |
| 9 | `BenchmarkSplitServerCacheHit`（同上） | 已 warm 的 1 条缓存 | split-DNS 内存快路径：ParseQuery + `cacheLookupInto`（无 socket） | §2.3 单 goroutine 快路径的纯内存下限；socket 端到端见既有 `BenchmarkDNSServerUDPCacheHit` |
| 10 | `BenchmarkAuthoritativeLocalLookup`（同上） | 本地 zone 1 记录 | authoritative 内存本地查表 + answer 构建（无监听） | §4.3 authoritative 本地命中；转发建连路径不在此 bench（见下） |

既有 bench 不重复造：`internal/dns/dns_bench_test.go` 已覆盖 loopback socket 路径（cache-hit/forward/local-authoritative/authoritative-UDP/DoT 复用）；`internal/wg/policy_nft_bench_test.go` 覆盖客户端 `RenderNFTPolicy` rules 0/10/100；`internal/rules/rules_bench_test.go`、`internal/coord/perf_snapshot_test.go`（缓存正确性测试）保持不动。本次只补与它们不重叠的内存/规模路径。

**Blocked / 未测（本轮不造数）**：DNS miss→上游转发（plain 每查询建连、DoH 每查询新 Transport、DoT 单连接串行）的真实 QPS/p95、首次域名解析同步 `nft` observer exec、`nft apply`（delete table + 全量加载）耗时、注册 HTTP 尾延迟——这些需要网络监听/上游夹具或产品级压测脚手架，不在纯内存微基准范围；§4.3 的压测设计（固定 query 集、并发 1/64/256、dnsmasq/unbound 对标物先定义）留待后续波次。

## 如何解读

- **规模斜率比绝对值重要**：看 n=10→100→500 的 ns/op 与 bytes 增长。`script-bytes` 近似平方增长即 §4.1 O(N²) 坐实；`Authenticate` 近似线性即 §4.2 O(N)/请求坐实；`SnapshotJSONN` 应近常数（若随 N 涨，说明走了 rebuild 而非缓存）。
- **coord persist 受磁盘影响**：`BenchmarkEndpointUpdatePersistN` 含真实 fsync（`b.TempDir()` 所在文件系统），结果只在同机同盘可比；runner 固定 `-benchtime=20x -count=1` 控时长，勿改大（每次迭代都写全量 state + 两次 fsync）。setup 阶段直接构造 nodes/creds 跳过 Register 的逐节点 fsync——被测的 `SetNodeEndpoints` 本身仍是真实持久化路径。
- **DNS 内存 bench 不是产品门**：loopback/内存数字只用于分解成本（解析 vs 查表 vs socket），不得与容器黑盒吞吐门（≥95% 原生 kernel WG）比较，也不得冒充 DNS QPS 门。
- **allocs/op 与 B/op**（`-benchmem`）：server 渲染看 alloc 随 N 的斜率；认证看是否随 N 线性产出小 alloc（节点查找返回拷贝）。
- **环境快照**：每次运行把 `env.txt`（go version、uname、GOMAXPROCS/NumCPU）写进 raw 目录；比较两轮前先核对它没变。

## 运行

```bash
# 完整基线（orchestrator 串行跑；默认输出 raw/<UTC 时间戳>/）
experiments/m3-scale-2026-12-18/run-baseline.sh
experiments/m3-scale-2026-12-18/run-baseline.sh --out /tmp/m3-scale-out

# 单项快速 smoke（<60s）
go test ./internal/wg   -run '^$' -bench 'BenchmarkServerNft' -benchmem -benchtime=1x
go test ./internal/coord -run '^$' -bench 'BenchmarkAuthenticateN|BenchmarkSnapshotJSONN|BenchmarkSnapshotCloneN|BenchmarkEndpointUpdatePersistN' -benchmem -benchtime=1x
go test ./internal/dns  -run '^$' -bench 'BenchmarkParseQuery|BenchmarkExtractAnswerIPs|BenchmarkSplitServerCacheHit|BenchmarkAuthoritativeLocalLookup' -benchmem -benchtime=1x
```

`raw/` 是原始证据，由 orchestrator 收口（是否入库、进哪轮证据根由其决定，runner 不管 git）。注意 Endpoint persist 的 bench 输出量与时长取决于磁盘：慢盘上先用 `--out` 试跑 smoke 再跑全量。
