# L1 kernel-policy — lane 报告（代码侧，非产品门）

日期：2026-12-16 · lane：L1 kernel-policy（P6 §3.2）

## 改动文件清单

| 文件 | 改动 |
|---|---|
| `internal/wg/policy_nft.go` | 渲染热路径去 fmt：预渲染 mark 常量/尾串（编译期守卫对齐 carrier.go 常量）、Builder 预 Grow、strconv 拼接替代热区 Sprintf/Fprintf；输出文本逐字节不变 |
| `internal/wg/policy_linux.go` | /proc watcher：250ms 全量 ReadDir+每PID comm 读 → 每 tick 只读 loadavg 第5字段 last_pid，未变跳过全扫；8 tick（2s）强制兜底；loadavg 不可读回退全扫；procRoot 注入式 var（无新依赖） |
| `internal/wg/policy_nft_golden_test.go` | 新增：多 shape fixture（domain/app/cidr+port/L4-only/v6/dns_redirect/双 family peer）渲染与逐字节 golden 比对 + PRINT_GOLDEN 再生助手 |
| `internal/wg/policy_nft_golden_const_test.go` | 新增：golden 常量 |
| `internal/wg/policy_nft_bench_test.go` | 新增：BenchmarkRenderNFTPolicyRules{0,10,100}、RenderRuleExpressions、DomainSetElems（0/10/100 消融维度 = bench 输入，符合 config 冻结） |
| `internal/wg/policy_linux_test.go` | 新增：procLastPID 解析/缺失回退、procWatchState 跳过/变更/兜底、scanProcCgroups 匹配 comm 写 cgroup.procs |
| `internal/wg/carrier_kernel_linux.go` | 未改：纯配置期一次性 netlink 路径，无可测热路径，不为改而改 |

## 验证（darwin 工作区；linux 仅交叉编译/vet）

- `go test ./internal/wg/ -count=1` → ok 0.280s（含 golden 全绿）
- `go test -race ./internal/wg/ -count=1` → ok 1.447s
- `GOOS=linux go vet ./internal/wg/` → 干净；`GOOS=linux go test -c` 编译通过
- `gofmt -l internal/wg/` → 空
- 前后 `go test -run Policy -count=1`：0.55s real → 0.82s real（该命令粒度太粗含编译，单次测量，仅供参考非结论）

## 微基准对比（darwin arm64 M2 Pro，函数级，非产品门数字）

| bench | before ns/op | after ns/op | B/op 前→后 | allocs 前→后 |
|---|---|---|---|---|
| RenderNFTPolicy rules=0 | ~1350–2130 | ~390–610 | 3033→1152 | 22→9 |
| RenderNFTPolicy rules=10 | ~10100–12000 | ~3900–10700 | 15696→7931 | 241→123 |
| RenderNFTPolicy rules=100 | ~90800–110000 | ~35400–40000 | 156368→70098 | 2155→1109 |
| renderRuleExpressions ×100 | ~37700–41000 | ~27000–28700 | 31471→27797 | 1248→1050 |
| domainSetElems | ~508–525 | ~329–380 | 384→288 | 18→14 |

- **如实标注**：ns/op 存在运行间漂移（rules10 单次 10705 为离群）；allocs/B 为确定性指标，约减半。rules100 净提速约 55–60%，但这只是渲染函数成本，不是 G-RULES-5 产品门。
- 证据：`experiments/perf-race-2026-12-16/L1-kernel-policy/microbench/after.txt`

## 归属性说明（attribution）

- rules 0/10/100 开销现在可用 `go test -bench RenderNFTPolicyRules{0,10,100} -benchmem` 直接消融：0 rules ≈ 静态链成本，每规则增量线性可见（~350ns/rule at 100）。
- nft 计数器观察仍靠 `nft list ruleset` 原样输出（既有 counter accept 规则保留）。
- watcher 稳态成本：N×(1 open+read) /250ms → 1×loadavg read /250ms，全扫仅在进程创建或 2s 兜底时发生。

## 未做/边界

- fwmark=0x51820 native parity：属 bench 脚本职责（P0），代码默认 mark 语义未动。
- 完整 bench 矩阵未跑（纪律：串行复跑归 orchestrator）。
- watcher 最坏延迟：app 进程入 cgroup 从 ≤250ms 变为事件驱动（last_pid 变化当 tick 即扫），last_pid 失效主机最多 2s； judged 可接受且语义不弱于原 250ms 轮询的正确性（原实现同样无实时性保证）。
