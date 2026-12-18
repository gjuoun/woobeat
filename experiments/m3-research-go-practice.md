# M3-R1：Go 工程实践 / monorepo / linter 与 code guardrail 研究

日期：2026-12-18 · 基线：`woobeat`（LayerFS 工作区，`module woobeat`，`go.mod` 要求 Go 1.23.1；本机工具链 Go 1.27.1）
范围：只读审计，不改 `cmd/ internal/ configs/ docs/`；本文所有「实测」均为本工作区命令输出，「推断」为读代码得出，「意见」为主观建议。外部资料均于 2026-12-18 `curl` HTTP 200 校验。

## 0. 结论速览

- **代码没有"乱"到需要推倒重来**（实测）：目录已是 `cmd/labctl` + 6 个 `internal/*` 包，包依赖无环（`go list` 输出见 §3），`gofmt -l cmd internal` 空、`go vet ./...` 通过、338 个测试、7 包覆盖率 40.3%–89.8%。真正缺的是 **自动化门禁与跨平台检查**、**少数巨型函数/文件**、**注释覆盖**、**实验/产物卫生**。
- **Monorepo 推荐解读 (a)**（意见）：保持单模块 `woobeat`，在现有 `cmd/ + internal/` 上补 `tools/`（仓内工具）与检查脚本/CI；**不**急着拆 `pkg/`、**不**上 `go.work`。解读 (b) `go.work` 仅在需要独立发布/外部复用时按包抽取；解读 (c) 与其它 gjuoun 项目真合仓当前成本远大于收益，给触发条件而非现在做。
- **P0 只做低风险门禁**（意见）：`.golangci.yml` + `scripts/check.sh`/`justfile` + GitHub Actions（GOOS 矩阵 build/vet + test + lint）、修 `windows vet` 失败（`internal/wg/perf_bind_test.go:49`）、3 处 `%v→%w`、36 个导出符号注释 + 1 个包注释、实验 Go 文件 gofmt、删根目录 `wg.test`、更新 README 失真的 Experiments/Roadmap/gate。约 21 个文件，无行为变更。
- **最值得上 linter**：`golangci-lint v2`（standard + `errorlint/revive/gocritic/misspell/nilerr/gosec/depguard/forbidigo`）、`gofumpt+goimports`、`govulncheck`；自定义 guardrail 只保留仓库规则（二进制/大文件/实验 raw/示例配置解析/平台 tag），详见 §4。

---

## 1. 现状审计（量化）

### 1.1 方法与环境限制（实测）

- 工作区 **没有 `.git`**：`git ls-files` 报 `fatal: not a git repository`。因此"是否入库"只能按文件系统 + `.gitignore` 推断，无法验证 tracked 状态；LayerFS 挂载下也不应依赖 git 元数据。
- 本机 **未安装** `golangci-lint / staticcheck / gofumpt / goimports / gosec / govulncheck / shellcheck`（`command -v` 均 `no`），仅 `just` 可用（`/opt/homebrew/bin/just`）。故 linter 基线 issue 数未实测，仅按源码与 v2 参考配置推断。
- 本机 Go 1.27.1，`go.mod` 为 `go 1.23.1`（`go.mod:3`）；CI 应以 `go-version-file: go.mod` 锁定 1.23.x 语言版本，避免隐性使用新特性。
- 测试/覆盖率在 darwin/arm64 本机跑（无 root 依赖）；Linux/Windows 仅做了交叉 build/vet，未跑测试。

### 1.2 包规模、测试数量与覆盖率（实测）

统计命令：`find <pkg> -name '*.go'` 行数 + `rg -c '^func Test'` + `go test -cover ./...`。

| 包 | prod 文件/行 | test 文件/行 | `func Test` | 覆盖率 |
|---|---:|---:|---:|---:|
| `cmd/labctl` | 10 / 1,931 | 5 / 1,152 | 37 | **40.3%** |
| `internal/api` | 1 / 76 | 1 / 65 | 3 | 69.6% |
| `internal/config` | 4 / 2,114 | 8 / 2,323 | 65 | 81.0% |
| `internal/coord` | 4 / 2,162 | 5 / 2,548 | 47 | 86.8% |
| `internal/dns` | 7 / 1,684 | 8 / 2,795 | 34 | 81.0% |
| `internal/rules` | 2 / 498 | 3 / 461 | 14 | 89.8% |
| `internal/wg` | 22 / 5,915 | 31 / 6,909 | 138 | 74.7% |
| **合计** | **50 / 14,380** | **61 / 16,253** | **338** | — |

- 全仓 Go 文件 112 个 / 30,686 行（含 `experiments/m2w4-wp3-precheck/hotupdate/main.go` 53 行，见 §1.8）；测试代码行数已超过产品代码（16,253 vs 14,380），`t.Run` 36 处，无 testify/cmp 依赖，使用标准库断言。
- `go test ./...` 全部 `ok`（7 包，耗时合计 ~4.6s）。
- 注意：`go list ./...` 在 host darwin 只列出 7 个业务包；实验 `hotupdate/main.go` 带 `//go:build linux`（`experiments/.../hotupdate/main.go:1`），**在 Linux 上会进入模块构建图**。

### 1.3 最大 15 个文件（实测，`wc -l`）

| 行数 | 文件 |
|---:|---|
| 1,349 | `internal/config/yaml.go` |
| 1,223 | `internal/wg/bind_linux.go` |
| 1,041 | `internal/coord/registry.go` |
| 1,021 | `internal/coord/registry_test.go` |
| 899 | `internal/config/yaml_test.go` |
| 829 | `internal/coord/http_test.go` |
| 792 | `internal/wg/server_test.go` |
| 660 | `internal/config/types.go` |
| 637 | `internal/dns/authoritative_test.go` |
| 607 | `internal/wg/policy_nft.go` |
| 556 | `cmd/labctl/direct.go` |
| 546 | `internal/wg/policy_linux.go` |
| 539 | `internal/coord/http.go` |
| 534 | `internal/dns/authoritative.go` |
| 521 | `internal/dns/server.go` |

注：`bind_linux.go` 是 WireGuard bind 适配（1,223 行）；`config/yaml.go` 1,349 行/32 个函数是最大单体，值得按 `parse_*` 拆分（P1）。

### 1.4 最长函数（实测，python 括号深度启发式，粗略）

- Top 5：`cmd/labctl/up.go:19-280 func cmdUp` **262 行**；`cmd/labctl/server.go:21-234 func cmdSrv` **214 行**；`internal/wg/policy_nft.go:206-375 func renderNFTPolicy` **170 行**；`internal/wg/perf_loopback_test.go:181-352` 172 行；`internal/config/yaml.go:1081-1194 parseYAMLRuleMatch` 114 行。
- 其他 ≥100 行：`internal/wg/integration_test.go:22-138`（117）、`internal/dns/authoritative_test.go:522-637`（116）、`internal/wg/tun_linux.go:82-190 BringUp`（109）、`internal/wg/server_linux.go:29-135 BringUpServer`（107）等；全仓 **18 个函数 >100 行，2 个 >200 行**（总函数 1,092）。

### 1.5 导出符号 doc comment（实测，非测试文件）

- 启发式统计：非测试导出声明 **302 个，缺紧邻 doc comment 36 个（11.9%）**。
- 分布：`internal/wg/bind_linux.go` 12（多为实现 `conn.Bind/Endpoint` 方法，如 `bind_linux.go:219,229,241-259,329,403,435,460,635`）；`internal/wg/tun_coalesce.go` 8；`internal/wg/carrier_kernel_linux.go` 5；`internal/wg/carrier_userspace.go` 5；其余 `api/server.go:21`、`coord/http.go:55`、`rules/rules.go:29`、`wg/device.go`、`wg/policy_darwin.go`、`wg/policy_linux.go` 各 1（共 10 个文件）。
- 包注释：5/7 包有 `// Package ...`（`api`、`config`、`dns`、`rules`、`wg`）；`cmd/labctl` 使用 `// Command labctl ...`（`cmd/labctl/main.go:1`，符合 main 包惯例）；**`internal/coord` 完全没有包注释**（`rg -l '^// Package ' internal/coord/*.go` 无命中）。

### 1.6 错误处理风格（实测，`rg` 统计）

| 指标 | 结果 | 说明 |
|---|---:|---|
| `fmt.Errorf` 总数 | 332 | 其中带 `%w` **261（78.6%）**，不带 71 |
| `fmt.Errorf` 有 `err` 值却未 `%w` | **3** | `internal/coord/registry.go:573`（`%v` 包 `err`）、`internal/config/yaml.go:75,77`（`%v` 包 `runErr`）→ `errorlint` 目标 |
| 其余 68 处不带 `%w` | — | 抽样均为无底层 error 的构造型/校验型错误（如 `tun_linux.go:356`、`server_linux.go:37`），无需 wrap |
| `errors.New` | 102 | sentinel 命名统一 `Err*`（如 `rules/rules.go:42`、`wg/carrier.go:38`） |
| `errors.Is` / `errors.As` / `errors.Join` | 85 / 1 / 8 | sentinel 比较为主，`As` 仅 1 处 |
| `panic(` | 0 | 非测试文件无 panic |
| `log.Fatal` | 0 | — |
| `os.Exit` | 9 | 8 处全在 `experiments/.../hotupdate/main.go`，产品仅 `cmd/labctl/main.go:26` |
| 首字母大写错误串 / 末尾标点 | 0 / 0 | 符合 CRC Error Strings |
| `context.TODO` / `interface{}` / `ioutil.` | 0 / 0 / 0 | — |
| `unsafe.` | 19 | 全部在 `internal/wg/bind_linux.go`（GSO 热路径） |
| `//nolint` | 0 | — |

### 1.7 格式化 / vet / 跨平台 / build tags（实测）

- `gofmt -l cmd internal`：**空**（干净）。
- `gofmt -l .`：**输出 1 个文件** `experiments/m2w4-wp3-precheck/hotupdate/main.go`（`if err != nil { ...; ... }` 单行写法，`gofmt -d` 从第 26 行起）；与 `README.md:258` 的"gofmt prints nothing"矛盾。
- `go vet ./...`：exit 0（host darwin）。
- 交叉构建/检查（`GOOS=$os GOARCH=amd64`）：
  - `go build ./...`：linux / darwin / windows 全 **exit 0**；
  - `go vet ./...`：linux / darwin 通过；**windows 失败**：
    ``````
    # woobeat/internal/wg
    vet: internal/wg/perf_bind_test.go:49:30: cannot use int(fd) (value of type int) as syscall.Handle value in argument to syscall.SetsockoptInt
    ``````
    该测试文件无 `//go:build`（`internal/wg/perf_bind_test.go:1` 直接 `package wg`），`syscall.SetsockoptInt` 在 Windows 签名不同。`go build` 不编译测试文件，所以只靠默认 `go vet` 发现不了。
- `//go:build` 现状：共 **28 条指令**（`rg -n '//go:build' cmd internal`），成对结构基本完整：
  - `tun_linux/darwin/other`、`server_linux/other`、`policy_linux/darwin`、`bind_linux/default`、`sockopt_linux/other`、`process_unix/windows`、`tun_coalesce_unix/other`；
  - 测试按平台打标：`bind_linux{,_tx,_rx,_hotpath,_test}.go`、`policy_*_linux_test.go`、`server_update_linux_test.go`、`carrier_kernel_linux{,_test}.go`、`tun_{linux,darwin_ipv6}_test.go`、`tunnel_peer_update_test.go`（`linux || darwin`）；
  - 全仓唯一无 tag 的"Linux 实现"是 `internal/wg/routes_ip.go:1-6`，注释明确说明故意不打 tag（argv 形状平台无关，且测试要在 darwin host 跑）；属于**必须保留的设计例外**。
  - `internal/wg/carrier_kernel_linux.go` 仅 `linux` 构建（非 linux 无对应实现文件），由 `cmd`/`wg` 平台选择兜底（build 通过）。

### 1.8 仓库卫生与文档漂移（实测 + 推断）

**卫生**（no `.git`，以下为文件系统 + `.gitignore`）：

- 根目录有 **`wg.test` 7,216,466 字节（6.9M）Mach-O arm64 可执行文件**（`file wg.test`）；`.gitignore:9-11` 已忽略 `/labctl`、`/bin/`、`*.test`，若在 git 仓中不会入库，但工作区残留应删除；`brief.md:30` 也要求"实验对照二进制不入库"。
- 无 `.github/`、无 `.golangci.yml`、无 `Makefile`/`justfile`、无 `STYLE.md`/`AGENTS.md`（`ls` + `find`）。
- `configs/` 仅 3 个 `*.example`，无真实密钥（`.gitignore:2-6` 覆盖 `configs/*.yaml|yml`、`*.key`、`.env`）；configs 11K。
- `experiments/` 80 个文件 / 756K：含大量 raw 证据（如 `experiments/perf-race-2026-12-16/` 361K，内有 `run.log`、`summary.json`、`manifest.json`、可执行 `scripts/perf-race.sh`；`experiments/m2w4-wp3-precheck/*.log` 与 `hotupdate/main.go`）。其中 `hotupdate/main.go` 属于模块内 `package main`（Linux build 时被 `go build ./...` 编译），且未 gofmt。
- `scripts/` 6 个 `server-*-e2e-linux.sh`（261K），均为 root/容器 e2e；`docs/` 7 个文件 81K。

**文档漂移抽样**：

| 漂移点 | 证据 | 类型 |
|---|---|---|
| README gate 宣称 `gofmt -l .` 无输出 | `README.md:258`；实测 `gofmt -l .` 输出 `experiments/m2w4-wp3-precheck/hotupdate/main.go` | 实测 |
| README gate 仅覆盖 linux/arm64 build+vet | `README.md:260-261`；实测 windows vet 失败（`perf_bind_test.go:49`），且未含 lint | 实测 |
| README Experiments 只列 2026-12-11 两项，且称 e2e 待 root 完成 | `README.md:236-247`；实际已有 `experiments/e2e-linux-2026-12-11.md`（Linux TUN/握手/ICMP/teardown verdict clean）及 30+ 份 `experiments/m2*-2026-12-18.md` | 实测 |
| README Roadmap 引用的脚本不存在 | `README.md:257-258` 引用 `tun-smoke.sh`、`e2e-wg.sh`；`ls scripts` 只有 6 个 `server-*.sh`（脚本实际在旧 plan 目录，见 `e2e-2026-12-11.md`） | 实测 |
| `docs/control-api.md` 协议/Admin 端点与实现一致 | 文档 `POST /v1/register`、`GET /v1/snapshot`、`PUT /v1/endpoints`、`GET /v1/nodes`、`DELETE /v1/nodes/{name}` 对应 `internal/coord/http.go:56-85,303`；`/healthz` 在 `coord/http.go:57` 也注册（docs 归在 `labctl serve` 下），属小漂移 | 读代码核对 |
| README `!command` 信任边界与代码一致 | `README.md:185-196` 描述 `sh -c` / 0600；代码 `internal/config/yaml.go:61` | 读代码核对 |
| `server mode Linux-only` 一致 | `README.md:97`、`docs/server.md:1-9` 对应 `internal/wg/server_other.go:1,18-20` | 读代码核对 |
| 示例配置解析覆盖 | `configs/server.yaml.example` 有测试（`internal/config/server_sample_test.go:9`）；`sample.yaml.example` 有测试（`load_test.go:42`）；`coordinator.yaml.example` 无直接解析测试（`rg 'coordinator.yaml' *_test.go` 无命中） | 实测 |

---

## 2. Go Style Guide 与实践研究

### 2.1 四份规范比较（外部资料，2026-12-18 均 200）

| 规范 | URL | 定位 / 强项 | 局限 / 不适用处 | 对本仓采用度 |
|---|---|---|---|---|
| Effective Go | https://go.dev/doc/effective_go | 官方语言惯用法：gofmt、命名、注释、errors are values、接口、并发；最"标准" | 较老：缺 `errors.Is/As/%w`、`context`、module/workspace 等现代实践 | 高：作为 STYLE.md 的语言基线 |
| Go Code Review Comments | https://go.dev/wiki/CodeReviewComments | 官方 review 检查清单：Doc/Package Comments、Error Strings（不大写、不带标点）、Imports 分组、Receiver、Contexts、Don't Panic；最容易映射为 CI/lint | 是 checklist，不成体系；部分条目长年未更新（测试实践较简） | **高：STYLE.md 主干 + linter 映射** |
| Google Go Style Guide | https://google.github.io/styleguide/go/ | 体系最完整（Guide / Decisions / Best Practices）：清晰、简单、简洁、可维护；命名/文档/错误处理有分级依据 | 含 Google 内部约定（内部包、测试库、审批文化），部分需裁剪 | 中高：采用原则与评审分级；不照搬内部规则 |
| Uber Go Style Guide | https://github.com/uber-go/guide | 具体可执行规则多：接口合规断言 `var _ I = (*T)(nil)`、Error 只处理一次、避免可变全局、避免 `init()`、Exit in Main、Import 分组、goroutine 生命周期、Test Tables、Linting 章节 | 偏公司风格；部分建议绑定 Uber 库（`go.uber.org/atomic`）不适用；规则较"硬" | 中：挑工程化规则（接口断言、error 一次处理、exit in main、测试表） |

**本地规范建议（意见）**：新建 `STYLE.md`（约 100–150 行），结构 = CRC 检查清单为骨架 + Google 的 clarity/simplicity 原则 + Uber 的具体规则（interface compliance、handle errors once、exit in main、avoid mutable globals/init），并写死本仓特定规则（平台 build tag 成对、config 严格解析与示例测试、experiment 目录规则）。不引入 Google 内部或 Uber 专属库约定。

### 2.2 Top-10 practice gaps（结合本仓真实例子）

编号后标注证据类型：**[实测]** / **[读代码推断]** / **[意见]**。

| # | 差距 | 证据（文件:行 / 命令） | 建议 guard（工具） |
|---|---|---|---|
| 1 | **巨型函数与单体文件**：2 个函数 >200 行、18 个 >100 行；`yaml.go` 1,349 行/32 函数 | `cmd/labctl/up.go:19-280`（262 行）、`cmd/labctl/server.go:21-234`（214）、`internal/wg/policy_nft.go:206-375`（170）、`internal/config/yaml.go:1-1349` **[实测]** | P1 行为保持拆分；`funlen`（阈值先 150/200 行，避免一次性噪声）或 `gocritic`/`cyclop` 软阈值 |
| 2 | **导出符号/包注释缺口**：36/302 导出声明缺 doc；`internal/coord` 无包注释 | §1.5；样例 `internal/wg/bind_linux.go:219,229,241-259`、`internal/coord/http.go:55` **[实测]** | `revive`：`exported`、`package-comments` |
| 3 | **错误链断裂**：3 处用 `%v` 包 `err` 值 | `internal/coord/registry.go:573`、`internal/config/yaml.go:75,77` **[实测]**；其余 68 处无底层 err，正常 | `errorlint`（P0 修复这 3 处） |
| 4 | **跨平台 build/vet 漏网**：Windows vet 失败，测试文件无平台 tag | `internal/wg/perf_bind_test.go:1,49`：`syscall.SetsockoptInt(int(fd),...)` 在 windows 需 `syscall.Handle` **[实测]**；`routes_ip.go:1-6` 为有意无 tag 的例外 | CI GOOS 矩阵 `go build & go vet`；给 perf 测试加 `//go:build unix`（或 `darwin \|\| linux`）；平台文件成对检查 |
| 5 | **HTTP server 缺超时**：coord 有 `ReadHeaderTimeout: 10s`，本地 api server 没有 | `internal/coord/http.go:493-499` vs `internal/api/server.go:41`（`&http.Server{Addr, Handler}`）；`go vet` 不报、gosec G112 会报 **[读代码推断]** | 设置 `ReadHeaderTimeout`（5–10s）与 `ReadTimeout/WriteTimeout/IdleTimeout`（本地 loopback 可较短）；`gosec` |
| 6 | **配置 `!command` 执行边界与 gosec 噪声**：`sh -c` 在解析期执行，`labctl up` 通常以 root 运行；README 已声明信任边界但代码无权限校验/显式 nosec | `internal/config/yaml.go:61`、`README.md:185-196` **[实测]**；`!command` 仅限两个 key 字段（`docs/rules.md` 也声明严格校验） | `.golangci.yml` 精确 exclude G204 或代码处 `// #nosec G204 -- ...`；**[意见]** P1 可考虑校验 config 文件属主/0600 或在 root 下拒绝 world-writable 配置 |
| 7 | **包级可变测试缝**：`var cgroupRoot/procRoot/readRouteLocalnet/applyNFTPolicy/...` 供测试替换 | `internal/wg/policy_linux.go:25-51,382-396`、`internal/wg/tun_linux.go:453-460`、`internal/dns/transport.go:26`、`internal/wg/bind_linux.go:1024` **[读代码推断]** | 不贸然启用 `gochecknoglobals`；P2 改成显式 options/deps 或测试串行 `t.Cleanup` 约定；加注释要求（可 `revive` 自定义/文档） |
| 8 | **无 lint/CI/本地一键门禁**：仅 README 手工 gate，且不完整 | 无 `.github/`、`.golangci.yml`、`Makefile`/`justfile`；本机有 `just` **[实测]** | P0 落地 `.golangci.yml` + `scripts/check.sh` + `justfile` + Actions workflow |
| 9 | **仓库/实验产物卫生**：根目录 6.9M `wg.test`；experiments 含 raw log/脚本且一个未 gofmt 的 Go main 进入模块（Linux 构建） | `file wg.test`、`du -sh experiments`（756K/80 文件）、`go list ./...`（darwin 排除，Linux 会含 `experiments/.../hotupdate`）；`gofmt -l .` **[实测]** | P0 删除 `wg.test`、gofmt 实验文件；guardrail 脚本禁止二进制/>1MB/实验目录非白名单文件；`tools/` 收编仓内 Go 工具 |
| 10 | **测试结构与可测性**：`cmd/labctl` 覆盖率仅 40.3%；338 个测试但仅 36 个 `t.Run` 子测试；文档 drift 无自动检查 | §1.2、§1.8 **[实测]**；`README.md:236-262` 过时 | P1 从 `cmdUp/cmdSrv` 拆出可测 helper；补 `coordinator.yaml.example` 解析测试；CI 加覆盖率报告；README gate 与 CI 对齐 |

**已达标项（避免过度改造）**：gofmt 干净（业务代码）、`go vet` 干净、错误串全小写/无尾标点（实测 0 违规）、无 panic/log.Fatal/init()（实测）、imports 基本已是 std / 第三方 / `woobeat/...` 三组（示例 `internal/rules/rules.go:7-15`）、包依赖无环且 `internal/` 封装得当（`go list` 输出，§3）。

---

## 3. Monorepo 方案

### 3.1 三种解读与利弊

| 解读 | 做法 | 收益 | 成本/风险 | 本仓结论 |
|---|---|---|---|---|
| **(a) 单模块内重组布局** | 保持 `module woobeat`；现有 `cmd/labctl` + `internal/{api,config,coord,dns,rules,wg}`；补 `tools/`（仓内 Go 工具）、`scripts/check.sh`、`justfile`、`.github/`、`STYLE.md`；`experiments/` 留作证据 | 零迁移成本；保持 `internal/` 私有边界；CI/工具统一；不破坏 import 路径与 build tags | 无独立版本发布；`internal/` 无法被外部项目复用（当前也不需要） | **推荐，本轮做** |
| **(b) `go.work` 多模块** | 把可复用库拆成独立 `go.mod`（如 `pkg/rules`、`pkg/coordclient`、`pkg/config`），根 `go.work` 联调；参考 https://go.dev/doc/tutorial/workspaces 与 https://go.dev/ref/mod | 独立版本/发布；强制公共 API 边界；外部消费方可直接依赖 | 多 `go.mod`/`replace`/`go work sync`、CI 需按模块跑；当前耦合：`wg` 依赖 `config+dns+rules`，`dns` 依赖 `config+rules`，`rules` 依赖 `config`（`go list` 实测），拆库要先把 shared API 稳定下来 | **暂不做**；出现"第二个消费者/独立发版需求"再抽 |
| **(c) 与其它 gjuoun 项目合仓（真 monorepo）** | 一个仓库放多个项目/模块（各自 `go.mod` + 根 `go.work` + 统一 `.golangci.yml`/CI/文档/CODEOWNERS） | 跨项目原子改动和共享库；一套 CI/lint/依赖更新；统一 issue/文档 | 合并历史与目录迁移；CI 时间/缓存膨胀；所有权与发布节奏冲突；敏感配置边界；跨项目依赖易膨胀；本仓大量 `internal/` 不能跨模块复用；LayerFS 工作区无 `.git`，历史/大文件治理更麻烦 | **暂缓**；等有 ≥2 个同周期开发且共享 Go 库的项目再评估 |

**go.mod 布局参考**：https://go.dev/doc/modules/layout （官方建议仅把打算给外部 import 的代码放 `pkg/`；当前全部是二方自用，`internal/` 正确，**不要为了"像 monorepo"新建空 `pkg/`**）。

### 3.2 推荐目标布局（意见）

```text
woobeat/
├── go.mod                     # module woobeat, go 1.23.1（不动）
├── go.sum
├── cmd/labctl/                # 唯一二进制入口（main.go + 子命令）
├── internal/                  # 私有实现，保持依赖单向无环
│   ├── api/  config/  coord/  dns/  rules/  wg/
├── tools/                     # 新增：仓内 Go 工具（如 hotupdate、未来 guard 工具）
├── scripts/                   # e2e 脚本（保留）+ 新增 check.sh（本地门禁）
├── configs/*.example          # 示例配置；真实 *.yaml 仍 gitignore
├── docs/                      # 设计文档
├── experiments/               # 实验笔记 *.md + 小证据 experiments/m3-research-evidence/
├── .golangci.yml
├── .github/workflows/ci.yml
├── justfile
├── STYLE.md / AGENTS.md 增补
└── README.md                  # 更新 Experiments/Roadmap/gate
```

**迁移步骤（尽量非侵入、分阶段）**：

1. **阶段 0（本轮，P0，零目录移动）**：加 `.golangci.yml`、`scripts/check.sh`、`justfile`、`.github/workflows/ci.yml`；修 Windows vet（`perf_bind_test.go` 加 `//go:build unix`）、3 处 `%v→%w`、36 处注释 + `internal/coord` 包注释；gofmt 实验文件；删 `wg.test`；更新 README。所有变更不改包路径。
2. **阶段 1（P1，纯内部重构）**：拆 `cmdUp`/`cmdSrv`/`renderNFTPolicy` 与 `internal/config/yaml.go`（按 parse 函数分文件，保持导出 API 不变）；补 `cmd/labctl` helper 测试与 `coordinator.yaml.example` 解析测试；一次性切 `gofumpt + goimports`。
3. **阶段 2（P2，可选）**：建 `tools/`，把 `experiments/m2w4-wp3-precheck/hotupdate/main.go` 移入 `tools/hotupdate`（保留 `//go:build linux`），experiments 保留结论 md / 小证据；增加 guardrail 脚本（二进制/大文件/实验白名单/平台 tag 成对/示例配置 smoke）。
4. **阶段 3（触发式，不在本轮）**：仅当出现外部消费者或独立发版需求，才抽 `pkg/<name>` 独立 module + `go.work`（先抽无内部依赖的 `rules` 或 `coord` client；每次只抽一个，保留 `internal` 兼容别名一个周期）；真合仓另立项目评估。

### 3.3 必须保留的当前设计（不可在 monorepo/重构中丢失）

- **平台 build tags 与兜底文件**：`//go:build linux|darwin|!linux|!darwin|unix|!unix|windows|!windows` 共 28 条（§1.7）；保留 `routes_ip.go:1-6` 的"故意不打 tag"例外；`perf_bind_test.go` 应加 `unix`（或 `darwin || linux`）而不是移到 linux-only，因为 perf 测试在 darwin/linux 都要跑。
- **`experiments/` 根实验目录**：是审计证据链（README 明确"Measured on this machine, never copied from docs"），不要改名/并入 docs；但只保留 md 结论与小证据（`experiments/m3-research-evidence/`），raw log/脚本按 guardrail 规则管理。
- **`scripts/` 特权 e2e**：需要 root/docker/Linux，不进普通 CI；保留 `server-*-e2e-linux.sh` 命名与可执行位。
- **Config 契约**：YAML-only、严格未知键拒绝、`!command` 信任模型（`internal/config/yaml.go:61`、`README.md:152-196`、`configs/*.example`）；新增字段须默认值兼容 + 示例解析测试。
- **LayerFS 约束**：工作区可能无 `.git`（本挂载实测无）；门禁脚本需在无 git 时可降级运行、不依赖 git 钩子/LFS；证据文件保持小体积。
- **模块名与入口**：`module woobeat`、`./cmd/labctl`、`internal/...` import 路径保持稳定（避免大范围 rename 污染 diff）。

---

## 4. Linter / Guardrail 工具箱具体方案

> 说明：本机未装这些工具，以下配置依据 golangci-lint v2.1 参考配置与文档（https://golangci-lint.run/docs/configuration/file/ 、https://golangci-lint.run/docs/linters/ 、https://golangci-lint.run/docs/formatters/ ）编写，**未在本仓执行基线**；首次落地应跑一次 baseline 后裁剪噪声（先不压制 issue，逐条看）。

### 4.1 `.golangci.yml`（golangci-lint v2，推荐起点）

选型理由：`default: standard` 覆盖基础（errcheck/govet/ineffassign/staticcheck/unused）；按本仓缺口加 `errorlint`（3 处 %v）、`revive`（doc/package comment）、`gocritic`/`misspell`/`nilerr`/`unparam`/`intrange`/`copyloopvar`（低噪声现代 Go 检查）；`gosec` 做安全扫描但先排掉 wg 的 `unsafe` 与 exec/nft 包装噪声；`depguard`/`forbidigo` 是零噪声架构/习惯 guard；`gofumpt`/`goimports` 放 v2 的 `formatters`（不是 linters）。

```yaml
version: "2"

run:
  timeout: 5m
  go: "1.23"
  modules-download-mode: readonly
  tests: true

linters:
  default: standard
  enable:
    - errorlint
    - revive
    - gocritic
    - misspell
    - nilerr
    - nolintlint
    - unparam
    - copyloopvar
    - intrange
    - bodyclose
    - noctx
    - depguard
    - forbidigo
    - gosec
  settings:
    govet:
      disable-all: false
    revive:
      severity: warning
      rules:
        - name: exported
        - name: package-comments
        - name: error-naming
        - name: error-return
        - name: error-strings
        - name: indent-error-flow
        - name: receiver-naming
        - name: var-naming
        - name: blank-imports
        - name: context-as-argument
        - name: context-keys-type
        - name: unexported-return
    gosec:
      excludes:
        - G104   # errcheck 已覆盖丢错
        - G304   # 按变量路径读 state/config 是设计所需
    depguard:
      rules:
        internal-no-cmd:
          files: ["**/internal/**"]
          deny:
            - pkg: "woobeat/cmd/"
              desc: "internal packages must not import cmd/labctl"
        config-is-leaf:
          files: ["**/internal/config/**"]
          deny:
            - pkg: "woobeat/internal/"
              desc: "internal/config is the leaf config package"
        wg-no-coord:
          files: ["**/internal/wg/**"]
          deny:
            - pkg: "woobeat/internal/coord"
              desc: "coord stays in cmd composition root; wg must not depend on it"
    forbidigo:
      forbid:
        - pattern: ^panic$
          msg: "return an error instead of panic"
        - pattern: ^log\.Fatal(f|ln)?$
          msg: "return an error; only cmd/labctl/main.go may exit"
        - pattern: ^os\.Exit$
          msg: "exit only in cmd/labctl/main.go"
        - pattern: ^context\.TODO$
          msg: "pass context or use Background with a comment"
  exclusions:
    generated: lax
    presets:
      - common-false-positives
      - legacy
      - std-error-handling
    rules:
      # main 是唯一允许 os.Exit 的地方
      - path: cmd/labctl/main\.go
        linters: [forbidigo]
        text: "os\\.Exit"
      # 测试环境常规豁免
      - path: _test\.go
        linters: [forbidigo, gosec]
      # Linux GSO 热路径的 unsafe（保留注释说明，不阻塞）
      - path: internal/wg/bind_linux\.go
        linters: [gosec]
        text: "G103"
      # 配置 !command 与通用 exec runner 是有意为之；点状豁免而非全局关 G204
      - path: internal/config/yaml\.go
        linters: [gosec]
        text: "G204"
      - path: internal/wg/routes\.go
        linters: [gosec]
        text: "G204"

formatters:
  enable:
    - gofumpt
    - goimports
  settings:
    goimports:
      local-prefixes:
        - woobeat
```

说明与权衡：
- **暂不启用** `funlen/cyclop/dupl/lll/wsl_v5/godox/gochecknoglobals/mnd`（本仓巨型函数多、表驱动测试重复多、常量风格分散，直接开会大量噪声；P1 重构后再按阈值引入 `funlen` 150 行、`dupl` 150 tokens）。
- `revive` 的 `exported` 对 `internal/wg/bind_linux.go` 接口实现方法会产生约 12 条提示；P0 补注释后干净；若不想写样板注释，可改为对这 4 个文件精确 exclude，但建议直接写（导出的 `conn.Bind` 语义值得 doc）。
- `gosec` 的 G112（HTTP timeout）应保留为真问题（`internal/api/server.go:41`）；首次运行若发现 G115（整数转换）等新规则噪声，用 `excludes` 按规则关闭并记录理由。
- `forbidigo` 不覆盖实验目录（`experiments/.../hotupdate/main.go` 有 `os.Exit`）；`run.tests: true` 会扫描模块内 Go 包（darwin 下该文件被 build tag 排除，Linux 下会被扫到）→ 移入 `tools/` 后可对 `tools/` 单独调整，或将其 `os.Exit` 视为 CLI main 允许（path 规则加一条）。当前 `cmd/labctl/main.go` 的 `os.Exit` 仅 1 处（`main.go:26`）。
- `errorlint` 对 `%v` 包 error 的 3 处会直接命中；`%w` 覆盖率 78.6% 总体健康。

### 4.2 其它工具

- **gofumpt**（https://github.com/mvdan/gofumpt）：比 gofmt 更严（导入分组/空行/复合字面量）；通过 golangci-lint formatters 或 `go run mvdan.cc/gofumpt@latest -l .` 执行；首次会有较大 diff，建议单独一个"纯格式化"提交。
- **goimports**：本地前缀 `woobeat` 已基本符合（`internal/rules/rules.go:7-15` 三组）；配置后防回退。
- **forbidigo**（https://github.com/ashanbrown/forbidigo）：已在 4.1；适合禁 `panic/os.Exit/log.Fatal/context.TODO/ioutil`，不适合做复杂架构约束。
- **go-arch-lint**（https://github.com/fe3dback/go-arch-lint）或 **depguard**：本仓依赖图简单（`cmd → all internal`；`wg → config,dns,rules`；`dns → config,rules`；`rules → config`；`api/config/coord` 零内部依赖，`go list` 实测），**优先 depguard**（零新工具）；若要声明式架构图再上 go-arch-lint。当前无跨层违规。
- **govulncheck**（https://github.com/golang/vuln ；数据库 https://vuln.go.dev）：CI 每周 cron + 每次 go.mod 变更运行 `go run golang.org/x/vuln/cmd/govulncheck@latest ./...`；本机未装，未实测漏洞。
- **go vet 多平台**：`GOOS=linux/darwin/windows GOARCH=amd64,arm64 go vet ./...` + `go build`；windows vet 立刻能抓 `perf_bind_test.go:49` 这类问题。
- **justfile vs scripts/check.sh**：本机有 `just`（实测），但 CI/非开发机未必装；建议 **bash 脚本是事实标准**（`scripts/check.sh`），`justfile` 只做薄封装（`just check` → `scripts/check.sh`）。

### 4.3 CI 建议（`.github/workflows/ci.yml`，当前无 `.github/`）

```yaml
name: ci
on:
  push:
  pull_request:
  schedule:
    - cron: "23 3 * * 1"   # 每周一跑 govulncheck

permissions:
  contents: read

jobs:
  lint:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-go@v5
        with:
          go-version-file: go.mod
          cache: true
      - uses: golangci/golangci-lint-action@v8   # 按发布时最新 major 固定
        with:
          version: v2.1.0

  test:
    strategy:
      fail-fast: false
      matrix:
        os: [ubuntu-latest, macos-latest]
    runs-on: ${{ matrix.os }}
    timeout-minutes: 15
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-go@v5
        with:
          go-version-file: go.mod
          cache: true
      - run: go test -race -coverprofile=coverage.out ./...
      - run: go tool cover -func=coverage.out | tail -1

  build-vet:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    strategy:
      fail-fast: false
      matrix:
        goos: [linux, darwin, windows]
        goarch: [amd64, arm64]
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-go@v5
        with:
          go-version-file: go.mod
          cache: true
      - run: GOOS=${{ matrix.goos }} GOARCH=${{ matrix.goarch }} go build ./...
      - run: GOOS=${{ matrix.goos }} GOARCH=${{ matrix.goarch }} go vet ./...

  vuln:
    if: github.event_name == 'schedule'
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-go@v5
        with:
          go-version-file: go.mod
          cache: true
      - run: go run golang.org/x/vuln/cmd/govulncheck@latest ./...
```

- `test` 在 ubuntu + macos 双跑是有理由的：平台测试由 build tag 控制（darwin 的 `tun_darwin_ipv6_test.go`、linux 的 `bind_linux*_test.go`、`policy_*_test.go`），单 OS 测不到另一半。
- `build ./...` 当前不覆盖 `experiments/`（除 linux tag 文件），若移入 `tools/` 则纳入。
- 超时 10–15 分钟足够：本机全量 `go test ./...` ~4.6s（实测），加 `-race` 预计 <1 分钟。
- lint 首次落地若不想阻塞，可先 `continue-on-error: true` 跑一周基线再变硬；意见：本仓规模小，直接修完 P0 再硬门禁更干净。

### 4.4 本地门禁 `scripts/check.sh` + `justfile`

```bash
#!/usr/bin/env bash
# scripts/check.sh — local gate; works without .git (LayerFS mount).
set -euo pipefail

# 1) formatting: only module dirs (experiments/ 由 guardrail 管)
bad=$(gofmt -l cmd internal tools 2>/dev/null || true)
if [[ -n "$bad" ]]; then echo "gofmt needed:"; echo "$bad"; exit 1; fi

# 2) vet + test
go vet ./...
go test -cover ./...

# 3) cross build/vet (catches platform-only compile bugs like windows vet)
for os in linux darwin windows; do
  for arch in amd64 arm64; do
    GOOS=$os GOARCH=$arch go build ./... >/dev/null
    GOOS=$os GOARCH=$arch go vet ./... >/dev/null
  done
done

# 4) lint (optional if golangci-lint not installed locally)
if command -v golangci-lint >/dev/null 2>&1; then
  golangci-lint run ./...
else
  echo "note: golangci-lint not installed; skipped lint"
fi

# 5) guardrails (no git required)
python3 scripts/guardrails.py
```

`justfile`：

```make
check:
    bash scripts/check.sh

fmt:
    gofmt -w cmd internal tools

test:
    go test -race -cover ./...
```

### 4.5 针对本仓的 guardrail 规则（自动检查 + 文档）

**自动检查（建议做成 `scripts/guardrails.py`，实现 100 行内，无 git 依赖）**：

1. **禁止二进制 / 大文件**：扫描工作区（跳过 `.git`、`configs/*.example` 白名单）；命中任一即失败：文件 >1MB（`experiments/m3-research-evidence/` 单文件上限 200K）、`file` 识别为 Mach-O/ELF/PE（即 `wg.test` 案例）。同时 `.gitignore` 保留 `*.test`、`/bin/`、`/labctl`（`.gitignore:9-11`）。
2. **实验目录白名单**：`experiments/` 下新增文件只允许 `*.md`；小证据放 `experiments/m3-research-evidence/`（允许 `.txt/.log ≤200K` 或明确豁免清单）；禁止可执行脚本/JSON 目录树继续扩张（现有 `perf-race-2026-12-16/`、`m2w4-wp3-precheck/` 作为历史豁免，逐项列出，不新增）。
3. **平台 build tag 成对检查**：对 `*_linux.go / *_darwin.go / *_windows.go / *_unix.go` 及 `//go:build` 指令检查是否存在对应兜底（`!_os` / `_other` / `_default`）或位于显式 allowlist（当前 allowlist 至少含 `internal/wg/routes_ip.go`、`internal/wg/carrier_kernel_linux.go`、测试文件）；同时用 `GOOS` 矩阵 build/vet 兜底（真正抓编译错误）。
4. **导出符号注释**：交给 `revive exported/package-comments`（不要自己写 AST 脚本）。
5. **Config 兼容 smoke**：新增 `internal/config/examples_test.go` 表驱动解析 `configs/sample.yaml.example`、`configs/server.yaml.example`、`configs/coordinator.yaml.example`（当前前两个已有覆盖：`load_test.go:42`、`server_sample_test.go:9`；缺 coordinator），并验证严格拒绝未知键不回退。
6. **文档 gate 同步**：README 的 gate 命令由 `scripts/check.sh` 取代（或明确引用 `just check`），避免 README 与 CI 两套命令漂移。

**文档建议**：

- **`STYLE.md`（新增）**：引用四份外部规范链接；本仓约定章节：包布局与依赖方向、错误处理（`%w`、sentinel `Err*`、错误串小写无标点、不 panic）、doc comment（导出符号必须，包注释必须）、平台文件与 build tags（成对 + 测试 tag + `routes_ip.go` 例外）、config（严格解析、示例必须可解析、`!command` 信任边界与权限）、测试（表驱动 + `t.Run`、新逻辑带覆盖、特权 e2e 不进单测）、实验/证据规则（二进制不入库、raw 进 evidence 且限大小）、提交与格式化（gofumpt+goimports、单逻辑一 commit）。
- **`AGENTS.md`（新增或仓库级补充）**：给所有 agent 的硬规则：只跑 `bash scripts/check.sh` 作为门禁；不提交二进制/大文件/`.bak`；平台改动必须更新 goos 矩阵 build/vet；改 config 必须加示例解析测试；改 README/docs 同步更新 gate/命令；experiments 只写 md/小证据；禁止把真实密钥写入 `configs/*.yaml`。
- **README 更新**：Experiments 增加 `m2*` 与 `e2e-linux` 结论链接；Roadmap 删除不存在的 `tun-smoke.sh`/`e2e-wg.sh` 引用或改为指向 `scripts/`；gate 替换为 `just check` / `scripts/check.sh`。

---

## 5. 优先级建议（P0 / P1 / P2）

**P0（本轮就做；低风险、机械修改、建立门禁）**

| 项 | 收益 | 风险 | 预估改动面 |
|---|---|---|---|
| `.golangci.yml`（§4.1）+ `scripts/check.sh` + `justfile` + `.github/workflows/ci.yml` | CI/本地门禁一次到位；覆盖 lint、多 OS build/vet、test、周度 vuln | 低；首次 baseline 可能有未测噪声（本机无 golangci-lint，需首跑后微调 exclude） | 4 文件 |
| 修 Windows vet：`internal/wg/perf_bind_test.go` 加 `//go:build unix`（或 `darwin \|\| linux`） | 立即让 3-OS vet 矩阵全绿；确认 perf 测试仍在 darwin/linux 跑 | 极低（仅测试 tag） | 1 文件 |
| 修 3 处错误链：`internal/coord/registry.go:573`、`internal/config/yaml.go:75,77` `%v→%w` | 错误可用 `errors.Is/As` 判定；`errorlint` 零基线 | 低（错误文本不变） | 2 文件 |
| 补 36 个导出符号注释 + `internal/coord` 包注释 | `revive` 门禁可硬开；godoc 可读性 | 低（纯注释） | 10 文件 |
| `gofmt -w experiments/m2w4-wp3-precheck/hotupdate/main.go` + 删除根目录 `wg.test` | 兑现 README gate；清 6.9M 产物 | 低；若后续移到 `tools/hotupdate` 改动更少 | 2 文件（1 改 1 删） |
| 更新 `README.md`（Experiments/Roadmap/gate）+ `.gitignore` 补实验 raw 规则（如 `experiments/**/*.log` 仅允许 evidence 白名单） | 文档与实际一致；防后续 raw 入库 | 低（需保持现有证据引用可读） | 2 文件 |

**P0 合计 ≈ 21 个文件**（其中 10 个仅加注释），不动包路径、不动行为。

**P1（下一轮，行为保持的中型重构 + 测试加固）**

| 项 | 收益 | 风险 | 预估改动面 |
|---|---|---|---|
| 拆 `cmdUp`（262 行）、`cmdSrv`（214）、`renderNFTPolicy`（170）为 <80 行 helper；拆 `internal/config/yaml.go`（1,349 行/32 函数）按 parse 域分文件 | 可读性/可测性大幅提升；为 `funlen` 门禁铺路 | 中；依赖测试覆盖（config 81%/wg 74.7%/cmd 40.3%），需小步提交 | 约 6–10 文件 |
| 测试加固：抽 `cmd/labctl` 可测 helper 补测（目标 40.3%→≥60%）；`internal/config/examples_test.go` 覆盖 `coordinator.yaml.example` | 防回归；配置兼容 smoke | 中低（新增测试） | 4–6 文件 |
| 启用 `gofumpt` + `goimports` 一次性格式化 | 风格统一、import 顺序固定 | 低语义风险，diff 较大（未实测受影响文件数，估计 10–30） | 1 配置 + 10–30 文件 |
| `internal/api/server.go:41` 加 `ReadHeaderTimeout`（5–10s）等超时；`gosec` 处理 G204/G103 点状豁免与 `// #nosec` 注明理由 | 消除 G112 真问题；安全扫描可硬开 | 低（本地 API 行为不变） | 2–3 文件 |
| 视基线引入 `funlen`（150 行）/`dupl`（150 tokens）软门禁 | 防巨型函数回潮 | 低（阈值宽） | 1 配置 |

**P2（按触发条件；收益明确但非当前瓶颈）**

| 项 | 收益 | 风险 | 预估改动面 |
|---|---|---|---|
| `tools/` 收编 `hotupdate` 等仓内 Go 工具；experiments raw 历史清理/迁移到 `m3-research-evidence` | 实验代码不再混入 `./...`（Linux build 可见） | 低 | 2–4 文件 |
| 包级可变测试缝改为显式 options/deps（`policy_linux.go:25-51,382-396` 等） | 消除 goroutine/测试并行隐患 | 中高（大量测试替换点） | 3–5 文件 + 测试 |
| `go.work` + 抽 1 个稳定 `pkg/` module（仅当外部消费者/独立发版出现） | 外部复用、版本边界 | 中（replace/sync、CI 复杂度） | 3–5 文件 |
| 与其它 gjuoun 项目真合仓（触发：≥2 个同周期项目 + 共享 Go 库） | 统一 CI/lint/原子跨项目改动 | 高（历史/所有权/CI 成本） | 仓库级，不建议本轮 |
| 声明式架构图（go-arch-lint）或自定义 analyzer、覆盖率门禁逐步提高 | 长期架构约束 | 低–中 | 2–3 文件 |

---

## 6. 限制与未决

- **无 `.git`**：本 LayerFS 挂载无法执行 `git ls-files`，因此"`wg.test` / experiments 是否曾入库"只能依据 `.gitignore:9-11` 与工作区现状推断；真实 git 仓落地 P0 前应确认 `git ls-files` 无二进制/raw 大文件。
- **linter 基线未实测**：`golangci-lint`、`gosec`、`gofumpt`、`govulncheck` 本机均未安装；§4 的配置与排除项是基于源码审计 + 官方 v2 参考配置的预估，首跑后需按实际命中微调（尤其 `gosec` G115/G204 与 `revive exported` 对接口实现方法的条数）。
- **测试只在 darwin/arm64 跑**；linux/darwin/windows 仅做了交叉 build/vet（amd64；arm64 已在 `check.sh` 建议中但本轮未跑 arm64 交叉 vet）。Windows 测试与真机 TUN 行为不在本 lane 验证范围。
- **工具链版本差**：本机 Go 1.27.1 vs `go.mod` 1.23.1；CI 使用 `go-version-file` 可避免依赖新语言特性，但建议后续明确升级策略。
- 外部资料（均 2026-12-18 访问，HTTP 200）：
  - https://go.dev/doc/effective_go
  - https://go.dev/wiki/CodeReviewComments
  - https://google.github.io/styleguide/go/
  - https://github.com/uber-go/guide (style.md)
  - https://go.dev/doc/modules/layout
  - https://go.dev/doc/tutorial/workspaces
  - https://go.dev/ref/mod
  - https://golangci-lint.run/docs/configuration/file/
  - https://golangci-lint.run/docs/linters/
  - https://golangci-lint.run/docs/formatters/
  - https://github.com/golangci/golangci-lint
  - https://github.com/securego/gosec
  - https://github.com/golang/vuln / https://vuln.go.dev
  - https://github.com/mvdan/gofumpt
  - https://github.com/ashanbrown/forbidigo
  - https://github.com/fe3dback/go-arch-lint
