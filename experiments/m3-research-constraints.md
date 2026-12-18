# M3 研究 R3：强约束与不变量清单 + 代码债盘点（2026-12-18）

- Lane：woobeat M3-R3（只读研究；cwd LayerFS 挂载 `m3r3-constraints`，main 基线 df28e24）
- 约束：未改产品代码（`cmd/`、`internal/`、`configs/`、`docs/` 只读）；未跑 layerfs/git、未 commit、未跑 docker/bench；仅写本报告。
- 证据口径标签：【实测】本 lane 实际执行命令/读文件得到；【读码】静态阅读代码推断；【意见】M3 清理/重构建议。
- 外部资料：本报告未引用外部网页；全部证据为仓内文件与命令输出（URL 不适用）。

## 0. 结论先行

1. **P0 不可破约束集中在 6 组**：默认 hub-spoke 隔离/relay 默认关/直连四开关 opt-in；系统 sysctl（`ip_forward`、IPv6 forwarding、`route_localnet`）只在被改动时记录并精确还原；state 路径/格式与 owned 产物精确清理；coordinator 鉴权/一次性 bootstrap 哈希/SPKI pin/ETag version；CLI exit 77/子命令/契约输出；测量门禁（同轮 ≥95%、A/A noise floor、blocked 不造数、flock 串行、证据目录）。【实测+读码】
2. **发现 2 个真实约束缺口（读码，无测试）**：
   - `server.coord.listen` 文档宣称拒绝公网 IP、loopback 仅调试，但代码只拒绝 unspecified（`0.0.0.0/::`），**不会拒绝公网 IP，也不区分 loopback**：`internal/config/yaml.go:625-631` vs `docs/coord.md:58-64`；测试只覆盖 0.0.0.0/::/hostname（`internal/config/coord_config_test.go:254-274`）。
   - `configs/server.yaml.example` 与 `docs/coord.md` 的 coord 示例把 `public-endpoint`/`pool` 放在 `server.coord` 下，但代码只接受 `server.public-endpoint`/`server.pool`；按示例取消注释会报 unknown key：`configs/server.yaml.example:49-56`、`docs/coord.md:90-97` vs `internal/config/yaml.go:436-487,703-714`。
3. **其余多处文档漂移**（SPKI vs 证书 DER、README 说 Linux down leftovers 未实现、`docs/rules.md` IPv4-only domain set 等），详见 §2.7；M3 前应先修文档或代码并加 guardrail。
4. **代码基线健康**：`go vet ./...` 无输出、`gofmt -l cmd internal` 空、7 个包 `go test -cover` 全 PASS（总语句覆盖 73.5%）、linux/arm64 + windows/amd64 + darwin/arm64 `go build ./...` 全 exit 0。【实测】
5. **债最重的文件/区域**：`internal/config/yaml.go`(1349 行)、`internal/wg/bind_linux.go`(1223)、`internal/coord/registry.go`(1041)；`cmd/labctl` 覆盖率仅 40.3%（cmdUp/cmdSrv/cmdServe/cmdStatus 0%）；Linux-tagged 测试在 darwin 主机完全不运行（仅交叉编译）。已知 flaky/既有失败 3 处见 §2.10。【实测】

## 1. 硬约束清单

> 每条格式：约束内容 ｜ 强制点（file:line 或文档）｜ 哪些改法会违反 ｜ 现有测试覆盖。无测试写「无」。【实测】= 已核对文件/测试名；【读码】= 由代码路径推断。

### 1.1 安全与隔离

| # | 约束内容 | 强制点 | 哪些改法会违反 | 现有测试覆盖 |
|---|---|---|---|---|
| S1 | **默认 hub-spoke 隔离**：server nft `forward` 链对所有跨 peer 源/目的隧道地址对生成 drop；隔离不依赖路由缺失（/24 也显式 drop） | `internal/wg/server.go:218-225,347-385`；`docs/server.md:32`；`docs/coord.md:401-407` | 删除/弱化 drop 规则；把 drop 放到 forward 末尾（被 egress accept 抢先）；让 relay accept 覆盖所有 peer；改变集合构建导致 self-drop 或漏对 | `TestServerNftScript`(`internal/wg/server_test.go:41`)、`TestServerNftScriptForPeersDropCounts`(:98)、`TestServerNftScriptIPv6Isolation`(:126)、`TestServerNftIsolationSemanticsEquivalent`(:489) |
| S2 | **relay 默认关、opt-in**：`server.coord.relay-pairs` 缺省/空 = 无 relay 规则；非空白名单只生成双向 accept，置于 drop 之前、仅 `iifname/oifname woobeat-srv`；不存在/重名节点 fail-closed；不改快照/客户端 | `internal/config/types.go:406-409`；`internal/config/yaml.go:479-484,501-551`；`internal/wg/server.go:248-341`；`docs/coord.md:126-130,300-317` | 默认开启 relay；改变名对规范化/去重/自配对拒绝；把 relay 放 drop 之后；改 comment 契约；把 relay 数据放进 snapshot | `TestParseYAMLServerCoordRelayPairsDefaultEmpty`(`relay_config_test.go:13`)、`...HappyAndNormalized`(:33)、`...Dedup`(:53)、`...Rejects`(:75)；`TestServerNftScriptDefaultRelayOffMatchesLegacyOutput`(`server_test.go:150`)、`...RelayWhitelistBidirectionalAndBeforeDrops`(:181)、`...RelayIPv6AndMixedFamilies`(:221)、`...RelayFailClosedUnknownAndDuplicateNames`(:269)、`TestServerNftSignatureTracksResolvedRelay`(:331)、`TestServerUpdatePeersReloadsNFTForRelayResolution`(`server_update_linux_test.go:231`) |
| S3 | **直连四开关 opt-in**：client `advertise-endpoints`、server `coord.expose-endpoints`、server `coord.direct-peers`、client `direct-peers` 全为 false 默认；任一关闭不生成 direct peer；snapshot `direct_peers` 仅 server direct=true；observed endpoints 只在 expose&&direct 时合并下发 | `internal/config/types.go:382-386,401-405`；`internal/config/yaml.go:400-415,463-478`；`internal/coord/registry.go:814-827,850`；`cmd/labctl/up.go:110-124,193-204`；`configs/coordinator.yaml.example:37-42`；`docs/coord.md:158-164,188-200` | 任一一侧默认 true；绕过 `snap.DirectPeers` 直接用 endpoints；observed endpoints 绕过 expose/direct 双门控；把 advertise 默认开 | `TestParseYAMLEndpointOptInSwitches`(`coord_config_test.go:401`)、`TestSnapshotObservedEndpointGating`(`registry_test.go:908`)、`TestSnapshotObservedEndpointsDownlinkMatrix`(`http_test.go:764`)、`TestDirectPeersFromSnapshotSelection`(`direct_test.go:13`)、`TestDirectCandidatesFromSnapshotObservedRanking`(:136)、`TestEndpointRefreshDisabledAdvertiseDoesNotReport`(`coordinator_test.go:370`) |
| S4 | **coordinator 只绑内网 NIC**：`server.coord.listen` 必须是 IP literal:port，拒绝 `0.0.0.0`/`::`；文档声明拒绝公网 IP/hostname/NAT，loopback 仅本地调试 | 代码：`internal/config/yaml.go:612-635`（literal + 非 unspecified + port）；文档：`docs/coord.md:54-66`；`configs/server.yaml.example:44-50` | 改为 hostname/通配监听；放宽 unspecified/port 0；**注意：当前代码未检查 public/loopback**，仅改文档不算已强制 | 部分：`TestParseYAMLServerCoordRejects`(`coord_config_test.go:254-274`)只测 unspecified/hostname；**无 public/loopback 测试（缺口）** |
| S5 | **bootstrap token 一次性、state 只存哈希**：匹配用 constant-time；成功注册即从 `bootstrap_hashes` 移除并持久化；state 只存 `sha256(token)` 与 `sha256(node token)`，不存明文 | `internal/coord/registry.go:39-46,452-488,483-488`；`cmd/labctl/coordinator.go:120-134`；`docs/coord.md:25-41,107-110` | 把 token 明文写入 state/snapshot/log；注册失败也消耗 token 或可重复使用；bootstrap 与 node token 混用；去掉持久化 | `TestBootstrapTokenOnceAndAuth`(`registry_test.go:103`)、`TestPersistenceReload`(:258)、`TestLoadBootstrapTokenHashes`(`coordinator_test.go:220`)、`TestHandlerRegisterSnapshotAndAuth`(`http_test.go:88`)、`TestAddBootstrapHashesDeduplicates`(`registry_test.go:537`)；【读码】文件 0600 权限只在文档要求，读取时不校验 mode（`cmd/labctl/coordinator.go:120-125`、`internal/coord/client.go:372-380`），无测试 |
| S6 | **TLS SPKI pinning**：https 必须 64 hex fingerprint；`InsecureSkipVerify=true` 但 `VerifyConnection` 只比对服务端叶子证书 **SubjectPublicKeyInfo DER** 的 SHA-256；不等即断；http 仅 loopback | `internal/coord/client.go:63-99,112-119`；`internal/coord/http.go:368-377,448-477`；`docs/coord.md:68-80`；`configs/coordinator.yaml.example:21-24` | 改回系统 CA/hostname 校验或跳过 VerifyConnection；改用整张证书 DER 而不是 SPKI（会与现有 pin 不兼容）；去掉 MinVersion TLS1.2；允许非 loopback http | `TestClientTLSFingerprintPinning`(`client_test.go:167`)、`TestNewClientValidationAndDefaults`(:220)、`TestEnsureTLSFilesGenerateReuseAndFingerprint`(`http_test.go:252`)、`TestNewCoordServerTLSConfig`(:365)、`TestParseYAMLCoordinatorRejects`(`coord_config_test.go:81`)；**文档漂移**：docs/coord.md:73 写「DER certificate」，实际是 SPKI（http.go:474-477） |
| S7 | **Bearer 鉴权边界**：register 仅接受 bootstrap token 哈希；snapshot/endpoints 仅 node token；缺失/错误返回 401；Admin API 使用独立 admin token，未配置时端点返回 404；admin token 只存哈希、constant-time 比较 | `internal/coord/http.go:92-97,135-145,170-181,228-265,267-321,322-328`；`docs/coord.md:319-327`；`docs/control-api.md:102-104` | 合并 token 角色；未配置 admin 时返回 401/403（泄漏端点存在）；改 bearer 解析宽松；去掉 constant-time；把 admin token 放进客户端配置 | `TestHandlerRegisterSnapshotAndAuth`(`http_test.go:88`)、`TestHandlerEndpoints`(:379)、`TestAdminEndpointsUnconfigured404`(:561)、`TestAdminEndpointsAuthAndList`(:585)、`TestAdminDeleteNode`(:689)、`TestClientFetchUnauthorizedWrapsError`(`client_test.go:142`)、`TestParseYAMLServerCoordAdminTokenFile`(`coord_config_test.go:450`) |
| S8 | **单调分配、不复用**：`next_ip` 只前进、持久化；节点删除不回收 IP；server 地址/网络地址/广播/保留地址跳过；reload 校验 `next_ip` 严格大于所有已分配 IP；pool 单地址族 | `internal/coord/registry.go:102-102,141-208,533-548,922-955,1004-1024`；`docs/coord.md:25-28,114-118,393-398` | 删除节点把 nextIP 回退；改 allocate 从 pool 头部扫描造成复用；放宽 loadState 的 next_ip > node 校验；允许 4in6/混族 pool；把 server addr 分给节点 | `TestRemoveDoesNotReuseIP`(`registry_test.go:219`)、`TestSkipServerAddress`(:198)、`TestPoolExhausted`(:162)、`TestPersistenceReload`(:258)、`TestCorruptState`(:309)、`TestRegistryIPv6PoolAllocateSnapshotReload`(:462)、`TestRegistryIPv6PoolExhausted`(:503)、`TestNewRegistryValidation`(:431) |
| S9 | **snapshot / ETag / version 语义**：version 单调递增；变更节点/端点/移除/配置 hash 变化才 bump；ETag 为 `"v<N>"` 强 ETag；If-None-Match 命中返回 304 无 body；snapshot 按 AllowedIP 排序、DNS map 由 nodes 派生、返回 defensive clone | `internal/coord/registry.go:235-244,250-264,745-803,805-875`；`internal/coord/http.go:147-161,341-355`；`internal/coord/types.go:44-52`；`docs/coord.md:43-52` | 304 时重建 snapshot/bump version；让 ETag 与内容无关或使用弱 ETag；端点不变也 bump（会让 10s poll 风暴）；允许调用者改到缓存；排序不稳定 | `TestRegistrySnapshotCacheAndDefensiveClone`(`perf_snapshot_test.go:11`)、`TestHandlerSnapshot304SkipsSnapshotBuild`(:76)、`TestPersistenceConfigChangeAdvancesVersion`(`registry_test.go:740`)、`TestSetNodeEndpointsValidationAndVersion`(:604)、`TestSnapshotDNSAndSorting`(:386)、`TestHandlerRegisterSnapshotAndAuth`(`http_test.go:88`) |
| S10 | **节点名/端点输入校验**：name 为 1-63 字符 DNS label（小写 [a-z0-9-]，不以 - 开头结尾）；endpoint 必须 IP:port、port≠0、拒绝 loopback/unspecified/multicast/broadcast、最多 16 个、去重排序；状态旧文件缺 endpoints/observed_endpoints 可兼容加载 | `internal/coord/types.go:80-98`；`internal/coord/registry.go:550-594,192-203`；`docs/coord.md:142-145` | 放宽 name 规则（会影响 DNS label 与 nft comment 安全）；允许 loopback/0 port/通配 endpoint；超限或不去重；拒收旧 state | `TestNormalizeName`(`types_test.go:10`)、`TestNameConflictSuffix`(`registry_test.go:140`)、`TestSetNodeEndpointsValidationAndVersion`(:604)、`TestSetNodeObservedEndpointsValidationAndPersistence`(:783)、`TestLoadOldStateWithoutEndpoints`(:996)、`TestLoadOldStateWithoutObservedEndpoints`(:966) |
| S11 | **权威 DNS 来源白名单**：`AllowedSources` 非空时只接受来自 peer 地址前缀的查询，其他源静默丢弃（`rejected` 计数），不转发 | `internal/dns/authoritative.go:147-150,409-417,357-368`；`internal/wg/server_linux.go:115-121`；`internal/dns/authoritative.go:526-534` | 去掉 AllowedSources 或放宽匹配（Unmap 语义）；让被拒源触发上游转发 | `TestAuthoritativeRejectsDisallowedSource`(`authoritative_test.go:375`)、`TestAuthoritativeUpdateReplacesRecordsAndSources`(`authoritative_update_test.go:31`)、`TestAuthoritativeUpdateConcurrentQueries`(:80) |
| S12 | **hub relay nft comment 契约**：每个方向 accept 带 `comment "woobeat-relay:<ip|ip6>:<from>-><to>"`，counter 可读；reload 计数归零是已知行为，验收需重取 baseline | `internal/wg/server.go:335-341`；`docs/coord.md:306-312`；`configs/server.yaml.example:57-59` | 改 comment 前缀/格式（脚本与文档按此 grep）；去掉 counter；把名对顺序弄乱导致方向注释错 | `TestServerNftScriptRelayWhitelistBidirectionalAndBeforeDrops`(`server_test.go:181`)、`TestServerNftScriptRelayIPv6AndMixedFamilies`(:221)、`TestServerNftScriptRelayOrderIsDeterministic`(:298) |

### 1.2 系统状态与还原

| # | 约束内容 | 强制点 | 哪些改法会违反 | 现有测试覆盖 |
|---|---|---|---|---|
| Y1 | **ip_forward 记录/还原**：读 `/proc/sys/net/ipv4/ip_forward`；原值 0 → 写 1 并记录 orig=0；原值 1 → 不写不记录；其他值报错并回滚；teardown/cleanup 只在记录了 orig 时还原；还原失败报告但不阻塞后续清理 | `internal/wg/server_linux.go:62-81,206-224,305-330`；`internal/wg/server.go:100-110`；`internal/wg/state.go:32,141-145`；`docs/server.md:31-35`；`docs/woobeat-server-concepts-2026-12-12.md:66` | 不记录就改；无论原值都写 0；把已是 1 的系统在 teardown 写成 0；失败不回滚；state 用非指针 omitempty 丢 0 | `TestServerDecideIPForward`(`server_test.go:365`)、`TestCleanupServerLeftovers`(`state_test.go:17`)、`...Defaults`(:54)、`...ToleratesMissingTable`(:84)、`...IgnoresForeignArtifacts`(:150)、`...Idempotent`(:188)、`TestServerStateIncludesIPv6ForwardOrig`(:426) |
| Y2 | **IPv6 forwarding 记录/还原**：仅当配置含 IPv6 `interface.addresses` 时读 `/proc/sys/net/ipv6/conf/all/forwarding`；规则同 Y1（仅 orig=0 还原）；失败回滚 `ip_forward` 与 carrier | `internal/wg/server.go:112-136`；`internal/wg/server_linux.go:83-107,234-252,316-323`；`internal/wg/state.go:33,146-150` | 无 IPv6 地址也触碰 v6 sysctl；原值 1 也写入/还原；teardown 漏还原；IPv6 地址判断丢掉 | `TestServerDecideIPv6Forward`(`server_test.go:385`)、`TestServerConfHasIPv6Address`(:405)、`TestRestoreIPv6Forward`(`tun_linux_test.go:220`)、`TestCleanupServerLeftoversRestoresIPv6Forward`(`state_test.go:407`)、`...IPv6ForwardErrorContinues`(:434)、`TestServerStateIncludesIPv6ForwardOrig`(`server_test.go:426`) |
| Y3 | **route_localnet 记录/还原**：仅 `dns.redirect=true` 且 v4 listen 不是 127.0.0.1/0.0.0.0 时读写 `/proc/sys/net/ipv4/conf/all/route_localnet`；原值 1 不动；读失败回退 best-effort 写 1 不记录；Close 与 down cleanup 还原；失败不阻塞其余清理 | `internal/wg/policy_linux.go:33-56,185-190,231-264,483`；`internal/wg/policy_nft.go:474-487`；`internal/wg/state.go:34,203-207`；`internal/wg/tun_linux.go:395-399` | 写前不读/不记录；把原值 1 写回 0；IPv6 listener 触碰 v4 sysctl；state JSON 丢 0；cleanup 不还原 | `TestPolicyRouteLocalnetRecordsAndRestores`(`policy_localnet_linux_test.go:24`)、`...AlreadyOneNoWrite`(:66)、`TestTunnelStateIncludesRouteLocalnetOrig`(:108)、`TestCleanupClientLeftoversRestoresRouteLocalnet`(`state_test.go:357`)、`...RouteLocalnetErrorContinues`(:380)、`TestStateJSONRoundTripRouteLocalnetOrig`(:329)（均 Linux-tagged 或纯函数；本机 darwin 只跑非 Linux 部分） |
| Y4 | **down / cleanup 只删自有产物且幂等**：client nft 表 `woobeat`、policy 表号 51820（仅 state.RouteTable==51820 才 flush）、pref 5180-5185 按完整规格删、cgroup 前缀 `woobeat-app-`、connected routes 按 state 删、接口名严格 `woobeat`/`woobeat-srv`；nft 表名严格 `woobeat_srv`；already-gone 视为成功；可重复 down；客户端/服务端 state 独立处理 | `internal/wg/state.go:118-157,159-174,186-214,216-227`；`internal/wg/policy_linux.go:519-546`；`internal/wg/tun_linux.go:425-448`；`cmd/labctl/down.go:17-97`；`experiments/wave5-down-audit-2026-12-16.md:8-10,75` | 按前缀/任意 table>0 乱删他人物件；删 foreign interface；去掉 already-gone 容忍导致二次 down 报错；改 state 字段/表名；down 只处理 client 或 server | `TestCleanupClientLeftovers`(`state_test.go:212`)、`...ForeignInterface`(:240)、`...IdempotentAndBadRoute`(:261)、`TestCleanupServerLeftoversIgnoresForeignArtifacts`(:150)、`TestCleanupLeftoversServerDarwin`(:112)、`TestCleanupPolicyLeftovers`(`policy_cleanup_linux_test.go:18`)、`...ToleratesGoneArtifacts`(:58)、`TestCleanupAppCgroupLeftovers`(:73，Linux 容器既有失败见 §2.10)、`TestCmdDownNoStateIsIdempotent`(`down_test.go:44`)、`TestCmdDownRejectsArgs`(:56) |
| Y5 | **state 文件路径/格式/权限**：客户端 `/tmp/woobeat-state.json`、服务端 `/tmp/woobeat-server-state.json`；0600 写入；JSON 字段固定（`interface,address,carrier,route_table,routes,config,pid,started_at,kind,egress,ip_forward_orig,ipv6_forward_orig,route_localnet_orig,nat_table,listen_port`）；指针字段保留 0 值语义（`ip_forward_orig:0` 等）；client state 不含 server 字段（omitempty）；server `kind:"server"` | `internal/wg/state.go:12-37,39-99`；`docs/server.md:10`；`docs/woobeat-server-concepts-2026-12-12.md:104` | 改路径；改 JSON key/去掉指针导致 0 丢失；改权限 >0600；把 client/server state 合并或互相覆盖；不写 kind/nat_table | `TestStateJSONRoundTrip`(`state_test.go:282`)、`TestClientStateJSONOmitsServerFields`(:124)、`TestStateJSONRoundTripRouteLocalnetOrig`(:329)、`TestCleanupServerLeftoversDefaults`(:54)、`TestPersistenceReload`(`registry_test.go:258` 对应 coord state)；【读码】SaveState 0600 无显式权限断言测试 |
| Y6 | **nft 表名与 comment 契约**：客户端表 `table inet woobeat`；服务端表 `table inet woobeat_srv`；服务端 relay comment `woobeat-relay:<proto>:<a->b>`；客户端 mark/chain/golden 文本是契约（脚本/文档据此解析）；nft 变更应整体删表重装而不是增量改 | `internal/wg/policy_nft.go:15,152-159,206-374`；`internal/wg/server.go:21-23,209-233,335-341`；`docs/rules.md:38-58`；`experiments/m2-hubrelay-design-2026-12-18.md:72-134` | 改表名（会与清理/脚本不匹配）；改 chain 名/mark/priority；改 golden 文本不更新测试/diff 审计；relay accept 放错链 | `TestRenderNFTPolicyGolden`(`policy_nft_golden_test.go:59`)、`policy_nft_golden_const_test.go`（golden 常量化）、`TestRenderNFTPolicy`(`policy_nft_test.go:13`)、`TestRenderNFTPolicyIPv6DomainSets`(`policy_ipv6_test.go:57`)、`TestServerNftScript`(`server_test.go:41`)、`TestServerNftScriptDefaultRelayOffMatchesLegacyOutput`(:150) |
| Y7 | **DNS 监听地址/方括号**：`dns.listen`/`server.upstream-dns` 解析用 `net.SplitHostPort`（IPv6 必须方括号）；`Endpoint.Addr()` 用 `net.JoinHostPort`；server 权威 DNS 监听用第一个 tunnel 地址 `net.JoinHostPort(addr,"53")`；nft redirect 渲染时 `normalizeDNSListenHost` 去方括号判 family | `internal/config/types.go:143-161,205-208`；`internal/wg/server_linux.go:226-232`；`internal/wg/policy_nft.go:447-487,331-371` | 用字符串拼接 `host+":53"` 产生 `fd00::1:53`；strip/保留方括号不一致导致监听或 nft dnat 文本错；把 IPv6 当 IPv4 | `TestParseEndpointForms`(`types_test.go:27`)、`TestServerDNSListenAddrBrackets`(`tun_linux_test.go:209`)、`TestRenderNFTPolicyDNSRedirectFamilies`(`policy_ipv6_test.go:245`)、`TestParseYAMLEncryptedUpstreamsAndLocalRecords`(`transport_test.go:93`) |
| Y8 | **权威 DNS：zone 内 NXDOMAIN 不泄漏上游**：suffix 内未命中返回 NXDOMAIN（不出网）；suffix 外才转发 `server.upstream-dns`；无 upstream 时 SERVFAIL；local zone 应答不触发 forward | `internal/dns/authoritative.go:109-119,379-445`；`internal/wg/server_linux.go:114-121`；`docs/server.md:23,33`；`README.md:120-122` | 先转发上游再判断 zone；把 NXDOMAIN 当 upstream 查询；忽略 suffix 大小写/尾点；local 命中也走 forward | `TestAuthoritativeNXDomainNoLeak`(`authoritative_test.go:299`)、`TestAuthoritativeHitAndNoData`(:253)、`TestAuthoritativeForwardsForeignNames`(:331)、`TestAuthoritativeUpdateReplacesRecordsAndSources`(`authoritative_update_test.go:31`)、`TestAuthoritativePeerIPv6Records`(`authoritative_test.go:522`) |
| Y9 | **split DNS forward 语义**：先 local zone，再 cache（hit 不重调 observer），按 domain rule 选 tunnel/direct upstream 并打对应 mark；找不到 upstream → SERVFAIL；observer 必须在返回 DNS 响应前同步调用（消除首包竞态）；truncated UDP 自动 TCP 重试；不交叉泄漏（tunnel 查询不进 direct upstream，反之亦然） | `internal/dns/server.go:397-478`；`internal/dns/transport.go`；`docs/rules.md:9-24,41-45`；`docs/woobeat-status-fable-2026-12-12.md:103` | 改顺序（cache/forward 在 local 之前）；observer 异步；去掉 mark；UDP truncated 不重试；domain 规则无 dns 仍解析；改 resolver 语义导致 cross leak | `TestSplitDNSRoutesByDomainRule`(`server_test.go:134`)、`TestSplitDNSNoCrossLeak`(:173)、`TestSplitDNSCallbackBeforeReply`(:206)、`TestServerLocalRecordsIPv6`(:259)、cache 测试 `cache_test.go:66-419`、transport 测试 `transport_test.go:334,438` |
| Y10 | **server bring-up/teardown 顺序与回滚**：BringUp 顺序 kernel carrier → 读/写 ip_forward → ipv6 forwarding（如需）→ nft → authoritative DNS；任一步失败回滚已做步骤；Close 顺序 DNS → nft 表 → 恢复 forwarding（仅记录值）→ 关 carrier；UpdatePeers 顺序 carrier → nft（签名变化才 reload）→ DNS，失败保持旧 peers；nft 计数器 reload 归零 | `internal/wg/server_linux.go:27-135,177-197,254-330`；`internal/wg/server.go:70-86`；`docs/server.md:28-35`；`docs/coord.md:44-45`；`experiments/m2-hubrelay-design-2026-12-18.md:134` | 调换 nft/DNS/forwarding 顺序；回滚漏项导致残留；部分更新失败后仍提交新 peers/signature；把 nft reload 当增量（计数丢失） | `TestServerUpdatePeersOrderAndCommit`(`server_update_linux_test.go:31`)、`...FailureKeepsOldPeers`(:78)、`...SkipsUnchangedNFTAndNoop`(:172)、`...RetriesNFTAfterFailure`(:321)、`TestServerUpdatePeersSkipsNilDNS`(:149)、`TestServerStateIncludesIPv6ForwardOrig`(`server_test.go:426`)、`TestServerBringUpServerStubOnNonLinux`(:438)；BringUp 全流程仅 e2e scripts（linux 容器）无 Go 单测 |
| Y11 | **client policy 状态清理**：table 51820 + `ip rule pref 5180..5185`（v6/v4 成对，FullTunnel 才 5184/5185）、app cgroup `/sys/fs/cgroup/woobeat-app-*`、关闭 DNS listener、删除 `table inet woobeat`；万用规格重建删除，避免误删他人规则 | `internal/wg/policy_linux.go:109-145,448-485,530-546`；`internal/wg/policy_nft.go:96-159`；`docs/rules.md:30-58` | 只按 pref 删不核对完整规格；任意 table>0 flush；cgroup 前缀变宽；Close 漏删 DNS/rules/cgroup | `TestCleanupPolicyLeftovers`(`policy_cleanup_linux_test.go:18`)、`TestCleanupPolicyLeftoversIPv6Rules`(`policy_linux_test.go:329`)、`TestStartLinuxPolicyIPv6Commands`(`policy_linux_test.go:172`)、`TestBuildIPRuleSpecsFamily`(`policy_ipv6_test.go:121`)（Linux-tagged） |
| Y12 | **state 记录 route_localnet/route_table 与 Tunnel.State 一致**：Tunnel.State 写出 route_table 与 route_localnet_orig 供 down 重建清理；未装 policy 时 route_table=0 保守跳过 | `internal/wg/tun_linux.go:380-400`；`internal/wg/state.go:25,34`；`experiments/wave5-down-audit-2026-12-16.md:30-31` | State 漏字段或值与实际安装不符；未装 policy 却写 51820 导致误 flush | `TestTunnelStateIncludesRouteLocalnetOrig`(`policy_localnet_linux_test.go:108`)、`TestCleanupPolicyLeftovers`表号检查(`policy_cleanup_linux_test.go:45-52`) |

### 1.3 协议与 CLI 兼容

| # | 约束内容 | 强制点 | 哪些改法会违反 | 现有测试覆盖 |
|---|---|---|---|---|
| P1 | **config schema 字段与默认值**：`mode` 默认 client/server；`MTU` 默认 1420、范围 1280-9000；`carrier` 默认 auto，server 必须 kernel；server `listen-port` 非 0；server 每个 peer 必须 name + 恰好一个 host prefix(/32 或 /128)、禁止 endpoint；client `dns:`/`rules:` 在 server 拒绝；`interface.dns` 接受但忽略并 warning；未知 key/重复 key/错误类型硬报错；YAML only（.yaml/.yml，.conf 拒绝）；`!command` 仅 private-key/preshared-key、sh -c 无 stdin、30s timeout、stdout 不回显 | `internal/config/types.go:81-95,263-311,359-410,547-566`；`internal/config/yaml.go:25-33,176-285,290-343,670-730,731-891,892-958`；`internal/config/load.go:10-41`；`configs/*.example`；`README.md:152-194` | 改默认值（MTU/carrier/mode）；放宽 unknown/duplicate；允许 .conf；扩大 !command 作用域；server 允许 rules/dns 或宽 prefix；去掉 DNS warning | 大量：`TestParseYAMLHappy`(`yaml_test.go:29`)、`TestParseYAMLRejects`(:163)、`TestParseYAMLDuplicateKey`(:282)、`TestParseYAMLUnknownKey`(:314)、`TestParseYAMLStructErrors`(:354)、`TestParseYAMLCommand*`(:442-555)、`TestAllowedIPsAlias*`(:557-697)、`TestParseYAMLCarrierDNSAndRules*`(:698-899)、`TestParseYAMLServerHappy/Rejects`(`server_config_test.go:35,142`)、`TestServerSampleParsesAsServer`(`server_sample_test.go:8`)、`TestLoadFile_*`(`load_test.go:21-101`)、`TestNewMTUBounds`(`types_test.go:10`)、`TestParseMode`/`TestParseCarrier`等 |
| P2 | **config 兼容语义**：`allowed-ips` host alias 在 parse 时一次解析（/32 或 /128，排序）；raw alias 保留；`!command` 只允许两个字段，失败只报 exit status/stderr 摘要不回显 stdout；static fallback 仅当无 coordinator 段；coordinator 段不可静默回退静态（有 cache 用 cache，否则失败） | `internal/config/yaml.go:85-160,557-697`；`cmd/labctl/up.go:82-101`；`README.md:130-150,161-194`；`docs/coord.md:171-176`；`docs/rules.md:21-24` | 解析期不做别名展开或每次启动重解析；改变排序/去重；coordinator 存在却回退静态 peers；!command stdout 进错误；domain rule 无 dns/upstream 静默直连 | `TestAllowedIPsAliasMixed`(`yaml_test.go:557`)、`...ExpandsEveryAddress`(:587)、`...Unresolved`(:612)、`...KeepsRaw`(:660)、`...ResolveTimeout`(:676)、`TestParseYAMLCommandFails/BadOutput/OffWhitelist/Timeout`(:467-555)、`TestParseYAMLStaticDNSWithoutUpstreamRejected`(`coord_config_test.go:381`)、`TestParseYAMLCoordinatorDNSWithoutUpstreamAllowed`(:370) |
| P3 | **coord wire API 兼容**：`POST /v1/register`（bootstrap Bearer，200 idempotent / 201 created / 400 / 401 / 507 pool exhausted）、`GET /v1/snapshot`（node Bearer，200+ETag 或 304）、`PUT /v1/endpoints`（node Bearer，8KiB body，DisallowUnknownFields，仅更新 token 绑定节点，不接受 body 里的 name）、`GET /v1/nodes`、`DELETE /v1/nodes/{name}`（admin Bearer，未配置 404）；成功/错误 JSON 形如 `{"error":"..."}`；`/healthz` GET | `internal/coord/http.go:42-90,92-207,228-360`；`docs/coord.md:30-52,319-360`；`docs/control-api.md:44-172` | 改路径/method/状态码/错误 JSON；放宽 endpoints body 允许改他人 name；去掉 Admin 404 隐藏；改 ETag 头格式；改 register 幂等语义 | `TestHandlerRegisterSnapshotAndAuth`(`http_test.go:88`)、`TestHandlerPoolExhausted`(:224)、`TestHandlerEndpoints`(:379)、`TestAdminEndpoints*`(:561-689)、`TestHandlerSnapshot304SkipsSnapshotBuild`(`perf_snapshot_test.go:76`)、`TestAdminNodesEmptyListCarriesVersion`(:671)、`TestClient*.register/fetch/endpoints`(`client_test.go:42-467`) |
| P4 | **snapshot JSON 字段兼容**：`version/server{public_key,endpoint,tunnel_addr,pool,dns_suffix}/peers[{name,public_key,allowed_ip,endpoints?,observed_endpoints?}]/dns/direct_peers?`；新增字段只用 `omitempty`；旧 state 文件缺 `snapshot_config_hash`/`endpoints`/`observed_endpoints` 可 load；registry state JSON 字段 `version,next_ip,nodes,bootstrap_hashes,cred_hashes,snapshot_config_hash?` | `internal/coord/types.go:19-61`；`internal/coord/registry.go:22-46,192-203,235-244`；`internal/coord/client.go:464-484`；`docs/coord.md:43-52,393-410` | 删/改名 JSON 字段；去掉 omitempty 导致旧客户端拒绝或 304/ETag 变化；破坏旧 state 加载；改变排序（AllowedIP） | `TestJSONShapes`(`types_test.go:52`)、`TestSnapshotDNSAndSorting`(`registry_test.go:386`)、`TestLoadOldStateWithoutEndpoints`(:996)、`TestLoadOldStateWithoutObservedEndpoints`(:966)、`TestCachedSnapshotRoundTrip`(`client_test.go:429`)、`TestRegistrySnapshotCacheAndDefensiveClone`(`perf_snapshot_test.go:11`) |
| P5 | **state JSON 兼容**：见 Y5；字段只增不删/改名；旧 state 无新字段时零值/omitempty 可读；JSON 写入 0600；server/client 两文件并存 | `internal/wg/state.go:14-37,39-99`；`docs/server.md:10` | 改 lossless key；把指针改成 int 丢 0；改路径/权限；合并 state | `TestStateJSONRoundTrip`(`state_test.go:282`)、`TestClientStateJSONOmitsServerFields`(:124)、`TestStateJSONRoundTripRouteLocalnetOrig`(:329)、`TestCleanupServerLeftoversDefaults`(:54) |
| P6 | **labctl 子命令/退出码/契约输出**：子命令 `up/down/srv/serve/status`，`-h/--help/help` exit 0；未知子命令 exit 2；非 root `up/srv/down` 打印 sudo 提示并 **exit 77**；缺参数 exit 2；运行错误 exit 1；stdout 契约行 `labctl: interface ... up (addr ..., N routes/peers)`、`labctl: carrier ...`、`labctl: state <path> (pid P)`、`labctl: interface ... down` / `labctl: coordinator https://... (cert-sha256 <64hex>)` 被 scripts 解析 | `cmd/labctl/main.go:9-52`（`const exitNeedsRoot = 77` at :23）；`cmd/labctl/up.go:19-40,254-279`；`cmd/labctl/server.go:21-46,181-194,232`；`cmd/labctl/down.go:27-50`；`cmd/labctl/status.go:28-42`；`README.md:59-60,79-81`；`docs/server.md:7`；`scripts/server-*.sh` | 改 exit 77/2/1；改子命令名/别名；删子命令（`status` 已在 usage）；改契约 stdout 前缀/字段顺序（脚本 grep）；去掉非 root 提示 | `TestUsageListsSrv`(`cmd/labctl/server_test.go:60`)、`TestCmdSrvMissingConfigFile`(:74)、`TestCmdSrvRejectsClientConfig`(:85)、`TestCmdSrvServerConfigNeedsRoot`(:103)、`TestCmdDownNoStateIsIdempotent`(`down_test.go:44`)、`TestCmdDownRejectsArgs`(:56)、`TestFormatStatus*`(`status_test.go:12-105`)；**cmdUp/cmdServe/cmdStatus 0% 覆盖、无 exit 77 的顶层 `run()` 表测试** |
| P7 | **coordinator 客户端持久化文件兼容**：bootstrap token 只读不写；node token 0600 原子写（复用时不重写）；cache file 0600 存 snapshot JSON；注册成功 200/201 且 NodeToken 非空才写；文案/错误包装 `coord: ...` | `internal/coord/client.go:123-177,179-255,464-484,503-539`；`docs/coord.md:147-157`；`cmd/labctl/up.go:82-108` | 改文件权限/原子写；写明文 bootstrap；304 无缓存报错语义改变；注册成功不持久化 token/cache | `TestClientRegisterFetchCacheAndRestart`(`client_test.go:42`，检查 0600 at :73-82)、`TestClientPollCallbackAndCancel`(:255)、`TestCachedSnapshotRoundTrip`(:429)、`TestClientReportEndpointsShapeAndAuth`(:315) |
| P8 | **config 文件与模板契约**：`.yaml/.yml`（含 `.example` 后缀模板可解析）；`configs/*.yaml`/`*.yml` gitignored 仅 `*.example` 入库；YAML 样例与文档应可被 ParseYAML 接受 | `internal/config/load.go:10-29`；`.gitignore:1-6`；`README.md:152-159`；`configs/*.example` | 提交真实 key；把示例改成非法 schema；删除 example；支持 .conf 回退 | `TestLoadFile_acceptsYamlExampleTemplate`(`load_test.go:41`)、`TestServerSampleParsesAsServer`(`server_sample_test.go:8`)；**注意 server.yaml.example 的 coord 示例块未被测试（若取消注释会 unknown key，见 §2.7）** |

### 1.4 平台约束

| # | 约束内容 | 强制点 | 哪些改法会违反 | 现有测试覆盖 |
|---|---|---|---|---|
| L1 | **Linux-only server**：darwin/其他平台 `BringUpServer` 明确失败 `ErrUnsupportedServer`，绝不静默降级 userspace server；客户端 darwin 仅 userspace carrier，显式 kernel carrier 拒绝；darwin app rules 明确拒绝 | `internal/wg/server_other.go:14-25`；`internal/wg/server_linux.go:29-47`；`internal/wg/tun_darwin.go`；`internal/wg/policy_darwin.go:27-35`；`internal/wg/policy_nft.go:23-29`；`docs/server.md:1-3,18-19,49-57`；`docs/rules.md:60-71` | 在 darwin 加 fallback server；允许 server carrier userspace；允许 darwin kernel carrier；darwin 静默忽略 app 规则 | `TestServerBringUpServerStubOnNonLinux`(`internal/wg/server_test.go:438`)、`TestDarwinRejectsKernelCarrier`(`carrier_test.go:86`)、`TestDarwinAppRuleRejectedExplicitly`(`policy_nft_test.go:105`)、`TestDarwinConfigureAddressesLoopV4AndV6`/`TestDarwinPolicy*`(`tun_darwin_ipv6_test.go:16-160`)；darwin 真 utun 仍 blocked（`experiments/m2w5l3-darwin-2026-12-18.md:7,92`） |
| L2 | **非 root exit 77 全平台一致**：`up`/`srv`/`down` 在特权动作前检查 euid，非 root 打印 sudo 命令 return 77；不能在特权失败后当普通错误 return 1 | `cmd/labctl/main.go:23`；`cmd/labctl/up.go:36-40,130-135`；`cmd/labctl/server.go:42-46,124-132`；`cmd/labctl/down.go:46-50`；`internal/wg/tun_linux.go:23`；`README.md:59-60,79-81`；`docs/server.md:7` | 改 exit 码/只对某一子命令生效；把 `os.Geteuid` 移到 BringUp 之后；在 darwin/server 分支提前返回 1 | `TestCmdSrvServerConfigNeedsRoot`(`server_test.go:103`)、`TestServerBringUpServerStubOnNonLinux`(`internal/wg/server_test.go:438`)；**无 cmdUp exit77 测试** |
| L3 | **windows build-only**：Windows 能编译但不支持 TUN/server；`tun_other.go`/`server_other.go` 返回 `ErrUnsupported`/`ErrUnsupportedServer`；`process_windows.go` 提供进程存在/终止 stub（Kill）；`bind_default` 用 wireguard 默认 bind | `internal/wg/tun_other.go:1-60`；`internal/wg/server_other.go:1-25`；`cmd/labctl/process_windows.go:1-25`；`cmd/labctl/process_unix.go`；`internal/wg/bind_default.go:1-13`；`internal/dns/sockopt_other.go` | 让 windows 走 linux/darwin 文件（build fail）；把 unsupported 改成 panic/静默返回成功；删 stub 破坏 build 矩阵 | 无 windows 运行测试（仅本 lane 实测 `GOOS=windows GOARCH=amd64 go build ./...` exit 0）；`TestServerBringUpServerStubOnNonLinux` 在 darwin 覆盖 server_other |
| L4 | **build tags 成对/完整**：`!windows`/windows、`linux`/`!linux`、`darwin`/`!darwin && !linux`、`unix`/`!unix` 等成对出现；`routes_ip.go` 故意不带 linux tag（argv 形状平台无关，让 darwin 也能跑 recorder 测试）；新增平台文件必须保证三平台 build | 文件头 build tags：`cmd/labctl/process_unix.go`/`process_windows.go`；`internal/dns/sockopt_linux.go`/`sockopt_other.go`；`internal/wg/bind_linux.go`/`bind_default.go`；`server_linux.go`/`server_other.go`；`tun_linux.go`/`tun_darwin.go`/`tun_other.go`；`tun_coalesce_unix.go`/`tun_coalesce_other.go`；`policy_linux.go`/`policy_darwin.go`；`routes_ip.go:1-7` | 只新增 `_linux.go` 不补 stub → windows build 失败；给 routes_ip.go 加 linux tag 导致 darwin 测试不跑；在共享文件引用平台专属符号 | 本 lane 实测三平台 `go build ./...` 均 exit 0；Linux-tagged 测试在本机 darwin 不执行（只能 `GOOS=linux go test -c` 编译验证） |
| L5 | **平台行为限制（文档契约）**：darwin 真 utun/route/ifconfig 需 root 真机验证，未验证标 blocked；Linux app 规则依赖 cgroupv2，macOS 无对应机制；DoH/DoT 绕过 port53 redirect 是已知边界 | `docs/rules.md:46-49,60-83`；`experiments/m2w5l3-darwin-2026-12-18.md:7,92`；`experiments/wave5-darwin-server-decision-2026-12-16.md:18` | 把 fake-runner/单测结果宣称成真实 utun 验证；macOS 假装支持 app 规则；宣称 DoH 也被 redirect 拦截 | 文档/证据审计；`TestDarwinPolicy*` 用 fake Runner；真 utun 无自动化 |

### 1.5 测量与门禁约束

| # | 约束内容 | 强制点 | 哪些改法会违反 | 现有测试/证据覆盖 |
|---|---|---|---|---|
| M1 | **唯一 bench 入口与证据目录**：所有 perf 走 `experiments/perf-race-2026-12-16/scripts/perf-race.sh`；证据只能落 `experiments/perf-race-2026-12-16/<LANE>/<run-id>/`；`/tmp/jun` 等路径被拒；M1 旧证据不得覆盖 | `experiments/perf-race-2026-12-16/PROTOCOL.md:1-5,128-131`；`scripts/lib/common.sh:52-58`；`perf-race.sh`（存在，本 lane 实测） | 新建第二套 bench 脚本/直接跑 iperf3 出数；把证据写进 /tmp 或覆盖旧目录；改 evidence-root 校验绕过 | 脚本层 `check_evidence_root`；`bash -n` 全部通过（实测）；无自动化单测 |
| M2 | **flock 全局串行**：同一时刻只许一台机器上一个 bench；锁文件 `experiments/perf-race-2026-12-16/.perf-race.lock`；抢不到立即 exit 9（flock 或 python fcntl fallback）；CI/其他 lane 不得并行 bench | `PROTOCOL.md:21-28`；`scripts/lib/common.sh:9-28`；`perf-race.sh:54,85,143-146,168`；`experiments/m2-perf-audit-2026-12-18.md:66` | 去掉/绕过锁；改 exit 码；并行开两个 lane bench；拿锁失败继续跑 | 脚本层；无自动测试（`--check-env` 只查锁状态，`perf-race.sh:143-146`） |
| M3 | **同轮同机同路径同参数 + Latin-square**：一轮 = 同 container boot/同 server/同 MTU 参数，每 leg 一次；leg 顺序 Latin-square，rounds ≥ 3；leg 间重建接口/进程 +2s cooldown；每 leg 5s warmup 丢弃 + 3×10s iperf3（保留 raw JSON），leg 值取 rep 中位数；**只允许同轮比值比较，跨轮绝对值不得合并** | `PROTOCOL.md:30-44`；`m2-perf-audit-2026-12-18.md:63-67` | 跨轮/跨机/跨路径拼数字；改 warmup/rep 时长；只跑 1-2 轮；不保留 raw JSON；合并不同轮绝对值 | 协议文档 + summarize.py 读取 raw；合成样本验证见 `m2-perf-p0-2026-12-18.md:35-39`；无持续 gate 测试 |
| M4 | **门禁阈值不可降、不可改口径**：`G-KERNEL-95` 同轮 koff/knat TCP MiB/s ≥95.0；`G-RULES-5` (koff-konN)/koff ≤5.0（10/100 rules, 1420 & 8920）；`G-USERS-95` wu/knat ≥95.0@1420；`G-USERS-JUMBO-95` wu/knat ≥95.0@8920 **独立判定，不与 1420 平均/不被 kernel 掩盖**；`L4-QPS` cand/base ≥1.05 且 >AA floor 且 p95 回退 ≤5%；`L5-NFT-RULES` drop-rule 数 ≤0.1×N=100；`L5-THROUGHPUT` 无超 AA floor 回退；`REF-473` 473.27 MiB/s **REFERENCE_ONLY 不是门** | `PROTOCOL.md:73-85`；`scripts/lib/summarize.py:5-14,253-324`；`m2-perf-verdict-2026-12-18.md:4-8` | 降低 95%/5%/1.05；把 Jumbo 与 1420 合并或取平均；把 REF-473 当门槛；删除独立判定；让 diag cell 进 gate | summarize.py 合成样本测试（`m2-perf-p0-2026-12-18.md:39`）；当前实测记录：G-USERS-JUMBO-95 = 44.49% FAIL，G-USERS-95@1420 p1 97.88% PASS / p4 92.64% FAIL（`m2-perf-audit:6`，`m2-perf-verdict:3-6`） |
| M5 | **A/A noise floor 与 INCONCLUSIVE**：每 cell 的 AA control leg；noise floor = `max(|AA-median|, 1%)`；候选 delta 未超过 floor => INCONCLUSIVE，**绝不 PASS**；`G-AA` 记录 floor | `PROTOCOL.md:38-41,81`；`scripts/lib/summarize.py:288,324,353`；`m2-perf-verdict:6` | 无 AA leg；floor 取 0 或固定百分比而忽略 AA 实测；把 INCONCLUSIVE 写成 PASS；删除 G-AA | summarize.py gate 生成；`m2-perf-verdict:6` 实测 AA floor 2.0% / INCONCLUSIVE |
| M6 | **CPU 计量口径**：primary 必须容器 cgroup v2 `/sys/fs/cgroup/cpu.stat` 的 `usage_usec/user_usec/system_usec` delta，输出 `cpu_s_per_GiB_{total,user,system}, cpu_pct_one_core, cpu_pct_all_cpus`；读不到 => `CPU_SCOPE=blocked`，**绝不回退 /proc/stat**；`/proc/stat` 仅诊断且分字段；旧 `total-idle-iowait` 口径作废不得复用；userspace legs 另记进程 utime/stime（全部 pgrep 匹配求和），kernel legs 记 n/a | `PROTOCOL.md:46-58`；`scripts/lib/measure.sh:5-8,36-48`；`scripts/lib/helpers/cgroup_cpu.sh:2-4`；`m2-perf-p0-2026-12-18.md:24-26` | 用 /proc/stat 冒充 primary；把缺失 cgroup 当 0；复用旧 CPU 数字；只算一个进程/漏 pgrep 多进程 | 脚本实现；无独立单元测试；`--check-env` 只检查可读（`perf-race.sh:127-128`） |
| M7 | **blocked 如实记录、不造数字**：缺第二台 Linux 主机 / 64KiB 非法 MTU / darwin 真 utun / SLAB-RX / CACHE-OFF / L5-COORD-SNAPSHOT 等按 blocked 记录，永不编造或用 veth 外推；证据缺项 EVIDENCE-INCOMPLETE=FAIL；失败门保持 FAIL 如实记录 | `PROTOCOL.md:67-71,87-93`；`m2-perf-verdict-2026-12-18.md:8-11`；`m2-perf-audit-2026-12-18.md:98-103`；`brief.md:24` | 把 blocked 写成通过；省略缺字段；造/抄外部数字；把失败门隐藏或改状态；用 veth 推论物理 NIC | 协议 + 实验记录（verdict 明确保持 FAIL）；无自动 lint |
| M8 | **M2 强制显式 baseline**：M2 lane/final gate 证据必须显式 `--base-dir` 或 `--base-bin`（由 orchestrator 传）；省略则 `base=cand` 纯 A/A，stderr 警告并写 `env.txt base_mode=base=cand (A/A only)`，此种 run 只能当 A/A control，**不能当候选 vs baseline 门证据** | `PROTOCOL.md:95-113`；`perf-race.sh:216,251`；`m2-perf-p0-2026-12-18.md:12,22,27` | 省略 base 仍出 PASS/FAIL 门结论；删警告/env 标记；把 A/A run 当增量验收 | 脚本层（stderr + env.txt）；无持续 gate 测试 |
| M9 | **诊断项不进主门/快照/标记**：reverse legs(`*-rev`)、UDP 8920 变体(`*-j8920`) 只做诊断，保留在 evidence/summary/report，但 `is_diag_cell` 排除出所有 95%/lane gate；per-leg 必存 `nft list ruleset`、`ip rule/route table all`、`conntrack`、fwmark dump、labctl up-log、offload/overflow 快照；native/kernel 腿须匹配 fwmark `0x51820` 并记录，不得预置规则 | `PROTOCOL.md:60-71,114-127`；`scripts/lib/summarize.py:234-240`；`m2-perf-p0-2026-12-18.md:13-15,23-25` | 把诊断 cell 纳入 gate；不存 raw/snapshot；脚本改 woobeat config 注入 fwmark；预置规则 | summarize.py 合成样本（`m2-perf-p0:39`）；脚本 mock（`m2-perf-p0:36-38`） |
| M10 | **残留进程/环境清洁**：bench 后残留应作为本轮证据可疑标记（M2 审计要求逐 rep 校验；当前脚本仍只 WARN，是未落实的改进项）；容器/接口/进程在 leg 间重建并清理 | `m2-perf-audit-2026-12-18.md:96,100-103`；`PROTOCOL.md:33-35`；`perf-race.sh:301-303`（审计引用） | 忽略 leftovers_post=PRESENT；pkill 掩盖累积；不清容器/接口 | 当前仅脚本 WARN（【读码】/审计记录），无 fail 门 => M3 可补强 |

### 1.6 流程纪律

| # | 约束内容 | 强制点 | 哪些改法会违反 | 现有测试/证据覆盖 |
|---|---|---|---|---|
| F1 | **LayerFS orchestrator 建/合工作区，lane 只读/只写约定文件**：lane 不跑 layerfs/git/commit/push，由 orchestrator 创建/合并 worktree 与提交 | 任务约束（本 lane 指令）；仓内近期记录：`experiments/m2-ipv6-audit-2026-12-18.md:6`、`experiments/m2w4-wp3-2026-12-18.md:93`、`experiments/m2-perf-p0-2026-12-18.md:5`、`experiments/m2-perf-audit-2026-12-18.md:61`（"bench 由 orchestrator 串行统一跑"） | lane 自行跑 git/layerfs/commit；多个 lane 写同文件冲突；绕过 orchestrator 改 main | 流程约定，无自动测试；只能靠 review/审计 |
| F2 | **每波 PR、验收后合并、LayerFS 预算**：按波次提交 PR / 集成，lane 自验通过后由 orchestrator 合并；遵守 LayerFS 预算与并行 lane 限制（不跑 docker/全量 bench/长命令） | 任务约束（本 lane 指令）；仓内无独立文档锚点（最近的 m2 说明仅要求 lane 自验 `gofmt -l` 空、`go build`、`go vet`、`go test -count=1`、`-race` 一轮、linux/arm64 交叉编译、bench 由 orchestrator 串行：`m2-perf-audit-2026-12-18.md:61`） | 跳过每波 PR 直接改 main；验收前合并；并行跑 bench/长命令抢资源；lane 自跑测速 | 流程约定，无自动测试 |
| F3 | **不留 `.bak` / 备份文件**：改动直接完成并读回复核 | `brief.md:22`；`experiments/wave5-e2e-2026-12-16.md:220`；`experiments/wave5-userspace-b2-e2e-2026-12-16.md:85` | 用 `.bak`/`~` 备份后忘记删 | 本 lane 实测 `find . -name '*.bak' -o -name '*~'` 为空（仓内当前干净；但 root 有 7.2MB `wg.test` 构建残留，gitignored `*.test`，见 §2.6） |
| F4 | **commit 规范与不 push**：英文祈使风格（feat:/chore: 等），一个逻辑变更一个 commit，未获批准不 push | `brief.md:25`；`experiments/m2w4-wp3-2026-12-18.md:93`、`m2-perf-p0-2026-12-18.md:5` 等记录"未 commit" | lane 自行 commit/改提交历史/push | 流程约定，无自动测试 |
| F5 | **产品代码只读（research lane）/ secrets 不入库**：configs 真实 yaml/密钥 gitignored，第三方对照二进制不提交；研究 lane 只写 `experiments/m3-research-*.md`（及小证据目录） | 任务约束；`.gitignore:1-6`；`brief.md:21-23`；`README.md:128,152-159` | 研究 lane 改 `cmd/internal/configs/docs`；提交 configs/*.yaml、*.key、二进制；把密钥/明文 token 写进报告 | 本 lane 只写本报告，未改产品代码（实测）；无自动 lint |

## 2. 代码质量 / 债盘点（M3 清理用）

### 2.1 实测基线（本 lane 命令输出）

| 检查 | 命令 | 结果 |
|---|---|---|
| Go 行数 | `wc -l $(find cmd internal -name '*.go')` | 30,633 行（含测试；最大 15 文件见 §2.2） |
| vet | `go vet ./...` | 无输出（exit 0） |
| 格式 | `gofmt -l cmd internal` | 无输出（exit 0） |
| 单测/覆盖 | `go test -cover -count=1 -timeout 40s ./internal/... ./cmd/...` | 全 PASS：api 69.6%，config 81.0%，coord 86.8%，dns 81.0%，rules 89.8%，wg 74.7%，cmd/labctl 40.3%；合并语句覆盖 73.5% |
| 交叉编译 | `GOOS=linux GOARCH=arm64 go build ./...`；`GOOS=windows GOARCH=amd64 go build ./...`；`GOOS=darwin GOARCH=arm64 go build ./...` | 三者 exit 0 |
| 脚本语法 | `bash -n scripts/*.sh experiments/perf-race-2026-12-16/scripts/**/*.sh` | 全通过 |
| 备份残留 | `find . -name '*.bak' -o -name '*~'` | 空 |

> 重要口径：本机是 darwin/arm64，`go test ./...` **不运行**所有 `//go:build linux` 测试（bind/policy/tun_linux/server_update/policy_cleanup/policy_localnet 等）；Linux 行为只能交叉编译 + 依赖已有实验记录/容器 e2e。M3 重构 Linux 热路径时必须在 Linux 环境跑全量测试。

### 2.2 最大文件 Top 15（按行数，实测）

| # | 文件 | 行数 | 备注 | 建议 |
|---|---|---|---|---|
| 1 | `internal/config/yaml.go` | 1349 | 全部 YAML 解析/校验，单文件巨型 | 按 interface/peers/dns/rules/server/coord 拆文件或拆分 parser；保留字段错误路径格式 |
| 2 | `internal/wg/bind_linux.go` | 1223 | Linux UDP bind 热路径（batch/GSO/GRO/sticky/ClearSrc） | 拆为 socket/open、RX、TX、offload、endpoint 文件；先补 Linux CI 测试再拆 |
| 3 | `internal/coord/registry.go` | 1041 | 注册/分配/持久化/snapshot 全在一处 | 拆 persistence / allocation / snapshot 三个文件；保留锁与 loadState 校验 |
| 4 | `internal/coord/registry_test.go` | 1021 | 测试大而全 | 可按主题拆文件，避免合并冲突 |
| 5 | `internal/config/yaml_test.go` | 899 | 测试 | 同上 |
| 6 | `internal/coord/http_test.go` | 829 | 测试 | 同上 |
| 7 | `internal/wg/server_test.go` | 792 | server nft/relay/state 测试 | 同上 |
| 8 | `internal/config/types.go` | 660 | 类型/解析/校验混合 | 拆 server/coord/dns types 或 validator |
| 9 | `internal/dns/authoritative_test.go` | 637 | 测试 | — |
| 10 | `internal/wg/policy_nft.go` | 607 | nft 文本渲染（golden 契约） | 保留 golden；把 render helper 分组，避免改文本 |
| 11 | `cmd/labctl/direct.go` | 556 | 直连 candidate/tracker 状态机 | 拆 candidate 选择 vs tracker；补 selectDirectEndpoint 测试 |
| 12 | `internal/wg/policy_linux.go` | 546 | policy 安装/清理/cgroup/proc watcher | 拆 cgroup 与 policy 清理；注意 Linux-only 测试 |
| 13 | `internal/coord/http.go` | 539 | handler/TLS 生成 | 拆 TLS 文件与 handler；保持 API 契约 |
| 14 | `internal/dns/authoritative.go` | 534 | 权威 DNS 与转发混合 | 与 server.go 共享 UDP/TCP 骨架，可抽取公共 transport |
| 15 | `internal/dns/server.go` | 521 | split DNS 热路径 | 同上；保留顺序/observer 语义 |

### 2.3 最大非测试函数 Top 15（awk 实测，长度近似含空行/注释）

| # | 函数 | 位置 | 约行数 | 建议 |
|---|---|---|---|---|
| 1 | `cmdSrv` | `cmd/labctl/server.go:21` | 222 | 拆 run/config+registry 构建 / coord server 启动 / signal loop；抽公共 sudo/state helper |
| 2 | `renderNFTPolicy` | `internal/wg/policy_nft.go:206` | 173 | 按 chain 拆 helper；golden 文本必须逐字节不变 |
| 3 | `(*directTracker).Observe` | `cmd/labctl/direct.go:329` | 125 | 拆状态转移辅助函数并补边界测试；逻辑复杂、直连安全相关 |
| 4 | `BringUpServer` | `internal/wg/server_linux.go:29` | 121 | 抽 rollback builder（当前 5 处 `errors.Join(... restore ...)` 重复） |
| 5 | `parseYAMLRuleMatch` | `internal/config/yaml.go:1081` | 115 | 按字段拆 parse helper；保持错误路径 `rules[i].match.*` |
| 6 | `BringUp` | `internal/wg/tun_linux.go:82` | 114 | 抽 step/rollback helper |
| 7 | `ParseYAML` | `internal/config/yaml.go:176` | 113 | 拆 root walk 与 post-validate |
| 8 | `(*Registry).loadState` | `internal/coord/registry.go:141` | 108 | 拆 nodes/hashes/creds 校验 helper；不要放松校验 |
| 9 | `parseYAMLPeers` | `internal/config/yaml.go:797` | 94 | 抽 peer 字段 walker |
| 10 | `Compile` | `internal/rules/engine.go:161` | 92 | 规则编译核心，测试强（89.8%），低优先 |
| 11 | `(*linuxBind).Send` | `internal/wg/bind_linux.go:635` | 88 | 热路径；拆前必须有 perf/alloc 回归门 |
| 12 | `startLinuxPolicy` | `internal/wg/policy_linux.go:147` | 87 | 抽 step helper，保留失败回滚顺序 |
| 13 | `normalizeDNSSuffix` | `internal/config/types.go:335` | 86 | 直接拆校验规则/错误包装 |
| 14 | `BringUp` | `internal/wg/tun_darwin.go:50` | 78 | 与 linux BringUp 有重复的 local prefix 逻辑，可抽公共 |
| 15 | `(*Registry).Register` | `internal/coord/registry.go:432` | 78 | 注册事务较复杂；拆校验/分配/持久化；保持原子写入顺序 |

### 2.4 明显重复/相似代码

| 位置 A | 位置 B | 重复点 | 建议 |
|---|---|---|---|
| `internal/wg/state.go:40-50`（SaveState） | `internal/wg/state.go:72-82`（saveStateTo） | 完全相同的 MarshalIndent+WriteFile(0600)，只是路径参数 | SaveState 改调 `saveStateTo(StatePath,s)`；同样 LoadState(`:53-63`) 改调 `loadStateFrom(StatePath)`；RemoveState(`:66-71`) 与 RemoveServerState(`:230-235`) 同构 |
| `internal/wg/tun_linux.go:197-228` | `internal/wg/tun_darwin.go:292-314` | `prefixWithinAny`、`excludeLocalPrefixes`、`localPrefixes` 逻辑重复（darwin 版在循环内 `local.Masked()`，linux 期望已 masked，语义有微小差异） | 抽到无 build tag 的公共文件并统一 masked 归一化；两边都用同一实现 + 同一表驱动测试 |
| `internal/wg/server_linux.go:62-130`（BringUpServer） | `internal/wg/state.go:125-157`（cleanupServerLeftovers） / `server_linux.go:305-330`（closeLinux） | forwarding 记录/恢复与回滚序列多处手写重复（5 处 `errors.Join(err, restoreIPForward(record), kc.Close())`） | 抽 `rollbackSteps`/`restoreForwarding` helper，避免漏一项；保持顺序与错误合并 |
| `internal/wg/state.go:130-135,187-192` | `internal/wg/policy_linux.go:456-461`、`internal/wg/tun_linux.go:404-409` | 相同的 `keep := func(err error){ if err != nil && firstErr == nil { firstErr = err } }` 重复 4+ 处 | 抽小 helper（如 `keepFirst`）或接受统一 errors.Join；减少清理逻辑分叉 |
| `internal/wg/state.go:159-174`（isAlreadyGoneErr） | `internal/wg/state.go:216-227`（isMissingNFTTable） | 两套字符串匹配子集重叠（no such file/directory、no such process、does not exist） | 合并成一个 matcher 并保留 nft 特有关键字 `no such table`；补表驱动测试 |
| `internal/coord/registry.go:557-594`（normalizeEndpoints） | `cmd/labctl/coordinator.go:33-49`（normalizeEndpointStrings） | 两套「trim/去重/排序」endpoint 规范化，前者严校验，后者只规范化已解析候选；容易被误改造成不一致 | 在 `internal/coord` 导出/复用同一规范；cmd 层只做字符串包装，避免未来校验漂移 |
| `internal/dns/server.go:256-378` | `internal/dns/authoritative.go:227-340` | UDP/TCP serve/worker/queue 骨架相似（各自维护 udpJobs/worker/stopCh） | 若 M3 动 DNS，抽公共 UDP/TCP server runner；否则保持现状避免热路径风险 |
| `cmd/labctl/up.go:36-40,130-135`、`server.go:42-46,124-132`、`down.go:46-50` | — | 非 root 提示/exit 77 与 state Save/Remove 样板重复 | 抽 `needsRoot`/`saveStateAndPrint` helper；统一输出保留脚本匹配格式 |
| `internal/config/yaml.go` 内多处 scalar 读取 | 如 :365-393、:438-462、:680-714 | `yamlStr + TrimSpace + 错误` 重复十余次 | 加 `yamlTrimStr(val,path)` helper；保持 `fieldErr(path,line,...)` 格式 |

### 2.5 错误风格不一致

- **cmd 层直接 `fmt.Fprintf(os.Stderr, ...)` + 返回 exit code**（如 `cmd/labctl/server.go:34-46,130-176`、`cmd/labctl/up.go:32-136`），没有统一 error 类型/日志接口；库层返回 `error` / sentinel（`internal/wg/server.go:19`、`internal/coord/types.go:11-17`）。影响：同类失败消息前缀不统一（`labctl: srv: ...` vs `labctl: ...`），难以在 CLI 层做契约测试。
  - 建议：【意见】抽 `cmd/labctl` 输出 helper（`errf`/`warnf`）并统一错误前缀；保留现有契约行的铁丝格式。
- **错误合并模式不一致**：`errors.Join`（`internal/wg/server_linux.go:87,90,102,110,123`；`internal/wg/server.go:85`；`internal/wg/routes_ip.go:78`）与 `firstErr/keep` 手写（state.go、policy_linux.go、tun_linux.go 多处）混用；有的清理失败只打印不返回（`policy_linux.go:532-540` 注释 best effort）。
  - 建议：【意见】明确「cleanup 是否返回错误」的约定并统一 helper；保留已文档化的 best-effort 点。
- **错误包装粒度不一**：部分 `%w` 双重嵌套（`internal/config/yaml.go:559`），部分直接 `fmt.Errorf` 不 wrap sentinel（`internal/coord/registry.go:78-104`）；测试依赖字符串插件（`coord_config_test.go:263` 等）容易脆。
  - 建议：【意见】错误 sentinel + `%w` 规范交给 R1 lint/约定；不要改现有面向用户文案（脚本/测试可能匹配）。

### 2.6 TODO/FIXME / 注释代码 / 死代码

- **TODO/FIXME/XXX/HACK**：`rg -n 'TODO|FIXME|XXX|HACK' cmd internal docs configs` 无产品代码命中（仅测试里 "workaround"、注释里的 "temporary" 等普通词）。【实测】
- **被注释掉的代码**：未发现成块裸代码；仅注释说明（抽取规则误命中少量英文注释）。【实测】
- **死代码（读码 + 全仓标识符计数，实测）**：
  - `internal/wg/server_linux.go:199` `serverAllowedSources` — 全仓仅定义，无调用；建议删（与 `dns.SourcesFromPeers` 重复）。
  - `internal/dns/authoritative.go:370` `(*AuthoritativeServer).servFail` — 无调用（只有 `servFailInto` 在用）；建议删。
  - `internal/dns/server.go:480` `(*Server).localZoneReply` — 无调用（只有 `localZoneReplyInto` 在用）；建议删。
  - `internal/wg/bind_linux.go:506` `(*linuxBind).receiveIP` — 无调用（调用方走 `receiveIPWithOverflow`）；建议删或接入统一路径。
  - **`CacheHits` 不是死代码**：`internal/dns/server.go:55,233` 仍导出 Stats，`internal/dns/cache_test.go:108-420` 多处断言，`docs/rules.md:82` 仍记录；保留。
  - 根目录 `wg.test`（7,216,466 bytes）是构建产物残留（`.gitignore` `*.test` 已忽略），非 `.bak`；建议清理工作区（本 lane 按只读不改）。
  - 其余 0% 覆盖函数（见 §2.9）多为入口/IO 包装，不是死代码。

### 2.7 docs 与代码漂移点（按影响排序）

| # | 文档/示例 | 代码事实 | 影响/建议 |
|---|---|---|---|
| D1 | `docs/coord.md:58-64`：公网 IP 禁止，loopback 仅调试 | `internal/config/yaml.go:625-631` 只检查 `addr.IsUnspecified()`；不拦公网/loopback；无测试 | 安全约束未真实施。M3 前决定：在 validateServerCoord 加 `IsPrivate/IsLoopback` 分类（loopback 允许但可 warn/逐出）或降级文档；加测试 |
| D2 | `configs/server.yaml.example:49-56`、`docs/coord.md:90-97,114-118` 把 `public-endpoint`/`pool` 写在 `server.coord` 下 | `internal/config/yaml.go:436-487` 只认 listen/bootstrap/state/admin/expose/direct/relay；`server.public-endpoint`/`server.pool` 在 `yaml.go:703-714` | 用户按示例取消注释会 unknown key；修示例和 docs；加「取消注释示例可解析」测试 |
| D3 | `docs/coord.md:72-73` 写 `cert-sha256` 是「SHA-256 of the DER certificate」；`configs/coordinator.yaml.example:21-22` 同 | 实际是 **SubjectPublicKeyInfo DER** SHA-256：`internal/coord/http.go:368-377,448-477`、`internal/coord/client.go:77-88`（测试 `TestEnsureTLSFilesGenerateReuseAndFingerprint`） | 外部按文档算整证书指纹会 pin 失败；修文档为 SPKI |
| D4 | `README.md:83-88` 称 Linux `labctl down` leftovers 未实现、会跑 macOS route delete | Linux 已有 `CleanupLeftovers`（`internal/wg/tun_linux.go:425-448`）与 `cleanupClientLeftovers`/`cleanupServerLeftovers`（`state.go:125-214`），并有 `experiments/wave5-down-audit-2026-12-16.md` | 文档过时；更新 README Linux 段 |
| D5 | `README.md:39` CLI 只列 `up/down/serve` | `cmd/labctl/main.go:9-15,34-45` 还有 `srv`/`status` | 更新 README layout/usage |
| D6 | `docs/server.md:10,35` state 只记 `ip_forward`，teardown 只提 ip_forward；说 IPv6 egress out of scope（true）但未提 tunnel IPv6 forwarding | `state.go:33` `IPv6ForwardOrig`；`server_linux.go:83-107` 记录/还原 `/proc/sys/net/ipv6/conf/all/forwarding`；测试 `TestServerStateIncludesIPv6ForwardOrig` | 更新 server docs 状态/还原清单，避免运维误以为 IPv6 forwarding 不还原 |
| D7 | `docs/coord.md:116` 说 `coord.pool` 是 IPv4 CIDR | `registry.go:71-75` 支持单族 IPv4 或 IPv6；`registry_test.go:462-518` 有 IPv6 pool 测试 | 更新文档为「单族 IPv4/IPv6」 |
| D8 | `docs/rules.md:41` 说 domain 规则每个只有 IPv4 timeout set | `policy_nft.go:217-227` 同时生成 v4+v6 set；`policy_ipv6_test.go:57-120` 覆盖 | 更新 docs（IPv6 twin set） |
| D9 | `internal/config/yaml.go:235` unknown root key 提示 valid 列表是 `interface, peers, dns, rules, coordinator` | ParseYAML 还接受 `mode` 与 `server`（`yaml.go:204-215`） | 错误提示误导用户；补上 `mode, server` |
| D10 | `docs/coord.md:105,109,112,148,151,153` 与 `README.md:144-150` 要求 token/cache/state 文件 mode 0600 | 代码写 node token/cache/coord state 时强制 0600（`client.go:164`、`registry.go:310`），但**读取 bootstrap/admin token 文件不校验权限**（`cmd/labctl/coordinator.go:120-134`、`client.go:372-380`） | 要么加 `stat.Mode().Perm()&0o077 == 0` 检查并测试，要么文档改「推荐」；安全约束需明确 |
| D11 | `configs/server.yaml.example:45` 注释与 `docs/server.md` 基本一致但示例本身未测 coord 块 | `TestServerSampleParsesAsServer` 只解析注释状态，不覆盖 coord 块 | 加 fixture 测试；和 D1/D2 一起修 |

### 2.8 平台 stub 缺口

- **windows build-only**：`tun_other.go:24-25` 与 `server_other.go:14-19` 返回明确 unsupported；但 `policy_darwin.go` 仅 darwin、`policy_linux.go` 仅 linux，Windows 无 policy stub（当前经 `tun_other` BringUp 即失败，不会走到 policy，所以 build 通过）。【读码】如果未来在 windows 加新入口引用 policy，需要补 `policy_other.go` 或共享 stub。
- **darwin 仅 fake-runner**：`tun_darwin.go` 依赖 ifconfig/route 命令与 userspace TUN；真 utun 验证标 blocked（`experiments/m2w5l3-darwin-2026-12-18.md:7,92`）；darwin 测试只断言 argv/recorder。
- **Linux-only 测试不在 darwin 运行**：4 个 bind_linux 测试、policy_linux/ipv6/localnet/cleanup、tun_linux、server_update_linux、policy_cleanup_linux 等文件全带 `//go:build linux`；本机 `go test ./...` 实际跳过它们（覆盖：`go tool cover -func` 未计 Linux 执行）。M3 必须在 Linux CI/容器跑这些测试，不能只看本机 PASS。
- **`routes_ip.go` 故意无 tag**（`routes_ip.go:1-7`）：让 darwin 主机能跑 argv recorder；改动时不要给它加 linux tag。
- **`process_windows.go`** 无测试；`processUnix` 与 `process_windows` 行为差异（Windows terminate=Kill，无 SIGTERM）需要保持注释契约。

### 2.9 测试薄弱/无测试的关键函数（覆盖 0% 或薄弱，实测）

| 函数/区域 | 位置 | 覆盖/现状 | 风险/建议 |
|---|---|---|---|
| `cmdUp` | `cmd/labctl/up.go:19` | 0% | 核心入口：coordinator 注册/缓存快照/直连 wiring/信号 teardown 全靠手动/e2e；建议抽纯函数（如 `applyStartupSnapshot`）并补单测 |
| `cmdSrv` | `cmd/labctl/server.go:21` | 0%（srv 包内只有缺参/非 root 测试走部分路径？coverprofile 显示 0） | 同上；至少把 coordinator 构建/snapshot 导入抽 helper 测试 |
| `cmdServe` / `cmdStatus` | `cmd/labctl/serve.go:17`、`status.go:28` | 0% | serve 简单；status 的 `formatStatus` 有测试（`status_test.go`），但入口/IO 未测 |
| `reportObservedEndpoints` | `cmd/labctl/server.go:244` | 0% | srv 观测回告回路核心；建议用 fake `ServerTunnel` 接口测试（或拆纯函数） |
| `coordListenIP` | `cmd/labctl/server.go:272` | 0% | 与 D1 一起补边界测试 |
| `selectDirectEndpoint` / `mergePeerLists` / `localInterfaceAddrs` / `lastDesired` | `cmd/labctl/direct.go:160,245,29,547` | 0% | 直连选路安全相关；补表驱动测试（尤其同子网/forever fallback/IPv6） |
| `parseSchemeEndpoint` / `yamlLocalRecords` | `internal/config/types.go:163`、`yaml.go:960` | config 包内 0%（跨包 dns 测试覆盖但不算入 config 覆盖） | 在 config 包补 scheme/local-records 单测，锁定报错文案 |
| `api.ParseAddr` / `NewServer` | `internal/api/server.go:21,40` | 0% | 低危；补 `serve -addr` 非法输入测试 |
| `server_linux.go` BringUp/closeLinux、`policy_linux.go` | Linux-tagged | 本机不运行；Linux 单测主要 recorder，真实 sysctl/nft 仅 e2e scripts | M3 前加 Linux CI；e2e 脚本不易 refactor，优先 Go recorder 覆盖顺序与失败回滚 |
| `internal/wg/carrier_userspace.go` | 本机 cover 显示多函数 0%（部分因测试在 Linux 或未驱动） | 15%–0% 区域 | 检查是否可由 fake bind/TUN 覆盖；与 dav test |
| token 文件权限校验 | `cmd/labctl/coordinator.go:120-134`、`internal/coord/client.go:372-380` | 无 | 文档 0600 未强制；补测试或文档改口径 |

### 2.10 已知 flaky / 既有失败（实测记录）

| 测试/现象 | 证据 | 状态/建议 |
|---|---|---|
| `TestCleanupAppCgroupLeftovers`（`internal/wg/policy_cleanup_linux_test.go:73`）在 Linux 容器失败 | `experiments/m2-perf-verdict-2026-12-18.md:10`：「在 main 与本分支上同样失败（linux 容器内，cgroup 残留判定），非本轮引入」 | 既有失败；M3 清理优先级高（cgroup fixture 在真实 cgroupfs vs tempfs 行为差异，测试注释 `:100-105` 已暗示） |
| `TestReceiveIPBatchAllocs` race 模式下假失败（>3 allocs） | `experiments/m2-perf-l2-2026-12-18.md:60`：race runtime 计数干扰，在 /tmp 回退改动后同样复现 | 测试在 `-race` 下应 skip 或放宽；否则 `-race` 门不稳定 |
| `TestAuthoritativeUpdateConcurrentQueries` 偶发 `bind: address already in use` | `experiments/m2w5l4-dns-2026-12-18.md:85`：UDP 选到临时端口后 TCP 同端口被占的既有竞态；重跑 PASS | `internal/dns/authoritative.go:131-146` UDP then TCP same port 的固有竞态；建议先 TCP:0 拿端口再 UDP bind 同端口（或重试）并保持测试断言 |
| 容器/其他 lane 干扰 | `experiments/m2-perf-verdict-2026-12-18.md:9`：loadavg ~6.5，其他 lane 并行；perf-race 容器中途消失两次 | 测速串行/flock 已要求；M3 bench 前确认独占机器与容器命名 |

### 2.11 其他代码债/卫生

- `internal/wg/server.go:389-425` `serverNftSignature` 用字符串拼接整个输入（含 addrs/relay）做变更检测，逻辑简单但与 nft 渲染规则可能分叉；加测试固定「影响渲染的因素都在签名里」（已有 `TestServerNftSignatureTracksResolvedRelay`，建议补 peer 增删/地址变化/relay fail-closed 场景）。
- `internal/wg/policy_nft.go:528-532` 注释自承已知 gap：mixed domain+CIDR 规则若 CIDR 仅覆盖单族，另一族 domain-only 表达式会漏掉 CIDR 约束；M3 IPv6 清理时需决定是否修（会改 golden）。
- `cmd/labctl/coordinator.go:120-135` 与 `server.go:157-165` 共用 `loadBootstrapTokenHashes` 读 admin tokens；文件读失败时 admin 端点仅 stderr 警告后 disabled（`server.go:158-164`），符合 docs「未配置 404」但和 "文件存在但读失败" 的故障可观测性弱。
- `scripts/server-*.sh` 6 个大型 e2e 脚本（974–1248 行）与 `experiments/perf-race-2026-12-16/scripts/**` 未纳入 `go test`；本 lane 只做 `bash -n`。重构 Go 输出契约/表名/DNS 行为时容易破坏脚本（脚本是行为回归的最后防线）。
- `experiments/` 下存在多份历史研究报告（m2-* 等）互相引用旧行号；M3 改代码后行号漂移属正常，但 docs 应在 M3 尾同步一次。

## 3. 重构风险图（热路径 × 测试笼罩 × 平台依赖）

| 区域/文件 | 是否热路径 | 测试笼罩（实测/读码） | 平台/build tag 依赖 | 风险等级 | 备注/建议 |
|---|---|---|---|---|---|
| `internal/wg/bind_linux.go` + `bind_linux_*_test.go` | **是**（UDP RX/TX、GSO/GRO、batch、alloc） | 测试强但**Linux-only**（`bind_linux_hotpath/rx/tx/test.go`）；本机 darwin 不运行，只编译 | `//go:build linux`；syscall/netlink/kernel 版本相关 | **高** | 拆文件/改分配路径/改 syscall 前必须 Linux 容器 `go test -race` + perf gate；保留 alloc 测试与 overflow/offload 语义 |
| `internal/wg/tun_linux.go` / `tun_coalesce*.go` / `routes_ip.go` | **是**（TUN 读写/coalesce） | `tun_coalesce_test.go` 在 darwin 可跑（`unix` tag）；`tun_linux_test.go` Linux-only；`routes_ip_test.go` 无 tag 可在 darwin 跑 | linux vs unix/darwin；TUN fd 权限 | **高** | `routes_ip.go` 故意无 tag；Linux TUN 真行为靠 e2e；改 coalesce 需跑 `TestCoalescingTUN*` + Linux perf |
| `internal/wg/policy_nft.go` | 中（调优/规则变更时渲染，非每包） | **强**：golden (`policy_nft_golden_test.go`, `policy_nft_golden_const_test.go`) + IPv6/DNS redirect 测试 | 文本平台无关；nft 语法依赖 Linux 内核/e2e | 中 | 任何文本改动都会破坏 golden（这是保护）；改 golden 必须逐行审核 + 更新常量化测试；不要手改 golden 常量绕过 |
| `internal/wg/policy_linux.go` / `state.go` / `server_linux.go` | 中（bring-up/teardown/规则安装，热路径旁路） | state/cleanup 纯函数测试多；Linux recorder 测试多但本机不跑；真实 sysctl/nft 仅容器 e2e | linux-only；root/proc/nft/netlink | **高** | 状态还原/清理出错会污染宿主机（安全/运维风险）；改动必须维持 exact-match 与幂等；补 Linux 测试与顺序断言 |
| `internal/dns/server.go` / `cache.go` / `transport.go` | **是**（每个 DNS 查询） | **较强**：81.0%；split/no-cross-leak/observer-before-reply/cache/DoT/DoH 测试全；已知端口竞态 flaky | 无平台 tag（sockopt 有 linux/other）；UDP/TCP 行为 | 中 | 保持「local→cache→forward→observer→reply」顺序；改锁/缓存/缓冲池需 `-race`；修 flaky 再入 M3 |
| `internal/dns/authoritative.go` | **是**（server DNS） | 较强：NXDOMAIN no leak/allowlist/update concurrent/IPv6；`TestAuthoritativeUpdateConcurrentQueries` flaky | Linux server 运行时；纯 DNS 代码可跨平台测 | 中 | 不要把 zone 判断移到 forward 后；修 UDP/TCP 同端口绑定竞态 |
| `internal/coord/registry.go` / `http.go` / `client.go` | 中（10s poll/注册/管理面） | **强**：86.8%；auth/ETag/304/pin/allocate/persist/到期门控/Admin 全覆盖；缺 public listen 校验与文件 mode 测试 | 无平台 tag；TLS/文件系统 | 中 | 改动容易破坏协议兼容/投票语义；先加 D1/D10 guardrail；保留 JSON omitempty 与 version 规则 |
| `internal/config/yaml.go` / `types.go` / `load.go` | 否（启动解析） | **强**：81.0%；严格错误、默认值、别名、!command、server/coord 测试多；示例 coord 块有漂移 | 无平台 tag | 中（体量大、易漏） | 大重构收益有但风险在错误文案/默认值；拆文件前先加 schema golden/示例 parse 测试 |
| `internal/rules/engine.go` / `rules.go` | **是**（规则匹配/编译，启动 + DNS observer） | **最强**：89.8%；first-match/AND-OR/longest-prefix/IPv6/domain/app 测试 | 无平台 tag | 中低 | 语义约束（规则顺序/回退）必须保持；改动补 engine 表驱动 |
| `cmd/labctl/up.go` / `server.go` / `direct.go` / `status.go` | 中（编排，非每包） | **弱**：包覆盖 40.3%；cmdUp/cmdSrv/cmdServe/cmdStatus 入口 0%，direct 选路辅助 0%；direct tracker Observe 复杂有测试 | 平台进程函数 unix/windows；root 检查 | **高** | 重构编排逻辑时最易回归（coordinator/caching/direct wiring/契约输出）；先抽纯 helper + 表测试；保留 stdout 契约 |
| `internal/api/server.go` / `cmd/labctl/serve.go` | 否 | 69.6%，healthz/404 有测试；ParseAddr/NewServer 未测 | 无 | 低 | 低优先 |
| `scripts/perf-race-2026-12-16/scripts/**` + `PROTOCOL.md` | 测量/门禁（非数据面） | bash -n 通过；summarize.py 有合成样本验证记录（m2-perf-p0）但无持续 CI；脚本大 | bash/python/flock/cgroup/docker | **高**（改门禁/证据会失去可信度） | 尽量不动门禁逻辑；若动，先为 summarize.py 加 pytest/合成 fixture 回归；保持 exit codes 9/4/2 与证据根 |
| `experiments/perf-race-2026-12-16/*` 历史证据 | 否 | 不可变证据 | — | 低（只读） | 永不覆盖 M1/M2 证据目录；新证据新 run-id |

**风险总排序（意见）**：
1) `bind_linux.go` + Linux-only 测试盲区（本机不可验）
2) `cmd/labctl` 编排 0% 覆盖 + coordinator/direct 安全开关
3) sysctl/nft 清理与还原（`policy_linux.go`/`state.go`/`server_linux.go`）
4) 门禁 harness（改错数字信任崩塌）
5) DNS split 热路径与并发（虽然测试强，但一处顺序改错就是泄漏/首包竞态）

## 4. 「Must not break」checklist（按优先级）与自动 guardrail 建议

### 4.1 Checklist（P0 必须先钉死；P1 随后；P2 清理）

#### P0 — 安全/隐私/宿主状态/门禁（破了就事故）

- [ ] **P0-1** 默认 hub-spoke 隔离 drop 规则存在且语义等价（S1）；relay 默认空、只白名单双向 accept 且在 drop 前（S2）；直连四开关默认 false、任一关不建 direct peer（S3）。
- [ ] **P0-2** `server.coord.listen` 网络绑定约束：至少拒绝 unspecified；明确 public/loopback 策略并让代码与 docs 一致（D1/S4）。
- [ ] **P0-3** bootstrap token 一次性且 state 只存 sha256 哈希，node/admin token 同样只存哈希；Bearer 角色隔离；Admin 未配置返回 404（S5/S7）。
- [ ] **P0-4** HTTPS 仅接受 64-hex pin，且只按 **SPKI** SHA-256 校验；http 仅 loopback；文档改为 SPKI（S6/D3）。
- [ ] **P0-5** `ip_forward` / IPv6 forwarding / `route_localnet` 只记录自己改动的原值并在 teardown/down 精确还原；失败不阻塞其余清理但必须报告（Y1/Y2/Y3）。
- [ ] **P0-6** `labctl down`/cleanup 只删 owned 产物（表名、pref+完整规则、表号 51820、接口名、cgroup 前缀），幂等、foreign 不碰（Y4/Y11）。
- [ ] **P0-7** nft 表名 `woobeat`/`woobeat_srv`、relay comment `woobeat-relay:<proto>:<a->b>`、client nft golden 文本不变（Y6/S12）。
- [ ] **P0-8** 权威 DNS zone 内 NXDOMAIN 不转发上游；split DNS 不交叉泄漏；observer 在 reply 前同步执行；listen IPv6 方括号正确（Y7/Y8/Y9）。
- [ ] **P0-9** 测量门禁阈值/口径不得改：同轮 ≥95%、A/A floor = max(|AA|,1%)、INCONCLUSIVE≠PASS、blocked 不造数、flock exit 9、证据落固定根、**M2 必须显式 --base-dir/--base-bin**（M1-M9）。
- [ ] **P0-10** 不跑并行 bench / 不覆盖历史证据 / 不把失败门改成 PASS（M1/M2/M7/M8）。

#### P1 — 协议/CLI/平台兼容与重构前门禁

- [ ] **P1-1** config schema 字段/默认值/严格报错/YAML-only/!command 白名单不变（P1/P2）。
- [ ] **P1-2** coordinator wire API 路径/method/状态码/JSON 字段/ETag/304/omitempty 兼容（P3/P4/P7）。
- [ ] **P1-3** state 两条路径、JSON 字段（含指针 0 语义）、0600、client/server 分离不变（P5/Y5）。
- [ ] **P1-4** `labctl` 子命令、exit 77/2/1/0、stdout 契约行不变（P6）。
- [ ] **P1-5** Linux-only server、darwin 明确失败/仅 userspace、windows build-only、build tag 成对与三平台 build 通过（L1-L4）。
- [ ] **P1-6** 修复/记录 docs 漂移 D1-D11，特别是 server.yaml.example coord 示例块可解析（D2/D11）。
- [ ] **P1-7** 修复已知 flaky（`TestCleanupAppCgroupLeftovers` Linux、`TestAuthoritativeUpdateConcurrentQueries` 端口竞态、`TestReceiveIPBatchAllocs` race 计数），并让 Linux-tagged 测试在 Linux CI 跑（§2.10/§2.8）。
- [ ] **P1-8** 不删`CacheHits`（非死代码）；删真正死代码（`serverAllowedSources`、`servFail`、`localZoneReply`、`receiveIP`）时保持 API/测试不变。

#### P2 — 清理/卫生/流程

- [ ] **P2-1** 无 `.bak`/临时备份；清理根目录 `wg.test` 等构建残留（gitignored 但仍占工作区）。
- [ ] **P2-2** 拆大文件/重复代码（§2.2-2.4）时保持行为与错误文案；先补薄弱测试（§2.9）。
- [ ] **P2-3** 研究 lane 不跑 layerfs/git/commit、不跑 docker/长 bench；每波由 orchestrator 建/合工作区，验收后合并，遵守 LayerFS 预算（F1/F2/F4/F5）。
- [ ] **P2-4** 外部/历史证据引用行号漂移接受；但报告的每个结论继续附 file:line/命令输出，区分实测/读码/意见。

### 4.2 应加自动 guardrail（配合 R1 lint 方案）

| # | Guardrail | 形式 | 覆盖约束 | 建议（与 R1 lint 对接） |
|---|---|---|---|---|
| G1 | **约束单测补洞**：`TestServerCoordListenBinding` 表驱动 public/loopback/ULA/RFC1918/unspecified/hostname；明确期望并修 yaml.go 或 docs | Go test | S4/D1 | 新增 `internal/config/coord_config_test.go` case；决定 public 拒绝则同时 `IsPrivate` 判断 |
| G2 | **示例解析测试**：解析取消注释的 server.yaml.example coord 块 + coordinator.yaml.example | Go test | D2/D11/P8 | `TestServerSampleCoordBlockParses`（先修示例/or code） |
| G3 | **安全常量 golden**：显式断言表名/state 路径/exit 77/表号 51820/marks/comment 前缀 | Go test（常量级） | S12/Y5/Y6/P6 | 放 `internal/wg/state_test.go` / `cmd/labctl` / 新 `constraints_test.go`；改常量必须先改测试评审 |
| G4 | **CLI 契约测试**：`run()` 表驱动 exit codes（0/2/77/1）、usage 列全子命令（up/down/srv/serve/status）、stdout 契约行正则；非 root 77 可在 CI 非 root 跑 | Go test | P6/L2 | 用 `cmd/labctl` package 内测试直接调 `run()`（`main.go:29`），避免起进程/root |
| G5 | **API/JSON 契约 golden**：snapshot/RegisterResponse/HTTP error body 固定 JSON 键集合 + omitempty；304 不 bump version；旧 state fixture 可加载 | Go test | P3/P4/P5 | 已有多数；补 snapshot golden + old-state fixture 到 `internal/coord` |
| G6 | **三平台 build + build-tag 成对 lint**：CI 跑 `GOOS=linux/darwin/windows go build ./...`，`GOOS=linux go test -c ./...`（至少编译 Linux 测试）；扫 `//go:build` 文件确保平台互斥对存在 | 脚本/lint | L1-L4 | R1 lint 可加一条 `make cross-build` 或 `scripts/check-build-tags.sh`；在 M3 重构前先绿 |
| G7 | **Linux 测试运行门**：M3 改动 `internal/wg/*linux*` 或 `policy_*` 必须 Linux 容器跑 `go test -count=1 ./internal/wg/...` + `-race`（skip 已知 flaky 或先修） | CI/流程脚本 | 平台/热路径 | `m2-perf-audit:61` 已要求每 lane 自验 + 交叉编译；把它升级为自动 CI job |
| G8 | **测量门禁 lint/pytest**：禁止新增 bench 入口（只认 `perf-race.sh`）；`summarize.py` 合成 fixtures 断言 95%/1%/INCONCLUSIVE/REF-473 不是门/diag cell 排除；锁 exit 9；evidence root 拒绝 /tmp；PROTOCOL 关键常量文本校验 | Python/脚本 + lint | M1-M9 | 给 `summarize.py` 加 `python3 -m unittest` 或 pytest fixture；R1 lint 可 grep 新增 `iperf3` 调用/新 bench 脚本 |
| G9 | **文档漂移检查（轻量）**：R1 lint 可 grep 禁用旧说法：`DER certificate`（coord fingerprint）、`coord.public-endpoint`/`coord.pool` 嵌套、`not implemented yet` 后的 Linux down 段、`IPv4 timeout set`；或采用生成式 docs test | lint/regex | D1-D11 | 不要过度自动改文档；lint 只报警，人工改 |
| G10 | **代码卫生 lint**：`go vet ./...` + `gofmt -l` + staticcheck（若可用）`U1000` 未用函数；禁止 `.bak`/`*~` 文件；禁止 `TODO/FIXME` 进 `internal/**` 生产代码（或 allowlist）；禁止提交 `configs/*.yaml` 真配置/密钥（gitignore 复核） | lint/CI | F3/P2.6 | 与 R1 lint 方案合并；`wg.test` 类 `*.test` 不入库（gitignore 已有）但也应清理工作区 |
| G11 | **权限契约**：若决定强制 token/admin 文件 0600，则加 `os.Stat().Mode().Perm()&0o077==0` 检查 + 单测（世界可读时拒绝）；state/token/cache 写入 0600 断言（部分已有） | Go test | S5/D10/Y5 | 先与产品决策对齐；不加检查则 docs 改「推荐」 |
| G12 | **死代码/flaky 守护**：修复 3 个已知 flaky 后把 `go test -race ./internal/...` 加入 CI；对 `TestReceiveIPBatchAllocs` 在 race 下显式 skip 或改衡量方式；删除/接入 4 个死函数（§2.6） | CI/test | §2.6/§2.10 | 先修 flaky 再加门，避免 CI 常红 |

## 5. 引用文件与命令清单（复核入口）

- 约束/协议文档：`README.md`、`brief.md`、`docs/coord.md`、`docs/server.md`、`docs/rules.md`、`docs/control-api.md`、`configs/*.example`、`experiments/perf-race-2026-12-16/PROTOCOL.md`
- 关键代码：`cmd/labctl/main.go,up.go,server.go,down.go,status.go,serve.go,direct.go,coordinator.go`；`internal/config/yaml.go,types.go,load.go`；`internal/coord/registry.go,http.go,client.go,types.go`；`internal/wg/server.go,server_linux.go,server_other.go,state.go,policy_nft.go,policy_linux.go,policy_darwin.go,tun_linux.go,tun_darwin.go,tun_other.go,bind_linux.go,bind_default.go,device.go,routes.go,routes_ip.go`；`internal/dns/server.go,authoritative.go,transport.go,cache.go,wire.go`；`internal/rules/engine.go,rules.go`；`internal/api/server.go`
- 历史证据：`experiments/m2-perf-verdict-2026-12-18.md`、`experiments/m2-perf-audit-2026-12-18.md`、`experiments/m2-perf-l2-2026-12-18.md`、`experiments/m2-perf-p0-2026-12-18.md`、`experiments/m2w5l3-darwin-2026-12-18.md`、`experiments/m2w5l4-dns-2026-12-18.md`、`experiments/wave5-down-audit-2026-12-16.md`、`experiments/m2-hubrelay-design-2026-12-18.md`、`experiments/m2-ipv6-audit-2026-12-18.md`
- 本 lane 实测命令：`go vet ./...`；`go test -cover -count=1 -timeout 40s ./internal/... ./cmd/...`；`go test -coverprofile=/tmp/m3cover.out ...` + `go tool cover -func`；`GOOS=linux/windows/darwin go build ./...`；`gofmt -l cmd internal`；`bash -n scripts/*.sh experiments/perf-race-2026-12-16/scripts/**/*.sh`；`find . -name '*.bak' -o -name '*~'`
