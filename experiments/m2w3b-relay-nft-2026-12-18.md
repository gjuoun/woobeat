# M2-W3 lane B：relay nft 渲染与热更新签名（2026-12-18）

范围：仅修改 `internal/wg/server.go`、`internal/wg/server_test.go`、`internal/wg/server_update_linux_test.go`；未触碰 `internal/config`、`internal/coord`、`cmd/labctl`、`internal/wg/server_linux.go`。

## 实现摘要

- `serverNftScriptForPeers` 在 `chain forward` 最前面、isolation drop 之前输出 relay accept 规则。规则顺序：族（`ip` 后 `ip6`）→ 规范化 pair 字典序 → 每对 `A->B` 后 `B->A`。
- 配置来源：`conf.Server.Coord.RelayPairs`，nil-safe；未配置 coord、空列表、或没有任何可解析 pair 时不输出任何 relay 行，脚本与改动前逐字一致（已用逐字 golden 断言）。
- 名字解析：按 `peer.Name` 解析到当前活跃 peer；未知名字或同名多 peer 时整对跳过（不报错、不改变 drop 逻辑），保持隔离。每个 peer 的多前缀按源集合×目的集合用现有 `nftAddrSet` 渲染。
- isolation drop 生成逻辑 `writeServerIsolationDrops` 与行格式一字未改。
- `serverNftSignature` 保留原有 egress + 每个 peer 的 v4/v6 地址成分，并追加解析后的 canonical relay 规则集合（族、from/to 名字、源地址集合、目的地址集合）。无 relay 配置时签名与旧逻辑一致；relay 配置不变但解析结果（节点注册/删除/改名）变化时签名随之变化。

## 规则原文样例（四行：双向双族）

配置 `relay-pairs: [[alice, bob]]`，alice=`10.191.0.2/32`+`fd00::2/128`，bob=`10.191.0.3/32`+`fd00::3/128`：

```nft
iifname "woobeat-srv" oifname "woobeat-srv" ip saddr 10.191.0.2/32 ip daddr 10.191.0.3/32 counter comment "woobeat-relay:ip:alice->bob" accept
iifname "woobeat-srv" oifname "woobeat-srv" ip saddr 10.191.0.3/32 ip daddr 10.191.0.2/32 counter comment "woobeat-relay:ip:bob->alice" accept
iifname "woobeat-srv" oifname "woobeat-srv" ip6 saddr fd00::2/128 ip6 daddr fd00::3/128 counter comment "woobeat-relay:ip6:alice->bob" accept
iifname "woobeat-srv" oifname "woobeat-srv" ip6 saddr fd00::3/128 ip6 daddr fd00::2/128 counter comment "woobeat-relay:ip6:bob->alice" accept
```

## 签名成分说明

`serverNftSignature(conf, peers)` 依次拼接：

1. `serverEgress(conf)`；
2. 每个 peer 的规范化地址：`\x00` + v4 地址逗号列表 + `\x01` + v6 地址逗号列表（既有成分，不变）；
3. 每条已解析 relay 规则：`\x02` + proto + `\x00` + `from->to` + `\x01` + 源地址列表 + `\x01` + 目的地址列表。

解析为空的 relay pair 不产生签名条目；因此无 relay 配置时改名不触发 nft 重载（既有 skip 测试保持），配置 relay 后改名导致解析变化会触发重载。

## 测试覆盖

- `internal/wg/server_test.go`：默认关逐字 golden；白名单双向规则原文、顺序（accept 在 drop 前）、counter/comment 文案；非白名单无 relay 行且 drop 保持不变；IPv6 与混合族；多前缀集合×集合；未知名字/同名多 peer fail-closed；pair 输入顺序与重复不影响输出；签名随解析/改名变化。
- `internal/wg/server_update_linux_test.go`：新增 `TestServerUpdatePeersReloadsNFTForRelayResolution`，覆盖未解析→注册触发重载、地址不变改名触发重载、恢复触发重载、无变化 no-op、删除节点触发重载；既有 skip 测试不回归。

## 验证

- `gofmt -l internal/wg`：无输出
- `go test ./internal/wg/ -count=1`：通过
- `go test ./... -count=1`：通过
- `GOOS=linux go vet ./internal/wg/`：通过
- `GOOS=linux go test -c -o /tmp/woobeat-wg-linux.test ./internal/wg`：编译通过

## 未做项

- 未运行容器/netns e2e（归验收 lane）。
- 未改配置解析、coordinator、labctl、`server_linux.go` 或文档样例（归其他 lane）。
- 未对 `server.egress == woobeat-srv` 增加配置校验拒绝（不在本 lane 文件范围）。
