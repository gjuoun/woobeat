# M2-W1 perf 判定（2026-12-18，orchestrator 同轮 bench）

- 套件：userspace-bind lane suite，MTU 8920 / p1，4 轮 Latin-square（wu-base/wu/knat/aa-wu-base），证据目录 L2-userspace-bind/20261218T052208Z-Juns-MacBook-Pro-2/（REPORT.md + summary.json）。
- 门判定：G-USERS-JUMBO-95[m8920-p1] FAIL，per-round [41.91, 41.55, 47.07, 48.88]，median 44.49%（门 95%）。对照 M1 final 同格 47.8%：无实质改善。
- 吞吐中位数（MiB/s）：wu 882.36，wu-base 865.80，knat 1989.51，aa-wu-base 871.92。
- 增量门：LANE-IMPROVEMENT INCONCLUSIVE（median improve +1.89%，AA floor 2.0%）；LANE-REGRESSION PASS；G-AA abs median 2.0%。
- CPU：wu 2.40 cpu-s/GiB vs knat 0.36（cgroup v2 口径）。
- 本轮改动性质：overflow 暴露、sticky 路由监听、GRO/GSO env 开关、drain 旋钮——均为可观测性/可实验性，无一命中 Jumbo 热路径；热路径瓶颈在上游 device 拷贝与 65535B 池（SLAB-RX blocked 于 wireguard-go conn.Bind API），TUN writev 经评为不安全未做，按端口注销 endpoint 缺 bind 入口（报告已给签名）。
- 环境注记：bench 期间 loadavg 约 6.5 且有其它 lane 并行（同轮交错抵消部分偏差）；结论方向（需 >2x 提升）对该注记不敏感。另：perf-race 容器在并行期两次中途消失（疑似其它 lane 的宽泛容器清理），8920 单项重跑为本次判定依据。
- 既有失败：TestCleanupAppCgroupLeftovers 在 main 与本分支上同样失败（linux 容器内，cgroup 残留判定），非本轮引入。
- 后续（不在本波）：fork wireguard-go 或上游 API 变更（slab 零拷贝 RX + 设备池）另立决策项；在此之前 Jumbo 门保持 FAIL 如实记录。
