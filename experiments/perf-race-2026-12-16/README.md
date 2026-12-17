# perf-race-2026-12-16

Harness for the wave-4 five-lane perf race (plan: research/2026-12-16/wave4-direct/p6-perf-race-plan.md).

- `scripts/perf-race.sh` — the only bench entry point. See `PROTOCOL.md`.
- `scripts/lib/` — common / legs / measure / suites / summarize.py / container helpers.
- `<LANE>/<run-id>/` — per-run evidence: `env.txt`, `manifest.json`,
  `raw/` (iperf JSON, cpu-*.txt, ping, nft/iprule/conntrack/fwmark, keys),
  `summary.json`, `REPORT.md`, `run.log`, `cleanup.log`.
- `.perf-race.lock` — flock serialising all benches on this machine (exit 9 when contended).

Quick checks:

```
scripts/perf-race.sh --check-env
PERF_IPERF_SECS=3 PERF_WARMUP_SECS=1 PERF_ROUNDS=2 \
  scripts/perf-race.sh --lane L1 --suite kernel-policy --repo /path/to/woobeat --mtu 1420 --streams p1 --rules 0
```
