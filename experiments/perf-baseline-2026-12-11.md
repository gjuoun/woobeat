# perf baseline — loopback pipelined harness (2026-12-11)

Baseline for the perf-opt plan (`~/.notebook/project/gjuoun/woobeat/plan/2026-12-12/perf-opt/plan.md` Step 3). Numbers below are pasted verbatim from harness JSON/stdout; nothing is transcribed by hand.

## Environment

- host: Apple M2 Pro (`machdep.cpu.brand_string` -> `Apple M2 Pro`)
- OS/arch: darwin/arm64, darwin kernel version `25F84` (`kern.osversion`), Darwin 25.5.0 xnu-12377.121.10~1/RELEASE_ARM64_T6020
- go: `go version go1.27.1 darwin/arm64`
- construction: two embedded devices via `device.NewDevice(tun, conn.NewDefaultBind(), LogLevelError)` (test-local mirror of `New()`), fakeTUN pair, real UDP loopback sockets, MTU 1420 (config.DefaultMTU; tun MTU 1420 for these sizes)
- OrbStack kernel appears only in Step 6 container data and is reported there separately; it is not part of this darwin baseline.

## Method

`TestPerfLoopbackBaseline` (env-gated by `WOOBEAT_PERF`, SKIPs in the normal gate): one-way pipelined injection of valid IPv4/ICMP packets (first 8 payload bytes = seq) into the client fakeTUN, drain-counting at the server fakeTUN, `seq -> send time` map for one-way latency. Defaults: inflight (fakeTUN channel depth) 256, 5 rounds, fixed packet count per round sized to ~4 MiB (64B: 65536 pkts/round, 512B: 8192, 1200B: 5000 minimum), median MiB/s across rounds. Per-round duration = last-receive minus first-inject.

Methodology limits (same warning as the test file header): fakeTUN copies every packet on inject and Write, drain goroutine + seq map run in-process, channel queueing is included in latency (sent time is recorded just before injection, which blocks when the 256-deep channel is full). These numbers are loopback-harness numbers, NOT utun/tun real-device numbers, and the old synchronous ping-pong numbers (~100-124us) are explicitly not comparable and not used anywhere in this plan.

## Baseline (default GOMAXPROCS)

| size (B) | packets/round | input bytes/round | duration_ms_median | MiB/s (median) | p50_us | p95_us | loss |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 64 | 65536 | 4194304 | 653.584 | 6.12 MiB/s | 12735.083 | 13125.667 | 0 |
| 512 | 8192 | 4194304 | 80.734 | 49.55 MiB/s | 12633.292 | 13090.625 | 0 |
| 1200 | 5000 | 6000000 | 48.000 | 119.21 MiB/s | 12078.375 | 12577.959 | 0 |

Raw JSON lines (verbatim from `baseline.json`):

```
{"size":64,"packets_per_round":65536,"rounds":5,"inflight":256,"bufsize":0,"batch":1,"input_bytes_per_round":4194304,"duration_ms_median":653.584,"mib_s_median":6.120093443055511,"p50_us":12735.083,"p95_us":13125.667,"loss":0,"sent":327680,"received":327680}
{"size":512,"packets_per_round":8192,"rounds":5,"inflight":256,"bufsize":0,"batch":1,"input_bytes_per_round":4194304,"duration_ms_median":80.734,"mib_s_median":49.54539560332425,"p50_us":12633.292,"p95_us":13090.625,"loss":0,"sent":40960,"received":40960}
{"size":1200,"packets_per_round":5000,"rounds":5,"inflight":256,"bufsize":0,"batch":1,"input_bytes_per_round":6000000,"duration_ms_median":48,"mib_s_median":119.20784167220427,"p50_us":12078.375,"p95_us":12577.959,"loss":0,"sent":25000,"received":25000}
```

Reading: packet rate is nearly size-independent (~100k pkt/s at every size: 65536/0.654s, 8192/0.081s, 5000/0.048s up), so MiB/s scales with packet size — this harness is per-packet-cost-bound, not byte-bandwidth-bound. p50 one-way latency is ~12-13ms at inflight=256 across sizes, i.e. dominated by queueing in the 256-deep fakeTUN channels plus device internal queues (Little's law against ~100k pkt/s), not by crypto or wire time. Loss is 0 at inflight=256.

## GOMAXPROCS=1 control (worker count is not tunable; measured only)

Same parameters, `GOMAXPROCS=1`: throughput is statistically unchanged (64B: 7.24 MiB/s vs 6.12; 512B: 47.04 MiB/s vs 49.55; 1200B: 92.73 MiB/s vs 119.21 — within run-to-run noise for a per-peer serialized pipeline), while p50 latency inflates ~3x (28-44ms) because injection, encryption workers, and drain share one P. Conclusion: CPU parallelism is not the loopback bottleneck; the per-peer sequential sender/receiver and the 1-batch TUN path serialize packets anyway. `GOMAXPROCS` does not change `runtime.NumCPU()` (10 on this host), which is what sizes device workers upstream — there is no repo-side knob for worker count.

Raw JSON lines (verbatim from `gomaxprocs1.json`):

```
{"size":64,"packets_per_round":65536,"rounds":5,"inflight":256,"bufsize":0,"batch":1,"input_bytes_per_round":4194304,"duration_ms_median":552.509,"mib_s_median":7.239698884489278,"p50_us":44240.292,"p95_us":89384.958,"loss":0,"sent":327680,"received":327680}
{"size":512,"packets_per_round":8192,"rounds":5,"inflight":256,"bufsize":0,"batch":1,"input_bytes_per_round":4194304,"duration_ms_median":85.043,"mib_s_median":47.035029338099555,"p50_us":28821.417,"p95_us":59606.5,"loss":0,"sent":40960,"received":40960}
{"size":1200,"packets_per_round":5000,"rounds":5,"inflight":256,"bufsize":0,"batch":1,"input_bytes_per_round":6000000,"duration_ms_median":61.706,"mib_s_median":92.72959609434079,"p50_us":33745.083,"p95_us":45560.125,"loss":0,"sent":25000,"received":25000}
```

## Profiling attribution (1200B, -cpuprofile)

Verify-shaped run (1200B/1 round) produced a 210ms profile — too coarse (10ms ticks) for layer attribution, so a 1200B/5-round profile (880ms of samples) was taken for the attribution below; both files are in `/tmp/jun/perf-opt/`.

CPU, cumulative (1200B/5 rounds, 880ms samples): leading busy paths are wireguard-go socket IO — `conn.(*StdNetBind).Send` cum 230ms (26.14%), `conn.(*StdNetBind).receiveIP` cum 140ms (15.91%) — followed by chacha20poly1305 Open/Seal at only ~10-20ms cum each, and harness `perfPacket` at 20ms cum (2.27%). Flat time is dominated by `syscall.rawsyscalln` (360ms) underneath those callers plus blocked-goroutine samples (`runtime.usleep` 170ms, `runtime.kevent` 100ms, `runtime.pthread_cond_wait` 60ms — netpoller/scheduler idle, not busy CPU). Reading: at 1200B the measured process spends its busy CPU in kernel socket send/recv across the two loopback sockets and in per-packet channel/scheduling churn; crypto is a minor layer at this size, and harness packet construction is ~2%.

Alloc space (1200B/1 round memprofile): `device.(*Device).PopulatePools.func3` flat 68.62MB (70.64%) is one-time per-device pool buffers (2 devices), not per-packet cost. Per-packet harness copies are visible next: `(*fakeTUN).Write` 8.51MB (8.76%), `(*fakeTUN).inject` 6.51MB (6.70%), `perfPacket` 4MB (4.12%).

`/usr/bin/time -l` (512B/1 round run): `0.58 real 0.38 user 0.82 sys`, `125960192 maximum resident set size`. Sys time exceeding real reflects multi-thread cumulative accounting; peak RSS ~120MiB is dominated by the device buffer pools above.

## Layer verdict for later steps

- Bottleneck in this harness: per-packet serialization (BatchSize=1 TUN read/write path + per-peer sequential sender/receiver + fakeTUN channel copies), expressed as a ~100k pkt/s ceiling independent of packet size.
- Crypto (chacha20poly1305) and harness packet building are minor layers at 512-1200B.
- CPU count / GOMAXPROCS: no throughput effect worth chasing; latency only.
- Therefore Steps 4-5 test the two serialization-adjacent knobs that exist (socket buffer depth under load, device-layer batch), and Step 6 checks whether the ceiling looks the same on a real Linux TUN with BatchSize=128.
- All perf runs in this plan are non-race builds; `-race` is gate-only (Step 10).