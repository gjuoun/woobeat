# M3 W2 userspace Jumbo — chunked parallel encryption follow-up (2026-12-18)

Status: **gate FAIL recorded honestly**. This change improves the userspace Jumbo
path over the PR #18 fork baseline but does not reach the 95% same-round native
kernel WireGuard gate.

## Change

Mirrors-only fork file `third_party/wireguard-go/device/send.go`:
- Work tokens now claim contiguous chunks instead of single elements; containers
  over 10 elements are capped at 3 tokens so several workers cooperate per batch
  with less atomic/cursor traffic.
- Encryption workers 1-4 briefly spin (up to 10 ms, `runtime.Gosched`) waiting for
  the next token before blocking on the shared channel, cutting sender wakeup/
  lock-wait latency.
- Container mutex barrier, nonce order, whole-container completion and sequential
  send FIFO order are unchanged; existing `device/send_parallel_test.go` passes.
- `third_party/wireguard-go/UPSTREAM.md` records the extra patch row.

## Measurements

### Same-round quick screen (official harness defaults, no environment tuning)
- Cell `m8920-p1`, legs `wu,knat`, 2 rounds x 2 runs (protocol default harness,
  no env overrides), run `20261218T153536Z-Juns-MacBook-Pro-2`:
  - `wu` median **1466.36 MiB/s** (per-round 1462.95 / 1469.35; 2.98 cpu_s/GiB).
  - `knat` median **2273.45 MiB/s** (per-round 2261.58 / 2285.32; 0.33 cpu_s/GiB).
  - Same-round ratio **64.7% / 64.3%**, median **64.5%** — gate requires >=95%:
    **FAIL**. Against PR #18's W2 quick screen (47.2%) this is +17.3 points /
    ~+38.6% throughput, still far from the gate.

### Diagnostic environment sweeps (not gate evidence; removed from harness before commit)
While diagnosing the remaining gap the following local-only harness probes were
used; they are not part of the shipped harness or product knobs:
- RPS mask and client/server large TCP rmem/wmem (32/64/128 MB) and TUN
  `txqueuelen` 10000; all produced no step above the ~1.6-1.7 GiB/s ceiling and
  no link/TUN drops (link drop counters zero; TUN qdisc backlog 0).
- TUN drain 16/64, token caps 1/3/4/6 workers, GSO on/off:
  - drain 16 best (~1.7 GiB/s); drain 64 lower (~1.67).
  - GSO on 1.60-1.66 GiB/s vs off 1.66-1.72 GiB/s (GSO coalescing confirmed in
    stats but no throughput gain; default stays unchanged).
  - extra spinners (6) regressed and caused retransmits.
  - token chunk 4 vs 3 within noise.
- CPU/link snapshots: TUN reader blocks in read (~0.9 s/s) while TX qdisc stays
  empty; client sender is ~97% wall-busy (send ~0.60 s/s, encryption lock wait
  ~0.35 s/s); worker crypto ~2.4 cores; total machine ~7.5/10 cores busy. No
  drop counters on either veth, wg0 or TUN. Window/cwnd growth to 8426 pkts
  (75 MB in flight at 128 MB rmem) raised RTT to ~42 ms without raising
  throughput (~1.66 GiB/s), so the remaining limit behaves like a fixed-rate
  pipeline stage around 1.7-1.8 GB/s rather than window, loss or CPU saturation.
- Same-machine knat reference with the same harness reached ~2.25-2.35 GiB/s.
- A parallel intra-batch sender split experiment (separate `sendmmsg` shards per
  packet group) reordered packets and caused thousands of TCP retransmits; rejected.

## Verdict

- Jumbo 8920-p1 gate `wu/knat >= 95%`: **FAIL 64.5%** (same-round quick screen
  above; perf-race exit 1). No gate was loosened.
- m1420 quick screen (same harness defaults, 2 rounds x 2 runs, run
  `20261218T153838Z-Juns-MacBook-Pro-2`, loadavg_post 5.53; not a formal
  protocol-default gate):
  - `m1420-p1`: wu median **562.4 MiB/s** vs knat **294.6** -> **~191%** of
    knat (>=95% direction PASS); cpu_s/GiB 6.36 vs 0.85. wu per-run
    retransmits 0-369, knat 0.
  - `m1420-p4`: wu median **505.9 MiB/s** vs knat **306.0** -> **~165%** of
    knat (>=95% direction PASS); cpu_s/GiB 7.06 vs 0.90. wu per-run
    retransmits 0-419, knat 0.
  - Retransmit-heavy low-MTU wu behaviour (likely default TUN txqueuelen/burst
    debt) is recorded as follow-up; no gate was claimed from this screen.
- Remaining gap is left open for W3/W4 follow-ups; no gate was lowered and no
  diagnostic-only loopback numbers are cited as gate evidence.
