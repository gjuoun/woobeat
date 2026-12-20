# M5-T2 Jumbo userspace spike — 2026-12-20

## Baseline (T1)

Official T1 run `20261220T032228Z-Juns-MacBook-Pro-2` (G-USERS-JUMBO-95[j8920-p1], PROTOCOL.md:81):

| cell | wu median (MiB/s) | knat median (MiB/s) | wu/knat | verdict |
|---|---|---|---|---|
| G-USERS-JUMBO-95[j8920-p1] | 1210.92 | 1793.7 | 67.16% | FAIL (tight rounds 66.8–67.9%) |

- m1420 userspace gates PASS (155% / 147%); do not regress.
- Spike bar: 1.5× the same-round control median (≈1816 MiB/s if control matches 1210.92).

## pprof split

M3 W1 attribution (run `20261218T112649Z`, wu r2, 10 s window; `experiments/m3w1-attribution-2026-12-18.md`):

| item | cum% |
|---|---|
| RoutineEncryption / chacha20poly1305.Seal | 59.62 / 59.47 |
| Peer.RoutineSequentialSender | 27.01 |
| sendmmsg (`ipv4 payloadHandler.WriteBatch`) | 26.39 |
| Device.RoutineReadFromTUN | 7.92 |
| tun.NativeTun.Read / tun.gsoSplit / runtime.memmove | 6.17 / 3.60 / 1.54 |

- The process averages 1.94 of 10 cores: no stage saturates CPU; the single per-peer ordered sender sits on the single-flow latency path.
- W2 sender instrumentation (`experiments/m3w2-perf-2026-12-18.md:63-64`): at 1.05–1.08 GiB/s per second, `SendBuffers` wall 0.70–0.79 s, thread CPU 0.50–0.54 s, wait on encryption container lock 0.15–0.24 s, wait on outbound channel 0.03–0.05 s.

## Path and ordering invariant

Primary path: S, ordered prepare-ahead (one preparer goroutine, one committer).

Invariant: for each peer, nonce assignment order, outbound-channel order and wire order all agree.

- Nonces are assigned sequentially in one goroutine in `SendStagedPackets` (`third_party/wireguard-go/device/send.go:364-380`; `elem.nonce = keypair.sendNonce.Add(1) - 1` at :366).
- Containers enter the per-peer outbound channel in that order (`send.go:395`, `peer.queue.outbound.c <- elemsContainer`); the channel is FIFO.
- `RoutineSequentialSender` (`send.go:559-687`) is the only caller of `peer.SendBuffers` / `bind.Send`.
- Prepare-ahead design: one helper goroutine reads the outbound channel in FIFO order, waits on each container's encryption lock and builds its buffer list, while the committer runs `SendBuffers` on the previous batch. The committer remains the only caller of `bind.Send`, so wire order equals channel order equals nonce order.

Receiver window (measured, not relied on): `replay.Filter` windowSize = (ringBlocks - 1) × blockBits = 127 × 64 = 8128 (`third_party/wireguard-go/replay/replay.go:15`). Step 1 probe: `newest=10000 accepted=true`, `D=8128 accepted=true`, `D=8129 accepted=false`. Strict wire order never exercises the window.

Line numbers above were re-grepped at main 011bed82 (the research note's line numbers were taken at b6f3db5).

## A/B diagnostic

Diagnostic only — never gate evidence. The harness has no per-leg env option, so control and candidate are separate back-to-back A/A invocations of `perf-race.sh --lane L2 --suite userspace-bind --repo $PWD --mtu 8920 --streams p1` (4 rounds, legs `wu-base wu knat aa-wu-base`, `WOOBEAT_WG_SEND_PIPELINE` forwarded via `legs.sh` `leg_pipeline_env_flags`). Flag state was confirmed from run output: control `env.txt` shows `woobeat_wg_send_pipeline=` and the live candidate process `environ` has no `WOOBEAT` entry; candidate `env.txt` shows `woobeat_wg_send_pipeline=1` and the live process environ carries `WOOBEAT_WG_SEND_PIPELINE=1`.

| pair | arm | run dir | wu median (MiB/s) | wu rounds (r1..r4) | G-USERS-JUMBO-95 | AA floor (abs median %) |
|---|---|---|---|---|---|---|
| 1 | control (flag off) | `20261220T095342Z-Juns-MacBook-Pro-2` | 1172.82 | 1040.5 / 1169.7 / 1175.9 / 1181.7 | FAIL 66.55% | 7.9 |
| 1 | candidate (`WOOBEAT_WG_SEND_PIPELINE=1`) | `20261220T100636Z-Juns-MacBook-Pro-2` | 933.59 | 931.3 / 935.9 / 857.7 / 1153.7 | FAIL 60.98% | 16.61 |
| 2 | control (flag off) | `20261220T101926Z-Juns-MacBook-Pro-2` | 1165.73 | 1127.9 / 1203.5 / 974.7 / 1211.0 | FAIL 63.26% | 1.79 |
| 2 | candidate (`WOOBEAT_WG_SEND_PIPELINE=1`) | `20261220T103217Z-Juns-MacBook-Pro-2` | 1169.21 | 1192.9 / 1173.6 / 1164.8 / 1155.7 | FAIL 66.08% | 5.13 |
| 3 | control (flag off) | `20261220T104511Z-Juns-MacBook-Pro-2` | 965.17 | 1111.2 / 1126.1 / 819.2 / 504.3 | FAIL 55.09% | 11.53 |
| 3 | candidate (`WOOBEAT_WG_SEND_PIPELINE=1`) | `20261220T105802Z-Juns-MacBook-Pro-2` | 1081.88 | 976.8 / 928.6 / 1186.9 / 1193.4 | FAIL 59.28% | 0.4 |

Ratios (candidate / control per pair): 0.80x / 1.00x / 1.12x. Within-run noise (G-AA `abs_median_pct`) spans 0.4-16.61%, so all three deltas are inside or near that noise floor; the G-AA rule (candidate delta must exceed `max(|AA|, 1%)`) is not met clearly by any pair. `cpu_s/GiB` (`wu`): control 3.3293 / 3.3014 / 4.1784 vs candidate 3.7431 / 3.2539 / 3.4702 — no consistent CPU gain either.

## Verdict

Verdict: NO-GO

Proof bar, evaluated on the diagnostic above:

- (a) candidate wu median at least 1.5x the control wu median — FAIL. Ratios are 0.80 / 1.00 / 1.12; 1.5x of a ~1170 MiB/s control is ~1750 MiB/s, which no arm approached. The T1 95% target (1703.4 MiB/s = 95% of 1793.7) was likewise not approached.
- (b) Step 6 green — PASS. `go test -race ./device -count=1` is green with the flag off and on (no `DATA RACE`); `TestSendPipelinePrepareAhead` proves prepare-ahead with strict wire order, `TestSendPipelineStopDuringPrepare` proves close-time drain with pools returning to their starting counts (mutation-verified).
- (c) m1420-p1 / m1420-p4 spot cells measured with no regression beyond the AA floor — NOT MEASURED. The diagnostic ran only the j8920-p1 cell, so the GO condition set cannot close.

Two independent failures (a and c) make GO impossible under the plan's rule. NO-GO is also the plan's predicted outcome: prepare-ahead hides only the 0.15-0.24 s/s encryption-lock wait, while `sendmmsg` (26.4% of CPU, ~0.46-0.51 CPU_s/GiB of copy work) stays on one thread.

## Fork diff

Discarded spike. `third_party/wireguard-go/device` carries the spike edits uncommitted for the orchestrator to drop; no UPSTREAM.md rows were added (Step 11 is GO-only) and `internal/wg` was not touched. Diff scope against the pre-spike backup (`/tmp/jun/m5-t2-jumbo/pre-spike/device`):

- `device/send.go` — `RoutineSequentialSender` branches to `routineSequentialSenderPipeline` / `prepareSendBatches` (prepare-ahead, one committer) when the flag is on; the original sender loop is unchanged.
- `device/device.go` — `Device.sendPipeline` field; `NewDevice` reads `WOOBEAT_WG_SEND_PIPELINE == "1"` once.
- `device/send_pipeline_test.go` (new) — `TestSendPipelinePrepareAhead` (prepare-ahead + strict wire order while `Send` is blocked) and `TestSendPipelineStopDuringPrepare` (close-time drain, pool counts return to baseline; mutation-verified).

Beyond the fork tree, the only edits are this note and the harness plumbing that forwards `WOOBEAT_WG_SEND_PIPELINE` into the container leg process (`scripts/lib/legs.sh`: `leg_pipeline_env_flags`; `scripts/perf-race.sh`: `woobeat_wg_send_pipeline=...` recorded in `env.txt`). That plumbing is generic (the flag defaults to unset, so behaviour is unchanged) and is kept for future diagnostics per the brief's "harness knob plumbing" allowance; it is not fork code and carries no gate semantics.

Final-tree gate: `bash scripts/check.sh` → exit 0, last line `check: OK` (Step 14, on the tree as left: spike edits present, flag unset by default, existing gates unchanged).

## Follow-ups

- Path Z (MSG_ZEROCOPY + GSO) — deferred. The design doc (`experiments/m3w3-zerocopy-tx-design-2026-12-18.md`) verdict is Conditional GO and requires its container Step 1 checks first: (a) one copy id per sendmmsg message (not per iovec), (b) completion `ee_origin/ee_code/ee_info` interval semantics and ordering, (c) `recvmsg(MSG_ERRQUEUE)` return value/errno vs cmsg (x/sys `unix.Recvmsg` drops cmsg on errno), (d) little-endian parsing, (e) injected failure/partial send to observe id skipping and completions, (f) errno without `SO_ZEROCOPY`, (g) observability of `SO_EE_CODE_ZEROCOPY_COPIED`. NO-GO if `MSG_ZEROCOPY + UDP_SEGMENT` is unsupported or the copy-id mapping is not deterministic.
- SLAB-RX status: lease RX landed (`TestReceiveIncomingLease*` green); per-MTU slab pool absent. Not touched by this spike.
- The prepare-ahead result bounds the ordered-sender ceiling: hiding the encryption-lock wait (0.15-0.24 s/s) does not move the median. A future lever must attack `sendmmsg` copy/syscall cost (path Z), the TUN-to-bind path, or crypto cost — not sender scheduling. Any retry should also fix the diagnostic pairing (same-binary legs instead of separate A/A invocations) and include the m1420 spot cells the spike budget skipped.
