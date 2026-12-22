# Observability: opt-in pprof and measurement counters

`wooctl` can expose a local-only debug surface for performance attribution
(M3-W1). It is **off by default with zero behavior change**. It is a
measurement aid only: **not a stable API, not a product gate**, and not part
of any wire/config compatibility contract.

## Enabling

Set `WOOBEAT_PPROF_ADDR` before invoking `wooctl`:

```sh
WOOBEAT_PPROF_ADDR=127.0.0.1:6060 sudo -E ./wooctl up -c configs/client.yaml
# IPv6 loopback
WOOBEAT_PPROF_ADDR='[::1]:6060' sudo -E ./wooctl up -c configs/client.yaml
```

- Unset or empty: no listener, no server goroutine, no log line (default).
- Non-empty: must be a literal loopback IP with a port (`127.0.0.0/8` or
  `::1`). Hostnames (`localhost`), wildcard addresses (`0.0.0.0`, `::`,
  `:6060`) and LAN addresses are rejected before any subcommand runs:
  `wooctl` prints an error to stderr and exits with status `2`.
- When enabled, `wooctl` prints exactly one line to stderr with the bound
  address.
- The server lives for the process lifetime; there is no graceful shutdown.
- The environment variable is read before subcommand dispatch (`up`, `srv`,
  `serve`, `down`, `status` all honor it).

## Endpoints

| Path | Method | Purpose |
|---|---|---|
| `/debug/pprof/` | GET | pprof index (also `/debug/pprof/goroutine`, `/heap`, `/allocs`, `/block`, `/mutex`, `/threadcreate`) |
| `/debug/pprof/cmdline` | GET | process command line |
| `/debug/pprof/profile` | GET | CPU profile (`?seconds=N`, default 30) |
| `/debug/pprof/symbol` | GET | symbol lookup |
| `/debug/pprof/trace` | GET | execution trace |
| `/debug/woobeat/stats` | GET | JSON measurement snapshot; non-GET returns `405` |

`/debug/woobeat/stats` response shape:

```json
{
  "stats": {
    "tun_read_calls": 0,
    "tun_read_slots": 0,
    "tun_read_batches_full": 0,
    "bind_rx_batches": 0,
    "bind_rx_packets": 0,
    "bind_rx_gro_splits": 0,
    "bind_tx_calls": 0,
    "bind_tx_packets": 0,
    "bind_tx_gso": 0
  },
  "runtime": {"goroutines": 12, "num_cpu": 8}
}
```

All counters are process-wide `sync/atomic` `uint64` values (monotonic from
process start, no locks or allocations on the data path). They are intended
for single-instance measurement and are never reset. Bind counters stay `0`
on non-Linux platforms.

## Counter semantics

| Key | Meaning | Instrumentation |
|---|---|---|
| `tun_read_calls` | calls to `coalescingTUN.Read` | every wrapper read call |
| `tun_read_slots` | packet slots returned by `coalescingTUN.Read` | sum of returned `n` per call |
| `tun_read_batches_full` | reads that filled all `len(bufs)` slots | `n == len(bufs)` per read |
| `bind_rx_batches` | Linux bind read-batch calls | one `Add` per `receiveIPWithOverflow` call |
| `bind_rx_packets` | packets returned to wireguard-go | sum of returned `numMsgs` per successful batch; a UDP_GRO-coalesced datagram counts its split segments (the returned `n`), not the raw recvmmsg count |
| `bind_rx_gro_splits` | segments produced from UDP_GRO-coalesced datagrams | sum of `ceil(msg.N / gsoSize)` over messages carrying a UDP_GRO gsoSize in `splitCoalescedMessages`; 0 when GRO is unavailable/not used |
| `bind_tx_calls` | Linux bind `Send` calls (including early errors) | every `Send` entry |
| `bind_tx_packets` | packets sent | `len(bufs)` added once when `Send` returns `nil` |
| `bind_tx_gso` | successful `Send` calls whose GSO iovec coalescing merged multiple datagrams into at least one multi-segment super-packet | added once per such `Send` (when coalescing yields `n < len(bufs)` and the write succeeds) |

## Reading profiles

```sh
# 10s CPU profile
go tool pprof -http=:0 'http://127.0.0.1:6060/debug/pprof/profile?seconds=10'
# in-use allocation profile
go tool pprof -http=:0 http://127.0.0.1:6060/debug/pprof/heap
# goroutine dump
curl -s 'http://127.0.0.1:6060/debug/pprof/goroutine?debug=1'
# measurement counters
curl -s http://127.0.0.1:6060/debug/woobeat/stats
```

## Caveats

- Measurement only. Not a stable API, not a product gate, and not a
  compatibility promise; paths, JSON shape and counter names may change or
  be removed without notice.
- Counters are process-wide atomics; multiple `linuxBind` instances in one
  process (for example tests) share them. Read deltas around a single
  instance when isolating measurements.
- Enabling pprof adds an HTTP goroutine and a loopback listener; it does not
  change data-plane behavior, allocation counts, or default configuration.
