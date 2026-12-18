package wg

import (
	"runtime"
	"sync/atomic"
)

// Measurement counters are opt-in observability for M3 performance
// attribution. They are process-wide atomics (no locks or allocations on the
// data path), are never reset, and are not a stable API. See
// docs/observability.md.

var (
	statTUNReadCalls       atomic.Uint64
	statTUNReadSlots       atomic.Uint64
	statTUNReadBatchesFull atomic.Uint64

	statBindRxBatches   atomic.Uint64
	statBindRxPackets   atomic.Uint64
	statBindRxGROSplits atomic.Uint64
	statBindTxCalls     atomic.Uint64
	statBindTxPackets   atomic.Uint64
	statBindTxGSO       atomic.Uint64
)

// MeasurementCounters is the JSON shape of the "stats" object served at
// /debug/woobeat/stats. Bind counters stay zero on non-Linux platforms.
type MeasurementCounters struct {
	TUNReadCalls       uint64 `json:"tun_read_calls"`
	TUNReadSlots       uint64 `json:"tun_read_slots"`
	TUNReadBatchesFull uint64 `json:"tun_read_batches_full"`
	BindRxBatches      uint64 `json:"bind_rx_batches"`
	BindRxPackets      uint64 `json:"bind_rx_packets"`
	BindRxGROSplits    uint64 `json:"bind_rx_gro_splits"`
	BindTxCalls        uint64 `json:"bind_tx_calls"`
	BindTxPackets      uint64 `json:"bind_tx_packets"`
	BindTxGSO          uint64 `json:"bind_tx_gso"`
}

// RuntimeStats is the JSON shape of the "runtime" object.
type RuntimeStats struct {
	Goroutines int `json:"goroutines"`
	NumCPU     int `json:"num_cpu"`
}

// MeasurementSnapshot is the JSON body served at /debug/woobeat/stats.
type MeasurementSnapshot struct {
	Stats   MeasurementCounters `json:"stats"`
	Runtime RuntimeStats        `json:"runtime"`
}

// MeasurementStats returns a point-in-time copy of the measurement counters.
func MeasurementStats() MeasurementCounters {
	return MeasurementCounters{
		TUNReadCalls:       statTUNReadCalls.Load(),
		TUNReadSlots:       statTUNReadSlots.Load(),
		TUNReadBatchesFull: statTUNReadBatchesFull.Load(),
		BindRxBatches:      statBindRxBatches.Load(),
		BindRxPackets:      statBindRxPackets.Load(),
		BindRxGROSplits:    statBindRxGROSplits.Load(),
		BindTxCalls:        statBindTxCalls.Load(),
		BindTxPackets:      statBindTxPackets.Load(),
		BindTxGSO:          statBindTxGSO.Load(),
	}
}

// StatsSnapshot returns the measurement counters plus runtime gauges.
func StatsSnapshot() MeasurementSnapshot {
	return MeasurementSnapshot{
		Stats: MeasurementStats(),
		Runtime: RuntimeStats{
			Goroutines: runtime.NumGoroutine(),
			NumCPU:     runtime.NumCPU(),
		},
	}
}
