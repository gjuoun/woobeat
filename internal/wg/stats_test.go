package wg

import (
	"encoding/json"
	"testing"
)

func TestStatsSnapshotJSONShape(t *testing.T) {
	snap := StatsSnapshot()
	raw, err := json.Marshal(snap)
	if err != nil {
		t.Fatalf("marshal snapshot: %v", err)
	}

	var top map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil {
		t.Fatalf("unmarshal snapshot: %v", err)
	}
	if len(top) != 2 {
		t.Fatalf("top-level keys = %v, want stats and runtime", keysOfRaw(top))
	}
	for _, key := range []string{"stats", "runtime"} {
		if _, ok := top[key]; !ok {
			t.Fatalf("missing %q in snapshot JSON: %s", key, raw)
		}
	}

	var stats map[string]any
	if err := json.Unmarshal(top["stats"], &stats); err != nil {
		t.Fatalf("unmarshal stats: %v", err)
	}
	wantStats := []string{
		"tun_read_calls",
		"tun_read_slots",
		"tun_read_batches_full",
		"bind_rx_batches",
		"bind_rx_packets",
		"bind_rx_gro_splits",
		"bind_tx_calls",
		"bind_tx_packets",
		"bind_tx_gso",
	}
	if len(stats) != len(wantStats) {
		t.Fatalf("stats keys = %v, want %v", keysOfAny(stats), wantStats)
	}
	for _, key := range wantStats {
		v, ok := stats[key]
		if !ok {
			t.Fatalf("missing stats key %q in %s", key, raw)
		}
		if _, ok := v.(float64); !ok {
			t.Fatalf("stats[%q] = %T, want JSON number", key, v)
		}
	}

	var runtimeStats map[string]any
	if err := json.Unmarshal(top["runtime"], &runtimeStats); err != nil {
		t.Fatalf("unmarshal runtime: %v", err)
	}
	for _, key := range []string{"goroutines", "num_cpu"} {
		v, ok := runtimeStats[key]
		if !ok {
			t.Fatalf("missing runtime key %q in %s", key, raw)
		}
		if _, ok := v.(float64); !ok {
			t.Fatalf("runtime[%q] = %T, want JSON number", key, v)
		}
	}
	if len(runtimeStats) != 2 {
		t.Fatalf("runtime keys = %v, want goroutines and num_cpu", keysOfAny(runtimeStats))
	}
}

func keysOfRaw(m map[string]json.RawMessage) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

func keysOfAny(m map[string]any) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

func TestCoalescingTUNReadStats(t *testing.T) {
	raw := newFakeTUNWithCap("tun-stats", 1420, 16, 16)
	defer raw.Close()
	wrapped := wrapCoalescingTUN(raw, 4, 0)

	bufs := make([][]byte, 4)
	for i := range bufs {
		bufs[i] = make([]byte, 128)
	}
	sizes := make([]int, 4)

	before := MeasurementStats()

	// Single-packet read: 1 slot, not a full batch.
	raw.inject([]byte("one"))
	n, err := wrapped.Read(bufs, sizes, 16)
	if err != nil || n != 1 {
		t.Fatalf("single Read = (%d, %v), want (1, nil)", n, err)
	}

	// Four queued packets fill all len(bufs) slots in one Read.
	for _, p := range []string{"a", "bb", "ccc", "dddd"} {
		raw.inject([]byte(p))
	}
	n, err = wrapped.Read(bufs, sizes, 16)
	if err != nil || n != 4 {
		t.Fatalf("burst Read = (%d, %v), want (4, nil)", n, err)
	}

	after := MeasurementStats()
	if got := after.TUNReadCalls - before.TUNReadCalls; got != 2 {
		t.Fatalf("tun_read_calls delta = %d, want 2", got)
	}
	if got := after.TUNReadSlots - before.TUNReadSlots; got != 5 {
		t.Fatalf("tun_read_slots delta = %d, want 5", got)
	}
	if got := after.TUNReadBatchesFull - before.TUNReadBatchesFull; got != 1 {
		t.Fatalf("tun_read_batches_full delta = %d, want 1", got)
	}
}
