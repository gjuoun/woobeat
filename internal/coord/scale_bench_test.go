package coord

import (
	"crypto/sha256"
	"fmt"
	"net/netip"
	"path/filepath"
	"testing"
)

// Scale microbenchmarks for coord registry paths (M3-W1 lane S; perf §4.2):
// Authenticate (hash-indexed lookup under the read lock), cached SnapshotJSON
// vs Snapshot() defensive clone, SetNodeEndpoints incl. persist fsync, and
// SetObservedEndpointsBatch.
//
// Setup populates nodes/creds directly instead of calling Register per node:
// Register persists (MarshalIndent + file fsync + dir fsync) on every call,
// which would make benchmark *setup* O(N) fsyncs and dominate short runs.
// The paths under measurement (Authenticate/Snapshot*/SetNodeEndpoints) are
// exercised for real; only setup bypasses persistence. StatePath lives under
// b.TempDir(), removed automatically after the benchmark.

var benchCoordSink int

// benchScaleRegistry returns a registry pre-populated with n nodes named
// node-0..node-(n-1) at 10.42.x.y /32-style pool addresses, plus the raw
// sha256 credential hash for each node in registration order.
func benchScaleRegistry(b *testing.B, n int) (*Registry, [][]byte) {
	b.Helper()
	pool := netip.MustParsePrefix("10.42.0.0/16")
	server := netip.MustParseAddr("10.42.0.1")
	reg, err := NewRegistry(RegistryConfig{
		Pool:            pool,
		ServerAddr:      server,
		ServerPublicKey: "server-public-key",
		ServerEndpoint:  "203.0.113.10:51820",
		DNSSuffix:       "woobeat.test",
		StatePath:       filepath.Join(b.TempDir(), "coord-state.json"),
	})
	if err != nil {
		b.Fatalf("NewRegistry: %v", err)
	}
	// Direct population (no concurrent use yet): same fields Register would
	// have committed, minus the per-node persistState fsyncs.
	addrAt := func(i int) netip.Addr {
		v := i + 2 // skip network .0.0 and server .0.1
		return netip.AddrFrom4([4]byte{10, 42, byte(v >> 8), byte(v)})
	}
	reg.nodes = make([]nodeRecord, n)
	reg.creds = make(map[string][]byte, n)
	hashes := make([][]byte, n)
	for i := 0; i < n; i++ {
		name := fmt.Sprintf("node-%d", i)
		sum := sha256.Sum256([]byte(fmt.Sprintf("token-%d", i)))
		hash := append([]byte(nil), sum[:]...)
		hashes[i] = hash
		reg.creds[name] = hash
		reg.nodes[i] = nodeRecord{
			Name:      name,
			PublicKey: fmt.Sprintf("pub-%d", i),
			AllowedIP: addrAt(i).String(),
		}
	}
	reg.credIndex = buildCredIndex(reg.creds)
	reg.nodeIndex = buildNodeIndex(reg.nodes)
	reg.version = int64(n)
	reg.nextIP = addrAt(n)
	return reg, hashes
}

func BenchmarkAuthenticateN(b *testing.B) {
	for _, n := range []int{10, 100, 500} {
		b.Run(fmt.Sprintf("n=%d", n), func(b *testing.B) {
			reg, hashes := benchScaleRegistry(b, n)
			// Last node's credential (previously the worst case for the
			// full ConstantTimeCompare scan; now a hash-index lookup).
			cred := hashes[n-1]
			node, ok := reg.Authenticate(cred)
			if !ok || node.Name != fmt.Sprintf("node-%d", n-1) {
				b.Fatalf("Authenticate warm-up = %+v, %v", node, ok)
			}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				node, ok := reg.Authenticate(cred)
				if !ok {
					b.Fatalf("Authenticate lost node %q", node.Name)
				}
				benchCoordSink += len(node.Name)
			}
		})
	}
}

func BenchmarkSnapshotJSONN(b *testing.B) {
	for _, n := range []int{10, 100, 500} {
		b.Run(fmt.Sprintf("n=%d", n), func(b *testing.B) {
			reg, _ := benchScaleRegistry(b, n)
			// Warm the per-version JSON cache once, outside the timer:
			// this benchmark measures the steady-state cache-hit path
			// (lock + return cached bytes), not first-build Marshal.
			etag, body, err := reg.SnapshotJSON()
			if err != nil || etag == "" || len(body) == 0 {
				b.Fatalf("SnapshotJSON warm-up etag=%q len=%d err=%v", etag, len(body), err)
			}
			b.ReportAllocs()
			b.ResetTimer()
			b.ReportMetric(float64(len(body)), "bytes")
			for i := 0; i < b.N; i++ {
				_, body, err := reg.SnapshotJSON()
				if err != nil {
					b.Fatalf("SnapshotJSON: %v", err)
				}
				benchCoordSink += len(body)
			}
		})
	}
}

func BenchmarkSnapshotCloneN(b *testing.B) {
	for _, n := range []int{10, 100, 500} {
		b.Run(fmt.Sprintf("n=%d", n), func(b *testing.B) {
			reg, _ := benchScaleRegistry(b, n)
			if got := len(reg.Snapshot().Peers); got != n {
				b.Fatalf("Snapshot().Peers = %d, want %d", got, n)
			}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				benchCoordSink += len(reg.Snapshot().Peers)
			}
		})
	}
}

// BenchmarkEndpointUpdatePersistN measures one changing SetNodeEndpoints call
// end to end: full clone + compact state persist + file fsync + dir fsync
// (fsync now runs outside the registry read/write lock). The result is
// therefore DISK-DEPENDENT
// (fsync latency of b.TempDir()'s filesystem); compare only same-machine,
// same-disk runs, and keep -benchtime small (the runner pins -benchtime=20x
// -count=1). Each iteration uses a fresh port so the set always changes and
// the persist path is never short-circuited by the no-change early return.
func BenchmarkEndpointUpdatePersistN(b *testing.B) {
	for _, n := range []int{10, 100} {
		b.Run(fmt.Sprintf("n=%d", n), func(b *testing.B) {
			reg, _ := benchScaleRegistry(b, n)
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				ep := fmt.Sprintf("203.0.113.5:%d", 40000+(i%8192))
				changed, err := reg.SetNodeEndpoints("node-0", []string{ep})
				if err != nil {
					b.Fatalf("SetNodeEndpoints: %v", err)
				}
				if !changed {
					b.Fatalf("iteration %d: endpoint set unexpectedly unchanged", i)
				}
				benchCoordSink++
			}
		})
	}
}

// BenchmarkObservedEndpointsBatchN measures one changing batch update across
// all nodes: one full clone + one compact state persist/fsync, replacing N
// per-node persists. Disk-dependent like BenchmarkEndpointUpdatePersistN.
func BenchmarkObservedEndpointsBatchN(b *testing.B) {
	for _, n := range []int{10, 100} {
		b.Run(fmt.Sprintf("n=%d", n), func(b *testing.B) {
			reg, _ := benchScaleRegistry(b, n)
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				ep := fmt.Sprintf("203.0.113.5:%d", 40000+(i%8192))
				updates := make(map[string][]string, n)
				for j := 0; j < n; j++ {
					updates[fmt.Sprintf("node-%d", j)] = []string{ep}
				}
				changed, errs, err := reg.SetObservedEndpointsBatch(updates)
				if err != nil {
					b.Fatalf("SetObservedEndpointsBatch: %v", err)
				}
				if len(errs) != 0 {
					b.Fatalf("SetObservedEndpointsBatch errs: %v", errs)
				}
				if !changed {
					b.Fatalf("iteration %d: batch unexpectedly unchanged", i)
				}
				benchCoordSink++
			}
		})
	}
}
