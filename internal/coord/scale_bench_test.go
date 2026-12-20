package coord

import (
	"crypto/sha256"
	"fmt"
	"net/netip"
	"path/filepath"
	"testing"
)

var benchCoordSink int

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
	addrAt := func(i int) netip.Addr {
		v := i + 2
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
