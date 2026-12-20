package wg

import (
	"fmt"
	"net/netip"
	"testing"

	"woobeat/internal/config"
)

// Scale microbenchmarks for server-mode nft rendering/signature (M3-W1 lane S).
// server.go is platform-independent (build tag lives only in server_linux.go),
// so these run on every GOOS and never invoke nft/root: they only exercise the
// pure string rendering in serverNftScriptForPeers/serverNftSignature.
// Research §4.1 predicts O(N^2) script bytes/time: one isolation drop rule per
// source peer, each carrying the O(N) destination set of all other peers.

var benchServerSink string

// benchServerPeers builds n peers, each with exactly one /32 (the typical
// server-mode shape), plus a minimal server config with no relay pairs.
func benchServerPeers(n int) (*config.Config, []config.Peer) {
	peers := make([]config.Peer, n)
	for i := 0; i < n; i++ {
		addr := netip.AddrFrom4([4]byte{10, 191, byte(i >> 8), byte(i)})
		peers[i] = config.Peer{
			Name:       fmt.Sprintf("peer-%d", i),
			AllowedIPs: config.PrefixList{netip.PrefixFrom(addr, 32)},
		}
	}
	conf := &config.Config{
		Mode:   config.ModeServer,
		Server: &config.ServerConfig{Egress: "eth0"},
	}
	return conf, peers
}

func BenchmarkServerNftScriptForPeers(b *testing.B) {
	for _, n := range []int{10, 100, 500} {
		b.Run(fmt.Sprintf("n=%d", n), func(b *testing.B) {
			conf, peers := benchServerPeers(n)
			script := serverNftScriptForPeers(conf, peers)
			if len(script) == 0 {
				b.Fatal("empty server nft script")
			}
			b.ReportAllocs()
			b.ResetTimer()
			b.ReportMetric(float64(len(script)), "script-bytes")
			for i := 0; i < b.N; i++ {
				benchServerSink = serverNftScriptForPeers(conf, peers)
			}
		})
	}
}

func BenchmarkServerNftSignature(b *testing.B) {
	for _, n := range []int{10, 100, 500} {
		b.Run(fmt.Sprintf("n=%d", n), func(b *testing.B) {
			conf, peers := benchServerPeers(n)
			sig := serverNftSignature(conf, peers)
			if len(sig) == 0 {
				b.Fatal("empty server nft signature")
			}
			b.ReportAllocs()
			b.ResetTimer()
			b.ReportMetric(float64(len(sig)), "sig-bytes")
			for i := 0; i < b.N; i++ {
				benchServerSink = serverNftSignature(conf, peers)
			}
		})
	}
}
