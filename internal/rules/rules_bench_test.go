package rules

import (
	"net/netip"
	"testing"
)

// BenchmarkRulesMatch measures the library-surface matcher. Note for the
// perf report: RuleSet.Match/MatchPrefix currently have NO production
// caller (checked via rg over the repo at perf-opt Step 7); this is a cold
// library path, not the tunnel data plane. The kernel routing table does
// the real per-packet work.
func BenchmarkRulesMatch(b *testing.B) {
	rs, err := New([]netip.Prefix{
		netip.MustParsePrefix("10.191.0.0/24"),
		netip.MustParsePrefix("198.18.77.0/24"),
		netip.MustParsePrefix("1.1.1.1/32"),
	})
	if err != nil {
		b.Fatal(err)
	}
	dsts := []netip.Addr{
		netip.MustParseAddr("10.191.0.2"),  // hit, first prefix
		netip.MustParseAddr("198.18.77.9"), // hit, later prefix
		netip.MustParseAddr("192.168.1.1"), // miss -> Direct
	}
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if got := rs.Match(dsts[i%len(dsts)]); got != Route && got != Direct {
			b.Fatalf("unexpected decision %v", got)
		}
	}
}
