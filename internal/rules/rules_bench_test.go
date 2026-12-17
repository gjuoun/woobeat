package rules

import (
	"net/netip"
	"strings"
	"testing"

	"woobeat/internal/config"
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

func BenchmarkRulesEngineDecide(b *testing.B) {
	cfg, err := config.ParseYAML(strings.NewReader("interface:\n" +
		"  addresses: [10.191.0.2/24]\n" +
		"  private-key: yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=\n" +
		"dns:\n" +
		"  listen: 127.0.0.53:53\n" +
		"  tunnel-upstream: [10.191.0.1:53]\n" +
		"  direct-upstream: [192.168.99.2:53]\n" +
		"peers:\n" +
		"  - public-key: HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw=\n" +
		"    allowed-ips: [0.0.0.0/0]\n" +
		"rules:\n" +
		"  - match:\n" +
		"      domain: [api.example.com, \"*.corp.example\"]\n" +
		"    action: tunnel\n" +
		"  - match:\n" +
		"      app: [chrome, firefox, Safari]\n" +
		"    action: direct\n" +
		"  - match:\n" +
		"      destination-cidr: [198.18.77.0/24]\n" +
		"      protocol: tcp\n" +
		"      port: [80, 443, \"8000-8080\"]\n" +
		"    action: direct\n"))
	if err != nil {
		b.Fatal(err)
	}
	eng, err := Compile(cfg)
	if err != nil {
		b.Fatal(err)
	}
	queries := []Query{
		{DstIP: netip.MustParseAddr("1.2.3.4"), Domain: "git.corp.example", App: "chrome"},
		{DstIP: netip.MustParseAddr("1.2.3.4"), Domain: "news.example.org", App: "chrome"},
		{DstIP: netip.MustParseAddr("198.18.77.5"), Proto: config.ProtocolTCP, DstPort: 443, App: "curl"},
		{DstIP: netip.MustParseAddr("8.8.8.8"), App: "curl"},
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if got := eng.Decide(queries[i%len(queries)]); got != Route && got != Direct {
			b.Fatalf("unexpected decision %v", got)
		}
	}
}

func BenchmarkRulesMatchDomain(b *testing.B) {
	var sb strings.Builder
	sb.WriteString("interface:\n" +
		"  addresses: [10.191.0.2/24]\n" +
		"  private-key: yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=\n" +
		"dns:\n" +
		"  listen: 127.0.0.53:53\n" +
		"  tunnel-upstream: [10.191.0.1:53]\n" +
		"peers:\n" +
		"  - public-key: HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw=\n" +
		"    allowed-ips: [0.0.0.0/0]\n" +
		"rules:\n")
	for i := 0; i < 10; i++ {
		sb.WriteString("  - match:\n      domain: [host" + string(rune('a'+i)) + ".corp.example, \"*.zone" + string(rune('a'+i)) + ".example\"]\n    action: tunnel\n")
	}
	cfg, err := config.ParseYAML(strings.NewReader(sb.String()))
	if err != nil {
		b.Fatal(err)
	}
	eng, err := Compile(cfg)
	if err != nil {
		b.Fatal(err)
	}
	domains := []string{"hostj.corp.example", "other.example.org", "a.zonee.example", "miss.public.example"}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _ = eng.MatchDomain(domains[i%len(domains)])
	}
}
