package wg

import (
	"fmt"
	"net/netip"
	"testing"

	"woobeat/internal/config"
	"woobeat/internal/rules"
)

// benchDomainPattern builds a DomainPattern without depending on unexported
// fields: it goes through the public parser once per plan build (not in the
// timed loop).
func benchDomainPattern(b *testing.B, s string) config.DomainPattern {
	p, err := config.ParseDomainPattern(s)
	if err != nil {
		b.Fatalf("ParseDomainPattern(%q): %v", s, err)
	}
	return p
}

// benchPlan builds a CompiledPlan with n rules cycling through the
// expression shapes the renderer emits for each family.
func benchPlan(b *testing.B, n int) rules.CompiledPlan {
	plan := rules.CompiledPlan{
		PeerEndpoints: []netip.AddrPort{
			netip.MustParseAddrPort("192.168.99.2:51820"),
			netip.MustParseAddrPort("[fd00::5]:51821"),
		},
	}
	for i := 0; i < n; i++ {
		action := config.ActionTunnel
		if i%2 == 1 {
			action = config.ActionDirect
		}
		r := rules.CompiledRule{Index: i, Action: action}
		switch i % 4 {
		case 0: // domain rule -> v4+v6 sets + twin expressions
			r.Domains = []config.DomainPattern{benchDomainPattern(b, fmt.Sprintf("d%d.example.com", i))}
		case 1: // CIDR + port rule -> v4+v6 inline lists + th dport
			r.CIDRs = []netip.Prefix{
				netip.MustParsePrefix(fmt.Sprintf("198.18.%d.0/24", i%256)),
				netip.MustParsePrefix("fd00::/8"),
			}
			r.Ports = []config.PortRange{{Start: 80, End: 80}, {Start: 8000, End: 8080}}
			r.Protocol = config.ProtocolTCP
		case 2: // L4-only rule -> family-agnostic single expression
			r.Ports = []config.PortRange{{Start: config.Port(1000 + i), End: config.Port(1000 + i)}}
			r.Protocol = config.ProtocolUDP
		case 3: // app + domain rule -> cgroup twin
			r.Apps = []config.ProcessName{config.ProcessName(fmt.Sprintf("app%d", i))}
			r.Domains = []config.DomainPattern{benchDomainPattern(b, fmt.Sprintf("appd%d.example.com", i))}
		}
		plan.Rules = append(plan.Rules, r)
	}
	return plan
}

func benchmarkRenderNFTPolicy(b *testing.B, n int) {
	plan := benchPlan(b, n)
	tunIP := netip.MustParseAddr("10.191.0.2")
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = RenderNFTPolicy("woobeat", tunIP, plan, nil)
	}
}

func BenchmarkRenderNFTPolicyRules0(b *testing.B)   { benchmarkRenderNFTPolicy(b, 0) }
func BenchmarkRenderNFTPolicyRules10(b *testing.B)  { benchmarkRenderNFTPolicy(b, 10) }
func BenchmarkRenderNFTPolicyRules100(b *testing.B) { benchmarkRenderNFTPolicy(b, 100) }

func BenchmarkRenderRuleExpressions(b *testing.B) {
	plan := benchPlan(b, 100)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		for _, r := range plan.Rules {
			_ = renderRuleExpressions(r)
		}
	}
}

func BenchmarkDomainSetElems(b *testing.B) {
	ips := []netip.Addr{
		netip.MustParseAddr("203.0.113.10"),
		netip.MustParseAddr("::ffff:192.0.2.9"),
		netip.MustParseAddr("2606:4700:4700::1111"),
		netip.MustParseAddr("203.0.113.11"),
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _ = domainSetElems(ips, 300)
	}
}
