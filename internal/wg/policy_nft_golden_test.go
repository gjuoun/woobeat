package wg

import (
	"fmt"
	"net/netip"
	"os"
	"strings"
	"testing"

	"woobeat/internal/config"
	"woobeat/internal/rules"
)

// goldenFixturePlan builds a plan covering every renderRuleExpressions shape:
// domain rules on both actions, app rules, CIDR+port, L4-only, v6 CIDRs,
// a 4in6 prefix, v4+v6 peer endpoints, and DNS redirect.
func goldenFixturePlan(t *testing.T) (netip.Addr, string, rules.CompiledPlan, *config.DNSConfig) {
	t.Helper()
	src := "interface:\n" +
		"  addresses: [10.191.0.2/24]\n" +
		"  private-key: yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=\n" +
		"  carrier: kernel\n" +
		"dns:\n" +
		"  listen: 127.0.0.53:5353\n" +
		"  tunnel-upstream: [10.191.0.1:53]\n" +
		"  direct-upstream: [192.168.99.2:53]\n" +
		"  redirect: true\n" +
		"peers:\n" +
		"  - public-key: HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw=\n" +
		"    endpoint: 192.168.99.2:51820\n" +
		"    allowed-ips: [0.0.0.0/0]\n" +
		"  - public-key: HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw=\n" +
		"    endpoint: '[fd00::5]:51821'\n" +
		"    allowed-ips: [0.0.0.0/0]\n" +
		"rules:\n" +
		"  - match: {domain: [api.example.com]}\n" +
		"    action: tunnel\n" +
		"  - match: {domain: [direct.example.com]}\n" +
		"    action: direct\n" +
		"  - match: {app: [chrome]}\n" +
		"    action: direct\n" +
		"  - match: {destination-cidr: ['198.18.77.0/24', 'fd00::/8'], protocol: tcp, port: [80, '8000-8080']}\n" +
		"    action: direct\n" +
		"  - match: {protocol: udp, port: [53]}\n" +
		"    action: tunnel\n" +
		"  - match: {app: [zoom], domain: [zoom.example.com]}\n" +
		"    action: tunnel\n"
	cfg, err := config.ParseYAML(strings.NewReader(src))
	if err != nil {
		t.Fatalf("ParseYAML: %v", err)
	}
	eng, err := rules.Compile(cfg)
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	return netip.MustParseAddr("10.191.0.2"), "woobeat", eng.Plan(), cfg.DNS
}

func TestRenderNFTPolicyGolden(t *testing.T) {
	tunIP, iface, plan, dnsCfg := goldenFixturePlan(t)
	got := RenderNFTPolicy(iface, tunIP, plan, dnsCfg)
	if got != nftGoldenScript {
		for i := 0; i < len(got) && i < len(nftGoldenScript); i++ {
			if got[i] != nftGoldenScript[i] {
				t.Fatalf("script diverges at byte %d:\n got ...%q\nwant ...%q", i, got[max(0, i-40):min(i+40, len(got))], nftGoldenScript[max(0, i-40):min(i+40, len(nftGoldenScript))])
			}
		}
		t.Fatalf("script length %d != golden %d", len(got), len(nftGoldenScript))
	}
}

// TestRenderNFTPolicyPrintGolden is a dev helper to regenerate the golden
// text below when the render format is intentionally changed.
func TestRenderNFTPolicyPrintGolden(t *testing.T) {
	if os.Getenv("PRINT_GOLDEN") == "" {
		t.Skip("set PRINT_GOLDEN=1 to dump the rendered script")
	}
	tunIP, iface, plan, dnsCfg := goldenFixturePlan(t)
	fmt.Printf("===GOLDEN-BEGIN===\n%s===GOLDEN-END===\n", RenderNFTPolicy(iface, tunIP, plan, dnsCfg))
}
