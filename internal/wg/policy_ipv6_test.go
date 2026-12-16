package wg

import (
	"net/netip"
	"strings"
	"testing"

	"woobeat/internal/config"
	"woobeat/internal/rules"
)

func compileIPv6Plan(t *testing.T, src string) (*config.Config, rules.Engine) {
	t.Helper()
	cfg, err := config.ParseYAML(strings.NewReader(src))
	if err != nil {
		t.Fatalf("ParseYAML: %v", err)
	}
	eng, err := rules.Compile(cfg)
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	return cfg, *eng
}

var ipv6TestSrc = "interface:\n" +
	"  addresses: [10.191.0.2/24]\n" +
	"  private-key: yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=\n" +
	"  carrier: kernel\n" +
	"dns:\n" +
	"  listen: 127.0.0.53:53\n" +
	"  tunnel-upstream: [10.191.0.1:53]\n" +
	"  direct-upstream: [192.168.99.2:53]\n" +
	"  redirect: true\n" +
	"peers:\n" +
	"  - public-key: HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw=\n" +
	"    endpoint: 192.168.99.2:51820\n" +
	"    allowed-ips: [0.0.0.0/0]\n" +
	"rules:\n" +
	"  - match:\n" +
	"      domain: [api.example.com]\n" +
	"    action: tunnel\n" +
	"  - match:\n" +
	"      domain: [corp.example.com]\n" +
	"      app: [chrome]\n" +
	"    action: direct\n" +
	"  - match:\n" +
	"      destination-cidr: [2001:db8:1::/48]\n" +
	"      protocol: tcp\n" +
	"      port: [443]\n" +
	"    action: tunnel\n" +
	"  - match:\n" +
	"      destination-cidr: [198.18.77.0/24]\n" +
	"      protocol: tcp\n" +
	"      port: [80]\n" +
	"    action: direct\n"

func TestRenderNFTPolicyIPv6DomainSets(t *testing.T) {
	cfg, eng := compileIPv6Plan(t, ipv6TestSrc)
	script := RenderNFTPolicy("woobeat", netip.MustParseAddr("10.191.0.2"), eng.Plan(), cfg.DNS)

	want := []string{
		// Both domain actions get a v6 twin set (ipv6_addr, timeout).
		"set domain_r0_tunnel6 {",
		"set domain_r1_direct6 {",
		"type ipv6_addr",
		// Mirrored daddr rules for both actions.
		"ip6 daddr @domain_r0_tunnel6 meta mark set 0x51821 ct mark set 0x51821 counter accept",
		"ip daddr @domain_r0_tunnel meta mark set 0x51821 ct mark set 0x51821 counter accept",
		// App+domain direct rule: cgroup prefix per family expression.
		"socket cgroupv2 level 1 \"woobeat-app-chrome\" ip6 daddr @domain_r1_direct6 meta mark set 0x51820 ct mark set 0x51820 counter accept",
		"socket cgroupv2 level 1 \"woobeat-app-chrome\" ip daddr @domain_r1_direct meta mark set 0x51820 ct mark set 0x51820 counter accept",
		// Inline v6 CIDR mirrors, with its port suffix.
		"ip6 daddr { 2001:db8:1::/48 } tcp dport { 443 } meta mark set 0x51821 ct mark set 0x51821 counter accept",
		// v4 CIDR rule unchanged.
		"ip daddr { 198.18.77.0/24 } tcp dport { 80 } meta mark set 0x51820 ct mark set 0x51820 counter accept",
	}
	for _, w := range want {
		if !strings.Contains(script, w) {
			t.Errorf("rendered nft missing %q\n--- script ---\n%s", w, script)
		}
	}
	// The v4-only CIDR+port rule must not leak a bare v6 port rule.
	if strings.Contains(script, "        tcp dport { 80 }") {
		t.Errorf("v4-only CIDR rule leaked a family-agnostic tcp dport line\n--- script ---\n%s", script)
	}
	// v6 twin sits beside its v4 rule, ahead of the next rule's expressions.
	idxV4 := strings.Index(script, "ip daddr @domain_r0_tunnel ")
	idxV6 := strings.Index(script, "ip6 daddr @domain_r0_tunnel6 ")
	idxApp := strings.Index(script, "woobeat-app-chrome")
	if !(idxV4 > 0 && idxV6 > idxV4 && idxApp > idxV6) {
		t.Errorf("v6 rule order wrong: v4=%d v6=%d app=%d\n%s", idxV4, idxV6, idxApp, script)
	}
	if got := DomainSetName6(0, config.ActionTunnel); got != "domain_r0_tunnel6" {
		t.Errorf("DomainSetName6 = %q, want domain_r0_tunnel6", got)
	}
}

func TestDomainSetElemsIPv6(t *testing.T) {
	ips := []netip.Addr{
		netip.MustParseAddr("203.0.113.1"),
		netip.MustParseAddr("2606:4700:4700::1111"),
		netip.MustParseAddr("::ffff:192.0.2.9"), // 4in6 -> Unmap -> v4 set
		netip.MustParseAddr("2001:db8::53"),
		{}, // invalid: skipped
	}
	v4, v6 := domainSetElems(ips, 60)
	if got := strings.Join(v4, ", "); got != "203.0.113.1 timeout 60s, 192.0.2.9 timeout 60s" {
		t.Errorf("v4 elems = %q", got)
	}
	if got := strings.Join(v6, ", "); got != "2606:4700:4700::1111 timeout 60s, 2001:db8::53 timeout 60s" {
		t.Errorf("v6 elems = %q", got)
	}
	args := nftAddElementArgs(DomainSetName6(0, config.ActionTunnel), v6)
	joined := "nft " + strings.Join(args, " ")
	want := "nft add element inet woobeat domain_r0_tunnel6 { 2606:4700:4700::1111 timeout 60s, 2001:db8::53 timeout 60s }"
	if joined != want {
		t.Errorf("nft add args = %q, want %q", joined, want)
	}
}
