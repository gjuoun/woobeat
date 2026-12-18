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

func TestBuildIPRuleSpecsFamily(t *testing.T) {
	plan := rules.CompiledPlan{FullTunnel: true}
	v4 := BuildIPRuleSpecs(plan)
	if len(v4) != 6 {
		t.Fatalf("v4 BuildIPRuleSpecs len = %d, want 6", len(v4))
	}
	for i, sp := range v4 {
		if sp.Family != IPFamily4 {
			t.Errorf("v4 spec[%d].Family = %d, want %d", i, sp.Family, IPFamily4)
		}
		if got := strings.Join(ipRuleArgs(sp, "add"), " "); strings.HasPrefix(got, "-6") {
			t.Errorf("v4 spec[%d] argv has -6: %q", i, got)
		}
	}
	if got := "ip " + strings.Join(ipRuleArgs(v4[0], "add"), " "); got != "ip rule add pref 5180 fwmark 0x51820 lookup main" {
		t.Errorf("first v4 argv = %q", got)
	}
	if got := "ip " + strings.Join(ipRuleArgs(v4[5], "add"), " "); got != "ip rule add pref 5185 lookup 51820" {
		t.Errorf("last v4 argv = %q", got)
	}

	both := BuildIPRuleSpecs(plan, true)
	if len(both) != 12 {
		t.Fatalf("dual-family BuildIPRuleSpecs len = %d, want 12", len(both))
	}
	for i := 0; i < 6; i++ {
		if both[i].Family != IPFamily4 || both[i].Pref != v4[i].Pref || strings.Join(both[i].Args, " ") != strings.Join(v4[i].Args, " ") {
			t.Errorf("v4 half changed at %d: %+v vs %+v", i, both[i], v4[i])
		}
	}
	for i := 6; i < 12; i++ {
		if both[i].Family != IPFamily6 {
			t.Errorf("v6 spec[%d].Family = %d, want %d", i, both[i].Family, IPFamily6)
		}
		got := strings.Join(ipRuleArgs(both[i], "add"), " ")
		if !strings.HasPrefix(got, "-6 rule add pref ") {
			t.Errorf("v6 spec[%d] argv = %q, want -6 rule add", i, got)
		}
	}
	wantV6 := []string{
		"-6 rule add pref 5180 fwmark 0x51820 lookup main",
		"-6 rule add pref 5181 fwmark 0x51821 lookup 51820",
		"-6 rule add pref 5182 fwmark 0x51822 lookup main",
		"-6 rule add pref 5183 fwmark 0x51823 lookup 51820",
		"-6 rule add pref 5184 lookup main suppress_prefixlength 0",
		"-6 rule add pref 5185 lookup 51820",
	}
	for i, want := range wantV6 {
		if got := strings.Join(ipRuleArgs(both[6+i], "add"), " "); got != want {
			t.Errorf("v6 spec[%d] = %q, want %q", i, got, want)
		}
	}
	// Non-FullTunnel emits four v4 specs and four mirrored v6 specs.
	partial := BuildIPRuleSpecs(rules.CompiledPlan{}, true)
	if len(partial) != 8 {
		t.Errorf("partial dual-family len = %d, want 8", len(partial))
	}
}

func TestRenderNFTPolicyIPv6Masquerade(t *testing.T) {
	v6Plan := rules.CompiledPlan{AllowedIPs: []netip.Prefix{netip.MustParsePrefix("::/0")}, FullTunnel: true}
	script := RenderNFTPolicy("woobeat", netip.MustParseAddr("fd00::2"), v6Plan, nil)
	for _, want := range []string{
		"oifname \"woobeat\" ip6 saddr != fd00::2 masquerade",
		"oifname != \"woobeat\" oifname != \"lo\" ip6 saddr fd00::2 masquerade",
	} {
		if !strings.Contains(script, want) {
			t.Errorf("v6 tunIP script missing %q\n%s", want, script)
		}
	}
	if strings.Contains(script, " ip saddr ") {
		t.Errorf("v6 tunIP script unexpectedly emitted v4 masquerade\n%s", script)
	}

	// v4 tunIP but a v6 prefix routed via the tunnel still renders ip6 rules.
	dualPlan := rules.CompiledPlan{
		AllowedIPs: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("fd00:191::/64")},
		FullTunnel: true,
	}
	script = RenderNFTPolicy("woobeat", netip.MustParseAddr("10.191.0.2"), dualPlan, nil)
	for _, want := range []string{
		"oifname \"woobeat\" ip saddr != 10.191.0.2 masquerade",
		"oifname \"woobeat\" ip6 saddr != { fd00:191::/64 } masquerade",
		"oifname != \"woobeat\" oifname != \"lo\" ip6 saddr { fd00:191::/64 } masquerade",
	} {
		if !strings.Contains(script, want) {
			t.Errorf("v4-tunIP + v6 allowed-ips script missing %q\n%s", want, script)
		}
	}

	// v4-only output keeps no ip6 SNAT rules.
	v4Only := RenderNFTPolicy("woobeat", netip.MustParseAddr("10.191.0.2"),
		rules.CompiledPlan{AllowedIPs: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}, FullTunnel: true}, nil)
	if strings.Contains(v4Only, "ip6 saddr") {
		t.Errorf("v4-only script emitted ip6 postrouting\n%s", v4Only)
	}

	// With the full config, a secondary tunnel IPv6 address renders SNAT too.
	cfg := &config.Config{Addresses: config.PrefixList{
		netip.MustParsePrefix("10.191.0.2/24"),
		netip.MustParsePrefix("fd00::2/64"),
	}}
	script = renderNFTPolicy("woobeat", netip.MustParseAddr("10.191.0.2"), cfg, dualPlan, nil)
	for _, want := range []string{
		"oifname \"woobeat\" ip saddr != 10.191.0.2 masquerade",
		"oifname \"woobeat\" ip6 saddr != fd00::2 masquerade",
		"oifname != \"woobeat\" oifname != \"lo\" ip6 saddr fd00::2 masquerade",
	} {
		if !strings.Contains(script, want) {
			t.Errorf("dual-address config script missing %q\n%s", want, script)
		}
	}

	// Multiple tunnel v6 addresses render as a set.
	cfgMulti := &config.Config{Addresses: config.PrefixList{
		netip.MustParsePrefix("fd00::2/64"),
		netip.MustParsePrefix("fd00::3/64"),
	}}
	script = renderNFTPolicy("woobeat", netip.MustParseAddr("fd00::2"), cfgMulti, v6Plan, nil)
	if !strings.Contains(script, "ip6 saddr != { fd00::2, fd00::3 } masquerade") {
		t.Errorf("multi v6 address set missing\n%s", script)
	}
}

func TestRenderNFTPolicyDNSRedirectFamilies(t *testing.T) {
	plan := rules.CompiledPlan{FullTunnel: true}

	v4Cfg := &config.DNSConfig{
		Listen:   config.Endpoint{Host: "127.0.0.53", Port: config.Port(5353)},
		Redirect: true,
	}
	v4Script := RenderNFTPolicy("woobeat", netip.MustParseAddr("10.191.0.2"), plan, v4Cfg)
	for _, want := range []string{
		"ip daddr 127.0.0.0/8 accept",
		"udp dport 53 dnat ip to 127.0.0.53:5353",
		"tcp dport 53 dnat ip to 127.0.0.53:5353",
	} {
		if !strings.Contains(v4Script, want) {
			t.Errorf("v4 redirect script missing %q\n%s", want, v4Script)
		}
	}
	for _, forbid := range []string{"ip6 daddr ::1", "dnat ip6 to"} {
		if strings.Contains(v4Script, forbid) {
			t.Errorf("v4 listen emitted v6 redirect %q\n%s", forbid, v4Script)
		}
	}

	v6Cfg := &config.DNSConfig{
		Listen:   config.Endpoint{Host: "::1", Port: config.Port(53)},
		Redirect: true,
	}
	v6Script := RenderNFTPolicy("woobeat", netip.MustParseAddr("fd00::2"), plan, v6Cfg)
	for _, want := range []string{
		"ip6 daddr ::1 udp dport 53 accept",
		"ip6 daddr ::1 tcp dport 53 accept",
		"udp dport 53 dnat ip6 to [::1]:53",
		"tcp dport 53 dnat ip6 to [::1]:53",
	} {
		if !strings.Contains(v6Script, want) {
			t.Errorf("v6 redirect script missing %q\n%s", want, v6Script)
		}
	}
	for _, forbid := range []string{"ip daddr 127.0.0.0/8", "dnat ip to"} {
		if strings.Contains(v6Script, forbid) {
			t.Errorf("v6 listen emitted v4 redirect %q\n%s", forbid, v6Script)
		}
	}

	dualCfg := &config.DNSConfig{
		Listen:   config.Endpoint{Host: "localhost", Port: config.Port(53)},
		Redirect: true,
	}
	dualScript := RenderNFTPolicy("woobeat", netip.MustParseAddr("10.191.0.2"), plan, dualCfg)
	for _, want := range []string{
		"ip daddr 127.0.0.0/8 accept",
		"ip6 daddr ::1 udp dport 53 accept",
		"dnat ip to localhost:53",
		"dnat ip6 to localhost:53",
	} {
		if !strings.Contains(dualScript, want) {
			t.Errorf("dual-family redirect script missing %q\n%s", want, dualScript)
		}
	}

	if dnsListenNeedsRouteLocalnet(v6Cfg) {
		t.Error("v6 DNS listen requested v4 route_localnet")
	}
	if !dnsListenNeedsRouteLocalnet(v4Cfg) {
		t.Error("127.0.0.53 DNS listen should enable v4 route_localnet")
	}
}
