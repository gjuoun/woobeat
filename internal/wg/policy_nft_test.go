package wg

import (
	"errors"
	"net/netip"
	"strings"
	"testing"

	"woobeat/internal/config"
	"woobeat/internal/rules"
)

func TestRenderNFTPolicy(t *testing.T) {
	src := "interface:\n" +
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
		"      domain: [api.example.com, \"*.corp.example\"]\n" +
		"    action: tunnel\n" +
		"  - match:\n" +
		"      app: [chrome, firefox]\n" +
		"    action: direct\n" +
		"  - match:\n" +
		"      destination-cidr: [198.18.77.0/24]\n" +
		"      protocol: tcp\n" +
		"      port: [80, 443, \"8000-8080\"]\n" +
		"    action: direct\n"
	cfg, err := config.ParseYAML(strings.NewReader(src))
	if err != nil {
		t.Fatalf("ParseYAML: %v", err)
	}
	eng, err := rules.Compile(cfg)
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}

	script := RenderNFTPolicy("woobeat", netip.MustParseAddr("10.191.0.2"), eng.Plan(), cfg.DNS)

	// Verify table, dynamic timeout set, raw notrack for WG outer UDP,
	// ct mark fast path for established/related, rule ordering with ct mark save,
	// SNAT safety net, and DNS redirect.
	wantSubstrings := []string{
		"table inet woobeat {",
		"set domain_r0_tunnel {",
		"flags timeout",
		"chain raw_output {",
		"type filter hook output priority raw; policy accept;",
		"meta mark 0x51820 notrack",
		"chain raw_prerouting {",
		"ip saddr 192.168.99.2 udp sport 51820 notrack",
		"meta mark { 0x51820, 0x51821, 0x51822, 0x51823 } accept",
		"ct state established,related meta mark set ct mark accept",
		"oifname \"lo\" accept",
		"ip daddr @domain_r0_tunnel meta mark set 0x51821 ct mark set 0x51821 counter accept",
		"socket cgroupv2 level 1 \"woobeat-app-chrome\" meta mark set 0x51820 ct mark set 0x51820 counter accept",
		"socket cgroupv2 level 1 \"woobeat-app-firefox\" meta mark set 0x51820 ct mark set 0x51820 counter accept",
		"ip daddr { 198.18.77.0/24 } tcp dport { 80, 443, 8000-8080 } meta mark set 0x51820 ct mark set 0x51820 counter accept",
		"oifname \"woobeat\" ip saddr != 10.191.0.2 masquerade",
		"chain dns_redirect {",
		"meta mark { 0x51822, 0x51823 } accept",
		"dnat ip to 127.0.0.53:53",
	}
	for _, want := range wantSubstrings {
		if !strings.Contains(script, want) {
			t.Errorf("rendered nft missing %q\n--- script ---\n%s", want, script)
		}
	}

	// Verify fast-path and first-match-wins ordering:
	//   mark bypass -> ct established fast path -> domain rule 0 -> app rule 1 -> CIDR/L4 rule 2.
	idxMarkBypass := strings.Index(script, "meta mark { 0x51820, 0x51821, 0x51822, 0x51823 } accept")
	idxCTFast := strings.Index(script, "ct state established,related meta mark set ct mark accept")
	idxDomain := strings.Index(script, "@domain_r0_tunnel")
	idxApp := strings.Index(script, "woobeat-app-chrome")
	idxL4 := strings.Index(script, "198.18.77.0/24")
	if idxMarkBypass <= 0 || idxCTFast <= idxMarkBypass || idxDomain <= idxCTFast || idxApp <= idxDomain || idxL4 <= idxApp {
		t.Errorf("rule order wrong: mark=%d ct=%d domain=%d app=%d l4=%d", idxMarkBypass, idxCTFast, idxDomain, idxApp, idxL4)
	}

	// Verify ip rule specs and teardown argv.
	ipRules := BuildIPRuleSpecs(eng.Plan())
	if len(ipRules) != 6 {
		t.Fatalf("BuildIPRuleSpecs(FullTunnel) len = %d, want 6: %+v", len(ipRules), ipRules)
	}
	if ipRules[0].Pref != 5180 || ipRules[1].Pref != 5181 || ipRules[4].Pref != 5184 || ipRules[5].Pref != 5185 {
		t.Errorf("unexpected rule prefs: %+v", ipRules)
	}
	delArgv := NFTDeleteTableArgs()
	if strings.Join(delArgv, " ") != "nft delete table inet woobeat" {
		t.Errorf("NFTDeleteTableArgs = %v", delArgv)
	}
}

func TestDarwinAppRuleRejectedExplicitly(t *testing.T) {
	src := "interface:\n" +
		"  addresses: [10.191.0.2/24]\n" +
		"  private-key: yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=\n" +
		"peers:\n" +
		"  - public-key: HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw=\n" +
		"    allowed-ips: [10.191.0.0/24]\n" +
		"rules:\n" +
		"  - match:\n" +
		"      app: [chrome, Safari]\n" +
		"    action: direct\n"
	cfg, err := config.ParseYAML(strings.NewReader(src))
	if err != nil {
		t.Fatalf("ParseYAML: %v", err)
	}
	eng, err := rules.Compile(cfg)
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	err = validateDarwinPolicy(eng.Plan())
	if !errors.Is(err, ErrUnsupportedPolicy) {
		t.Fatalf("validateDarwinPolicy(app rule) = %v, want ErrUnsupportedPolicy", err)
	}
	if !strings.Contains(err.Error(), "unsupported on darwin without Network Extension") {
		t.Errorf("err = %q, want Network Extension explanation", err.Error())
	}
}
