//go:build linux

package wg

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"woobeat/internal/config"
	"woobeat/internal/rules"
)

func TestAppCgroupNameSanitization(t *testing.T) {
	if got := AppCgroupName(config.ProcessName("Google-Chrome")); got != "woobeat-app-google-chrome" {
		t.Errorf("got %q", got)
	}
	if got := AppCgroupName(config.ProcessName("My App")); got != "woobeat-app-my_app" {
		t.Errorf("got %q", got)
	}
}

func TestOnDNSResolveIPv6FakeCommander(t *testing.T) {
	_, eng := compileIPv6Plan(t, ipv6TestSrc)
	var recorded []string
	lp := &linuxPolicy{
		engine: &eng,
		runner: &Runner{Run: func(name string, args ...string) error {
			recorded = append(recorded, name+" "+strings.Join(args, " "))
			return nil
		}},
	}
	lp.onDNSResolve("api.example.com", rules.Route, []netip.Addr{
		netip.MustParseAddr("2606:4700:4700::1111"),
		netip.MustParseAddr("203.0.113.1"),
		netip.MustParseAddr("::ffff:192.0.2.9"),
	}, time.Minute)
	joined := strings.Join(recorded, "\n")
	wantV6 := "nft add element inet woobeat domain_r0_tunnel6 { 2606:4700:4700::1111 timeout 60s }"
	wantV4 := "nft add element inet woobeat domain_r0_tunnel { 203.0.113.1 timeout 60s, 192.0.2.9 timeout 60s }"
	for _, want := range []string{wantV6, wantV4} {
		if !strings.Contains(joined, want) {
			t.Errorf("recorded commands missing %q\n--- recorded ---\n%s", want, joined)
		}
	}
	if strings.Contains(joined, "::ffff:") {
		t.Errorf("4in6 address reached nft un-unmapped:\n%s", joined)
	}
	// No matching domain rule: observer stays silent.
	recorded = nil
	lp.onDNSResolve("unrelated.example.com", rules.Route, []netip.Addr{
		netip.MustParseAddr("2606:4700:4700::1111"),
	}, time.Minute)
	if len(recorded) != 0 {
		t.Errorf("unmatched domain produced commands: %v", recorded)
	}
}
