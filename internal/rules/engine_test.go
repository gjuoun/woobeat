package rules

import (
	"net/netip"
	"strings"
	"testing"

	"woobeat/internal/config"
)

const (
	testPriv = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk="
	testPeer = "HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw="
)

func mustCompile(t *testing.T, yamlSrc string) *Engine {
	t.Helper()
	cfg, err := config.ParseYAML(strings.NewReader(yamlSrc))
	if err != nil {
		t.Fatalf("ParseYAML: %v", err)
	}
	eng, err := Compile(cfg)
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	return eng
}

func TestExactAppMatcher(t *testing.T) {
	m := NewExactAppMatcher([]config.ProcessName{"chrome", "Safari"})
	if !m.MatchApp("chrome") {
		t.Error("expected chrome match")
	}
	if !m.MatchApp("CHROME") {
		t.Error("expected case-insensitive CHROME match")
	}
	if !m.MatchApp("safari") {
		t.Error("expected case-insensitive safari match")
	}
	if m.MatchApp("curl") {
		t.Error("unexpected curl match")
	}
	if m.MatchApp("") {
		t.Error("unexpected empty match")
	}
}

func TestDomainMatcherBoundaries(t *testing.T) {
	pExact, err := config.ParseDomainPattern("api.example.com")
	if err != nil {
		t.Fatal(err)
	}
	pWild, err := config.ParseDomainPattern("*.example.com")
	if err != nil {
		t.Fatal(err)
	}
	dm := NewDomainMatcher([]config.DomainPattern{pExact, pWild})

	cases := []struct {
		domain string
		want   bool
	}{
		{"api.example.com", true},
		{"API.EXAMPLE.COM.", true},
		{"a.example.com", true},
		{"a.b.example.com", true},
		{"a.b.example.com.", true},
		{"notexample.com", false},
		{"example.com", false},
		{"example.com.evil.org", false},
		{"", false},
	}
	for _, tc := range cases {
		if got := dm.Match(tc.domain); got != tc.want {
			t.Errorf("Match(%q) = %v, want %v", tc.domain, got, tc.want)
		}
	}
}

func TestEngineBrowserDirectWithDomainOverride(t *testing.T) {
	eng := mustCompile(t, `interface:
  addresses: [10.191.0.2/24]
  private-key: `+testPriv+`
dns:
  listen: 127.0.0.53:53
  tunnel-upstream: [10.191.0.1:53]
  direct-upstream: [192.168.99.2:53]
peers:
  - public-key: `+testPeer+`
    allowed-ips: [0.0.0.0/0]
rules:
  - match:
      domain: [api.example.com, "*.corp.example"]
    action: tunnel
  - match:
      app: [chrome, firefox, Safari]
    action: direct
  - match:
      destination-cidr: [198.18.77.0/24]
      protocol: tcp
      port: [80, 443, "8000-8080"]
    action: direct
`)

	// Domain rule precedes browser rule: chrome hitting api.example.com -> Route.
	if got := eng.Decide(Query{
		DstIP:  netip.MustParseAddr("1.2.3.4"),
		Domain: "api.example.com",
		App:    "chrome",
	}); got != Route {
		t.Errorf("chrome + api.example.com = %v, want Route", got)
	}
	// Wildcard domain from chrome -> Route.
	if got := eng.Decide(Query{
		DstIP:  netip.MustParseAddr("1.2.3.4"),
		Domain: "git.corp.example.",
		App:    "chrome",
	}); got != Route {
		t.Errorf("chrome + git.corp.example = %v, want Route", got)
	}
	// Browser hitting other domain -> Direct.
	if got := eng.Decide(Query{
		DstIP:  netip.MustParseAddr("1.2.3.4"),
		Domain: "news.ycombinator.com",
		App:    "chrome",
	}); got != Direct {
		t.Errorf("chrome + news = %v, want Direct", got)
	}
	// Non-browser hitting other IP -> falls back to AllowedIPs (0.0.0.0/0 -> Route).
	if got := eng.Decide(Query{
		DstIP: netip.MustParseAddr("1.2.3.4"),
		App:   "curl",
	}); got != Route {
		t.Errorf("curl fallback = %v, want Route", got)
	}
	// L4 + CIDR AND rule: TCP 8080 inside 198.18.77.0/24 -> Direct.
	if got := eng.Decide(Query{
		DstIP:   netip.MustParseAddr("198.18.77.5"),
		Proto:   config.ProtocolTCP,
		DstPort: 8080,
		App:     "curl",
	}); got != Direct {
		t.Errorf("198.18.77.5 tcp/8080 = %v, want Direct", got)
	}
	// Same CIDR & port but UDP -> fails AND, falls back to Route.
	if got := eng.Decide(Query{
		DstIP:   netip.MustParseAddr("198.18.77.5"),
		Proto:   config.ProtocolUDP,
		DstPort: 8080,
		App:     "curl",
	}); got != Route {
		t.Errorf("198.18.77.5 udp/8080 = %v, want Route", got)
	}

	// MatchDomain helper for split DNS.
	if d, ok := eng.MatchDomain("sub.corp.example"); !ok || d != Route {
		t.Errorf("MatchDomain(sub.corp.example) = (%v, %v), want (Route, true)", d, ok)
	}
	if _, ok := eng.MatchDomain("other.example"); ok {
		t.Errorf("MatchDomain(other.example) unexpectedly matched")
	}

	plan := eng.Plan()
	if !plan.HasDomainRules || !plan.HasAppRules || !plan.HasL4Rules || !plan.FullTunnel {
		t.Errorf("unexpected CompiledPlan flags: %+v", plan)
	}
	if len(plan.AppNames) != 3 {
		t.Errorf("len(plan.AppNames) = %d, want 3", len(plan.AppNames))
	}
}

func TestEngineReverseBrowserOnlyTunnel(t *testing.T) {
	eng := mustCompile(t, `interface:
  addresses: [10.191.0.2/24]
  private-key: `+testPriv+`
peers:
  - public-key: `+testPeer+`
    allowed-ips: [10.191.0.0/24]
rules:
  - match:
      app: [chrome, firefox, Safari]
    action: tunnel
  - match:
      destination-cidr: [0.0.0.0/0]
    action: direct
`)

	if got := eng.Decide(Query{DstIP: netip.MustParseAddr("1.1.1.1"), App: "chrome"}); got != Route {
		t.Errorf("chrome = %v, want Route", got)
	}
	if got := eng.Decide(Query{DstIP: netip.MustParseAddr("10.191.0.1"), App: "curl"}); got != Direct {
		t.Errorf("curl matched 0.0.0.0/0 direct rule = %v, want Direct", got)
	}
	plan := eng.Plan()
	if plan.FullTunnel {
		t.Errorf("expected FullTunnel=false for 10.191.0.0/24")
	}
}

func TestEngineFallbackWithoutRules(t *testing.T) {
	eng := mustCompile(t, `interface:
  addresses: [10.191.0.2/24]
  private-key: `+testPriv+`
peers:
  - public-key: `+testPeer+`
    allowed-ips: [10.191.0.0/24]
`)
	if got := eng.Decide(Query{DstIP: netip.MustParseAddr("10.191.0.1")}); got != Route {
		t.Errorf("10.191.0.1 = %v, want Route", got)
	}
	if got := eng.Decide(Query{DstIP: netip.MustParseAddr("1.1.1.1")}); got != Direct {
		t.Errorf("1.1.1.1 = %v, want Direct", got)
	}
}
