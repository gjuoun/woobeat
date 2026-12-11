package rules

import (
	"net/netip"
	"testing"
)

func mustPrefixes(t *testing.T, cidrs ...string) []netip.Prefix {
	t.Helper()
	out := make([]netip.Prefix, 0, len(cidrs))
	for _, c := range cidrs {
		p, err := netip.ParsePrefix(c)
		if err != nil {
			t.Fatalf("bad test CIDR %q: %v", c, err)
		}
		out = append(out, p)
	}
	return out
}

func TestMatchRoutesTunnelCIDRs(t *testing.T) {
	rs := New(mustPrefixes(t, "10.191.0.0/24", "198.18.77.0/24"))
	cases := []struct {
		dst  string
		want Decision
	}{
		{"10.191.0.1", Route},
		{"10.191.0.254", Route},
		{"198.18.77.9", Route},
		{"10.191.1.1", Direct}, // one bit outside the tunnel CIDR
		{"1.1.1.1", Direct},    // no match at all
		{"192.168.1.1", Direct},
	}
	for _, tc := range cases {
		if got := rs.Match(netip.MustParseAddr(tc.dst)); got != tc.want {
			t.Errorf("Match(%s) = %v, want %v", tc.dst, got, tc.want)
		}
	}
}

func TestMatchDefaultsToDirect(t *testing.T) {
	rs := New(nil)
	if got := rs.Match(netip.MustParseAddr("10.0.0.1")); got != Direct {
		t.Errorf("empty RuleSet Match = %v, want Direct (kernel semantics: no route means direct)", got)
	}
}

func TestLongestPrefixWins(t *testing.T) {
	rs := New(mustPrefixes(t, "10.0.0.0/8", "10.191.0.0/24", "10.191.0.128/25"))
	p, ok := rs.MatchPrefix(netip.MustParseAddr("10.191.0.200"))
	if !ok {
		t.Fatal("MatchPrefix(10.191.0.200) = no match, want /25")
	}
	if want := netip.MustParsePrefix("10.191.0.128/25"); p != want {
		t.Errorf("MatchPrefix = %v, want %v (longest prefix)", p, want)
	}
	if got := rs.Match(netip.MustParseAddr("10.191.0.200")); got != Route {
		t.Errorf("Match = %v, want Route", got)
	}
	if _, ok := rs.MatchPrefix(netip.MustParseAddr("11.0.0.1")); ok {
		t.Error("MatchPrefix(11.0.0.1) matched, want no match")
	}
}

func TestIPv6Prefixes(t *testing.T) {
	rs := New(mustPrefixes(t, "fd00:191::/64"))
	if got := rs.Match(netip.MustParseAddr("fd00:191::1")); got != Route {
		t.Errorf("Match(fd00:191::1) = %v, want Route", got)
	}
	if got := rs.Match(netip.MustParseAddr("2001:db8::1")); got != Direct {
		t.Errorf("Match(2001:db8::1) = %v, want Direct", got)
	}
}

func TestLenAndPrefixes(t *testing.T) {
	rs := New(mustPrefixes(t, "10.191.0.0/24", "198.18.77.0/24"))
	if rs.Len() != 2 {
		t.Errorf("Len = %d, want 2", rs.Len())
	}
	if got := rs.Prefixes(); len(got) != 2 {
		t.Errorf("Prefixes = %v, want 2", got)
	}
}

func TestAppMatcherStubNeverMatches(t *testing.T) {
	var m AppMatcher = NoopAppMatcher{}
	if m.MatchApp("Safari") {
		t.Error("NoopAppMatcher matched Safari, want per-app matching to stay unimplemented this round")
	}
	if m.MatchApp("") {
		t.Error("NoopAppMatcher matched an empty process name")
	}
}

func TestDecisionString(t *testing.T) {
	if got := Route.String(); got != "route" {
		t.Errorf("Route.String() = %q", got)
	}
	if got := Direct.String(); got != "direct" {
		t.Errorf("Direct.String() = %q", got)
	}
}
