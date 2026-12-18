package config

import (
	"errors"
	"net/netip"
	"strings"
	"testing"
)

func TestNewMTUBounds(t *testing.T) {
	for _, n := range []int{0, 1279, 9001, -1} {
		if _, err := NewMTU(n); !errors.Is(err, ErrInvalidMTU) {
			t.Errorf("NewMTU(%d) err = %v, want wrap ErrInvalidMTU", n, err)
		}
	}
	for _, n := range []int{1280, 1420, 9000} {
		m, err := NewMTU(n)
		if err != nil {
			t.Fatalf("NewMTU(%d): %v", n, err)
		}
		if m.Int() != n {
			t.Errorf("NewMTU(%d).Int() = %d", n, m.Int())
		}
	}
}

func TestParseEndpointForms(t *testing.T) {
	cases := []struct {
		in   string
		host string
		port Port
	}{
		{"127.0.0.1:55120", "127.0.0.1", 55120},
		{"[2606:4700::1]:51820", "2606:4700::1", 51820},
		{"vpn.example.com:51820", "vpn.example.com", 51820},
	}
	for _, tc := range cases {
		ep, err := ParseEndpoint(tc.in)
		if err != nil {
			t.Fatalf("ParseEndpoint(%q): %v", tc.in, err)
		}
		if ep.Host != tc.host || ep.Port != tc.port {
			t.Errorf("ParseEndpoint(%q) = %+v, want %s:%d", tc.in, ep, tc.host, tc.port)
		}
		if ep.Addr() != tc.in {
			t.Errorf("Addr() = %q, want round-trip %q", ep.Addr(), tc.in)
		}
	}
	for _, bad := range []string{"127.0.0.1", ":51820", "host:0", "host:99999", "host:notaport"} {
		if _, err := ParseEndpoint(bad); !errors.Is(err, ErrInvalidEndpoint) {
			t.Errorf("ParseEndpoint(%q) err = %v, want wrap ErrInvalidEndpoint", bad, err)
		}
	}
}

func TestParsePortAllowZero(t *testing.T) {
	if _, err := ParsePort("0", true); err != nil {
		t.Fatalf("ParsePort(0, allowZero): %v", err)
	}
	if _, err := ParsePort("0", false); !errors.Is(err, ErrInvalidPort) {
		t.Errorf("ParsePort(0, !allowZero) err = %v", err)
	}
}

func TestPrefixListMasksAndDedups(t *testing.T) {
	list, err := NewPrefixList([]netip.Prefix{
		netip.MustParsePrefix("10.191.0.2/24"),
		netip.MustParsePrefix("10.191.0.99/24"),
	})
	if err != nil {
		t.Fatalf("NewPrefixList: %v", err)
	}
	if list.Len() != 1 || list.Prefixes()[0] != netip.MustParsePrefix("10.191.0.0/24") {
		t.Errorf("list = %v, want masked single 10.191.0.0/24", list.Prefixes())
	}
	if _, err := NewPrefixList(nil); !errors.Is(err, ErrInvalidPrefix) {
		t.Errorf("NewPrefixList(nil) err = %v", err)
	}
}

func TestPrefixListNormalizes4In6(t *testing.T) {
	list, err := NewPrefixList([]netip.Prefix{netip.MustParsePrefix("::ffff:10.0.0.0/120")})
	if err != nil {
		t.Fatalf("NewPrefixList: %v", err)
	}
	if want := netip.MustParsePrefix("10.0.0.0/24"); list.Len() != 1 || list.Prefixes()[0] != want {
		t.Errorf("list = %v, want [%v]", list.Prefixes(), want)
	}
	for _, bad := range []string{"::ffff:10.0.0.0/95", "::ffff:10.0.0.0/64"} {
		if _, err := NewPrefixList([]netip.Prefix{netip.MustParsePrefix(bad)}); !errors.Is(err, ErrInvalidPrefix) {
			t.Errorf("NewPrefixList(%s) err = %v, want wrap ErrInvalidPrefix", bad, err)
		}
	}
}

func TestAddressListNormalizes4In6(t *testing.T) {
	list, err := NewAddressList([]netip.Prefix{
		netip.MustParsePrefix("::ffff:10.0.0.0/120"),
		netip.MustParsePrefix("::ffff:10.0.0.2/128"),
	})
	if err != nil {
		t.Fatalf("NewAddressList: %v", err)
	}
	if list.Len() != 2 {
		t.Fatalf("list = %v, want 2 entries", list.Prefixes())
	}
	if got, want := list.Prefixes()[0], netip.MustParsePrefix("10.0.0.0/24"); got != want {
		t.Errorf("address[0] = %v, want %v", got, want)
	}
	if got, want := list.Prefixes()[1], netip.MustParsePrefix("10.0.0.2/32"); got != want {
		t.Errorf("address[1] = %v, want %v", got, want)
	}
	for _, bad := range []string{"::ffff:10.0.0.0/95"} {
		if _, err := NewAddressList([]netip.Prefix{netip.MustParsePrefix(bad)}); !errors.Is(err, ErrInvalidPrefix) {
			t.Errorf("NewAddressList(%s) err = %v, want wrap ErrInvalidPrefix", bad, err)
		}
	}
}

func TestAddressListKeepsHostBits(t *testing.T) {
	list, err := NewAddressList([]netip.Prefix{netip.MustParsePrefix("10.191.0.2/24")})
	if err != nil {
		t.Fatalf("NewAddressList: %v", err)
	}
	if list.Prefixes()[0] != netip.MustParsePrefix("10.191.0.2/24") {
		t.Errorf("address = %v, want host bits preserved", list.Prefixes()[0])
	}
}

func TestParseErrorsAreTyped(t *testing.T) {
	_, err := ParseYAML(mustReader(t, "interface:\n  addresses: [10.191.0.2/24]\n  private-key: AAAA\npeers:\n  - public-key: "+yPeer+"\n    allowed-ips: [10.191.0.0/24]\n"))
	if !errors.Is(err, ErrInvalidKey) {
		t.Errorf("short key err = %v, want wrap ErrInvalidKey", err)
	}
	_, err = ParseYAML(mustReader(t, "interface:\n  addresses: [10.191.0.2/24]\n  private-key: "+yPriv+"\n  mtu: 9001\npeers:\n  - public-key: "+yPeer+"\n    allowed-ips: [10.191.0.0/24]\n"))
	if !errors.Is(err, ErrInvalidMTU) {
		t.Errorf("bad MTU err = %v, want wrap ErrInvalidMTU", err)
	}
}

func TestMalformedCIDRClassifiesAsErrInvalidPrefix(t *testing.T) {
	srcs := []string{
		"interface:\n  addresses: [10.191.0.2]\n  private-key: " + yPriv + "\npeers:\n  - public-key: " + yPeer + "\n    allowed-ips: [10.191.0.0/24]\n",
		"interface:\n  addresses: [10.191.0.2/24]\n  private-key: " + yPriv + "\npeers:\n  - public-key: " + yPeer + "\n    allowed-ips: [10.0.0.0/33]\n",
	}
	for _, src := range srcs {
		if _, err := ParseYAML(mustReader(t, src)); !errors.Is(err, ErrInvalidPrefix) {
			t.Errorf("ParseYAML(%q) err = %v, want wrap ErrInvalidPrefix", src, err)
		}
	}
}

func TestPrefixesReturnsDefensiveCopy(t *testing.T) {
	list, err := NewPrefixList([]netip.Prefix{
		netip.MustParsePrefix("10.191.0.0/24"),
		netip.MustParsePrefix("198.18.77.0/24"),
	})
	if err != nil {
		t.Fatalf("NewPrefixList: %v", err)
	}
	got := list.Prefixes()
	got[0] = netip.MustParsePrefix("0.0.0.0/0")
	if list.Prefixes()[0] != netip.MustParsePrefix("10.191.0.0/24") {
		t.Errorf("Prefixes() aliased the backing slice: list is now %v", list.Prefixes())
	}
}

func TestParseCarrier(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want Carrier
	}{
		{"auto", CarrierAuto},
		{"kernel", CarrierKernel},
		{"userspace", CarrierUserspace},
		{"KERNEL", CarrierKernel},
	} {
		got, err := ParseCarrier(tc.in)
		if err != nil {
			t.Fatalf("ParseCarrier(%q): %v", tc.in, err)
		}
		if got != tc.want {
			t.Errorf("ParseCarrier(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
	for _, bad := range []string{"", "ebpf", "wireguard", "tun"} {
		if _, err := ParseCarrier(bad); !errors.Is(err, ErrInvalidCarrier) {
			t.Errorf("ParseCarrier(%q) err = %v, want ErrInvalidCarrier", bad, err)
		}
	}
}

func TestParseRuleAction(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want RuleAction
	}{
		{"direct", ActionDirect},
		{"tunnel", ActionTunnel},
		{"TUNNEL", ActionTunnel},
	} {
		got, err := ParseRuleAction(tc.in)
		if err != nil {
			t.Fatalf("ParseRuleAction(%q): %v", tc.in, err)
		}
		if got != tc.want {
			t.Errorf("ParseRuleAction(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
	for _, bad := range []string{"", "drop", "reject", "route"} {
		if _, err := ParseRuleAction(bad); !errors.Is(err, ErrInvalidAction) {
			t.Errorf("ParseRuleAction(%q) err = %v, want ErrInvalidAction", bad, err)
		}
	}
}

func TestParseDomainPattern(t *testing.T) {
	for _, tc := range []struct {
		in       string
		want     string
		wildcard bool
	}{
		{"api.example.com", "api.example.com", false},
		{"API.Example.COM.", "api.example.com", false},
		{"*.corp.example", "*.corp.example", true},
		{"*.sub.domain-1.example", "*.sub.domain-1.example", true},
	} {
		got, err := ParseDomainPattern(tc.in)
		if err != nil {
			t.Fatalf("ParseDomainPattern(%q): %v", tc.in, err)
		}
		if got.String() != tc.want || got.IsWildcard() != tc.wildcard {
			t.Errorf("ParseDomainPattern(%q) = (%q, wild=%v), want (%q, wild=%v)", tc.in, got.String(), got.IsWildcard(), tc.want, tc.wildcard)
		}
	}
	for _, bad := range []string{"", "*", "*.", "a.*.com", "foo..bar", ".example.com", "-bad.com", "bad-.com", "bad space.com", "*example.com"} {
		if _, err := ParseDomainPattern(bad); !errors.Is(err, ErrInvalidDomain) {
			t.Errorf("ParseDomainPattern(%q) err = %v, want ErrInvalidDomain", bad, err)
		}
	}
}

func TestParseProtocol(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want Protocol
	}{
		{"tcp", ProtocolTCP},
		{"udp", ProtocolUDP},
		{"TCP", ProtocolTCP},
	} {
		got, err := ParseProtocol(tc.in)
		if err != nil {
			t.Fatalf("ParseProtocol(%q): %v", tc.in, err)
		}
		if got != tc.want {
			t.Errorf("ParseProtocol(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
	for _, bad := range []string{"", "icmp", "sctp", "all"} {
		if _, err := ParseProtocol(bad); !errors.Is(err, ErrInvalidProtocol) {
			t.Errorf("ParseProtocol(%q) err = %v, want ErrInvalidProtocol", bad, err)
		}
	}
}

func TestParsePortRange(t *testing.T) {
	for _, tc := range []struct {
		in         string
		start, end Port
	}{
		{"80", 80, 80},
		{"443", 443, 443},
		{"8000-8080", 8000, 8080},
		{"1-65535", 1, 65535},
	} {
		got, err := ParsePortRange(tc.in)
		if err != nil {
			t.Fatalf("ParsePortRange(%q): %v", tc.in, err)
		}
		if got.Start != tc.start || got.End != tc.end {
			t.Errorf("ParsePortRange(%q) = %+v, want %d-%d", tc.in, got, tc.start, tc.end)
		}
	}
	for _, bad := range []string{"", "0", "0-80", "8080-8000", "65536", "80-65536", "80-90-100", "http"} {
		if _, err := ParsePortRange(bad); !errors.Is(err, ErrInvalidPort) {
			t.Errorf("ParsePortRange(%q) err = %v, want ErrInvalidPort", bad, err)
		}
	}
}

func TestNewProcessNameWrapsSentinel(t *testing.T) {
	p, err := NewProcessName(" chrome ")
	if err != nil || p != "chrome" {
		t.Fatalf("NewProcessName(chrome) = (%q, %v)", p, err)
	}
	for _, bad := range []string{"", "   ", "bad/name", "bad\nname"} {
		if _, err := NewProcessName(bad); !errors.Is(err, ErrInvalidApp) {
			t.Errorf("NewProcessName(%q) err = %v, want ErrInvalidApp", bad, err)
		}
	}
}

func mustReader(t *testing.T, s string) *strings.Reader {
	t.Helper()
	return strings.NewReader(s)
}
