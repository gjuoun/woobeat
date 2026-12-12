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

func mustReader(t *testing.T, s string) *strings.Reader {
	t.Helper()
	return strings.NewReader(s)
}
