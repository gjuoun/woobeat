package wg

import (
	"net/netip"
	"reflect"
	"testing"
)

func addrs(ss ...string) []netip.Addr {
	out := make([]netip.Addr, 0, len(ss))
	for _, s := range ss {
		out = append(out, netip.MustParseAddr(s))
	}
	return out
}

func addrPorts(ss ...string) []netip.AddrPort {
	out := make([]netip.AddrPort, 0, len(ss))
	for _, s := range ss {
		out = append(out, netip.MustParseAddrPort(s))
	}
	return out
}

func TestEndpointCandidates(t *testing.T) {
	tests := []struct {
		name string
		ips  []netip.Addr
		port int
		want []netip.AddrPort
	}{
		{
			name: "filters loopback",
			ips:  addrs("127.0.0.1", "::1", "10.0.0.2"),
			port: 51820,
			want: addrPorts("10.0.0.2:51820"),
		},
		{
			name: "filters unspecified",
			ips:  addrs("0.0.0.0", "::", "10.0.0.2"),
			port: 51820,
			want: addrPorts("10.0.0.2:51820"),
		},
		{
			name: "filters multicast",
			ips:  addrs("224.0.0.1", "ff02::1", "192.168.1.10"),
			port: 51820,
			want: addrPorts("192.168.1.10:51820"),
		},
		{
			name: "filters link-local v4 and v6",
			ips:  addrs("169.254.1.2", "fe80::1", "2001:db8::1", "172.16.0.5"),
			port: 51820,
			want: addrPorts("172.16.0.5:51820", "[2001:db8::1]:51820"),
		},
		{
			name: "zero port returns nil",
			ips:  addrs("10.0.0.2"),
			port: 0,
			want: nil,
		},
		{
			name: "negative port returns nil",
			ips:  addrs("10.0.0.2"),
			port: -1,
			want: nil,
		},
		{
			name: "dedupes and sorts deterministically",
			ips:  addrs("10.0.0.20", "10.0.0.2", "10.0.0.20", "fd00::20", "fd00::2"),
			port: 51820,
			want: addrPorts("10.0.0.20:51820", "10.0.0.2:51820", "[fd00::20]:51820", "[fd00::2]:51820"),
		},
		{
			name: "unmaps ipv4-in-ipv6",
			ips:  addrs("::ffff:10.0.0.7"),
			port: 51820,
			want: addrPorts("10.0.0.7:51820"),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := EndpointCandidates(tt.ips, tt.port)
			if !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("EndpointCandidates(%v, %d) = %v, want %v", tt.ips, tt.port, got, tt.want)
			}
		})
	}
}

func TestParseListenPort(t *testing.T) {
	tests := []struct {
		name string
		get  string
		want int
	}{
		{
			name: "normal",
			get:  "private_key=deadbeef\nlisten_port=51820\npublic_key=abcd\n",
			want: 51820,
		},
		{
			name: "missing",
			get:  "private_key=deadbeef\npublic_key=abcd\n",
			want: 0,
		},
		{
			name: "invalid",
			get:  "listen_port=not-a-port\n",
			want: 0,
		},
		{
			name: "zero",
			get:  "listen_port=0\n",
			want: 0,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := parseListenPort(tt.get); got != tt.want {
				t.Fatalf("parseListenPort(%q) = %d, want %d", tt.get, got, tt.want)
			}
		})
	}
}
