package wg

import (
	"net/netip"
	"sort"
)

var (
	linkLocalV4 = netip.MustParsePrefix("169.254.0.0/16")
	linkLocalV6 = netip.MustParsePrefix("fe80::/10")
)

// EndpointCandidates filters local interface addresses down to advertiseable
// unicast endpoints and attaches the live WireGuard listen port. Unspecified,
// multicast, loopback, and link-local addresses are dropped; results are
// de-duplicated and sorted by string for deterministic reporting diffs.
func EndpointCandidates(ips []netip.Addr, port int) []netip.AddrPort {
	if port <= 0 || port > 65535 {
		return nil
	}
	seen := make(map[netip.AddrPort]struct{}, len(ips))
	for _, ip := range ips {
		if !ip.IsValid() {
			continue
		}
		ip = ip.Unmap()
		if ip.IsUnspecified() || ip.IsMulticast() || ip.IsLoopback() {
			continue
		}
		if linkLocalV4.Contains(ip) || linkLocalV6.Contains(ip) {
			continue
		}
		seen[netip.AddrPortFrom(ip, uint16(port))] = struct{}{}
	}
	if len(seen) == 0 {
		return nil
	}
	out := make([]netip.AddrPort, 0, len(seen))
	for ep := range seen {
		out = append(out, ep)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].String() < out[j].String() })
	return out
}
