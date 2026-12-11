// Package rules decides, per destination address, whether traffic goes through
// the tunnel or stays direct.
//
// The model mirrors the kernel's: a destination that matches a tunnel CIDR is
// routed, anything else is direct. Longest prefix wins, so overlapping CIDRs
// resolve the way a route table would.
package rules

import (
	"net/netip"
	"sort"
)

// Decision is what to do with one destination.
type Decision int

const (
	// Route sends the destination through the tunnel.
	Route Decision = iota
	// Direct leaves the destination on the local path.
	Direct
)

func (d Decision) String() string {
	switch d {
	case Route:
		return "route"
	case Direct:
		return "direct"
	default:
		return "unknown"
	}
}

// RuleSet holds the tunnel CIDRs, longest prefix first.
type RuleSet struct {
	prefixes []netip.Prefix
}

// New builds a RuleSet from tunnel CIDRs (typically the union of every peer's
// AllowedIPs). The slice is copied and sorted by prefix length, longest first,
// and host bits are masked off.
func New(cidrs []netip.Prefix) *RuleSet {
	prefixes := make([]netip.Prefix, 0, len(cidrs))
	seen := make(map[netip.Prefix]bool, len(cidrs))
	for _, c := range cidrs {
		p := c.Masked()
		if p.Addr().Is4In6() {
			p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits())
		}
		if seen[p] {
			continue
		}
		seen[p] = true
		prefixes = append(prefixes, p)
	}
	sort.SliceStable(prefixes, func(i, j int) bool {
		return prefixes[i].Bits() > prefixes[j].Bits()
	})
	return &RuleSet{prefixes: prefixes}
}

// Len reports how many distinct tunnel CIDRs the set holds.
func (r *RuleSet) Len() int { return len(r.prefixes) }

// Prefixes returns the tunnel CIDRs, longest prefix first.
func (r *RuleSet) Prefixes() []netip.Prefix {
	out := make([]netip.Prefix, len(r.prefixes))
	copy(out, r.prefixes)
	return out
}

// MatchPrefix returns the longest tunnel CIDR containing dst.
func (r *RuleSet) MatchPrefix(dst netip.Addr) (netip.Prefix, bool) {
	if dst.Is4In6() {
		dst = dst.Unmap()
	}
	for _, p := range r.prefixes {
		if p.Contains(dst) {
			return p, true
		}
	}
	return netip.Prefix{}, false
}

// Match decides the path for dst. No matching CIDR means Direct, which is what
// the kernel does with an empty route table.
func (r *RuleSet) Match(dst netip.Addr) Decision {
	if _, ok := r.MatchPrefix(dst); ok {
		return Route
	}
	return Direct
}

// AppMatcher is the per-app hook. Desktop process-level splitting is not
// implemented this round: see docs/rules.md for why, and what a real
// implementation would need per platform.
type AppMatcher interface {
	// MatchApp reports whether the named process must use the tunnel.
	MatchApp(processName string) bool
}

// NoopAppMatcher is the placeholder: it never matches, so every destination is
// decided by CIDR alone.
type NoopAppMatcher struct{}

// MatchApp always returns false.
func (NoopAppMatcher) MatchApp(string) bool { return false }
