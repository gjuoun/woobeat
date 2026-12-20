// Package rules decides, per destination address, whether traffic goes through
// the tunnel or stays direct.
//
// The model mirrors the kernel's: a destination that matches a tunnel CIDR is
// routed, anything else is direct. Longest prefix wins, so overlapping CIDRs
// resolve the way a route table would.
package rules

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sort"

	"woobeat/internal/config"
)

// Decision is what to do with one destination.
type Decision int

const (
	// Route sends the destination through the tunnel.
	Route Decision = iota
	// Direct leaves the destination on the local path.
	Direct
)

// String returns "route", "direct", or "unknown" for an out-of-range value.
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

// ErrInvalidPrefix is returned when a rule is built from a malformed CIDR,
// so the caller can tell "bad input" from other failures with errors.Is.
var ErrInvalidPrefix = errors.New("rules: invalid prefix")

// RuleSet holds the tunnel CIDRs, longest prefix first. It is immutable
// after New: callers share it without copying.
type RuleSet struct {
	prefixes []netip.Prefix
}

// New builds a RuleSet from tunnel CIDRs (typically the union of every
// peer's AllowedIPs). Prefixes are validated, masked, de-duplicated and
// sorted longest-first. An invalid prefix is an error rather than a silent
// drop: routing surprises must be loud at construction time.
func New(cidrs []netip.Prefix) (*RuleSet, error) {
	out := make([]netip.Prefix, 0, len(cidrs))
	seen := make(map[netip.Prefix]struct{}, len(cidrs))
	for _, c := range cidrs {
		if !c.IsValid() {
			return nil, fmt.Errorf("%w: %q", ErrInvalidPrefix, c)
		}
		var p netip.Prefix
		if c.Addr().Is4In6() {
			bits := c.Bits() - 96
			if bits < 0 || bits > 32 {
				return nil, fmt.Errorf("%w: %q", ErrInvalidPrefix, c)
			}
			p = netip.PrefixFrom(c.Addr().Unmap(), bits).Masked()
		} else {
			p = c.Masked()
		}
		if _, dup := seen[p]; dup {
			continue
		}
		seen[p] = struct{}{}
		out = append(out, p)
	}
	sort.SliceStable(out, func(i, j int) bool {
		return out[i].Bits() > out[j].Bits()
	})
	return &RuleSet{prefixes: out}, nil
}

// FromPeerAllowedIPs builds a RuleSet from a peer's validated PrefixList.
func FromPeerAllowedIPs(list config.PrefixList) (*RuleSet, error) {
	return New(list.Prefixes())
}

// Len reports how many distinct tunnel CIDRs the set holds.
func (r *RuleSet) Len() int { return len(r.prefixes) }

// Prefixes returns a copy of the tunnel CIDRs, longest prefix first.
func (r *RuleSet) Prefixes() []netip.Prefix {
	return slices.Clone(r.prefixes)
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

// Match decides the path for dst. No matching CIDR means Direct, which is
// what the kernel does with an empty route table.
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
	MatchApp(config.ProcessName) bool
}

// NoopAppMatcher is the placeholder: it never matches, so every destination
// is decided by CIDR alone.
type NoopAppMatcher struct{}

// MatchApp always returns false.
func (NoopAppMatcher) MatchApp(config.ProcessName) bool { return false }
