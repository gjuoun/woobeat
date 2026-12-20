package rules

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sort"

	"woobeat/internal/config"
)

type Decision int

const (
	Route Decision = iota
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

var ErrInvalidPrefix = errors.New("rules: invalid prefix")

type RuleSet struct {
	prefixes []netip.Prefix
}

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

func FromPeerAllowedIPs(list config.PrefixList) (*RuleSet, error) {
	return New(list.Prefixes())
}

func (r *RuleSet) Len() int { return len(r.prefixes) }

func (r *RuleSet) Prefixes() []netip.Prefix {
	return slices.Clone(r.prefixes)
}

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

func (r *RuleSet) Match(dst netip.Addr) Decision {
	if _, ok := r.MatchPrefix(dst); ok {
		return Route
	}
	return Direct
}

type AppMatcher interface {
	MatchApp(config.ProcessName) bool
}

type NoopAppMatcher struct{}

func (NoopAppMatcher) MatchApp(config.ProcessName) bool { return false }
