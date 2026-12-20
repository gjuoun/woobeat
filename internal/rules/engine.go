package rules

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"woobeat/internal/config"
)

type ExactAppMatcher struct {
	names map[string]struct{}
}

func NewExactAppMatcher(names []config.ProcessName) *ExactAppMatcher {
	m := make(map[string]struct{}, len(names))
	for _, n := range names {
		s := strings.ToLower(strings.TrimSpace(n.String()))
		if s != "" {
			m[s] = struct{}{}
		}
	}
	return &ExactAppMatcher{names: m}
}

func (m *ExactAppMatcher) MatchApp(name config.ProcessName) bool {
	if m == nil || len(m.names) == 0 {
		return false
	}
	s := strings.ToLower(strings.TrimSpace(name.String()))
	if s == "" {
		return false
	}
	_, ok := m.names[s]
	return ok
}

type DomainMatcher struct {
	exact    map[string]struct{}
	suffixes []string
}

func NewDomainMatcher(patterns []config.DomainPattern) *DomainMatcher {
	dm := &DomainMatcher{
		exact: make(map[string]struct{}),
	}
	for _, p := range patterns {
		if p.IsWildcard() {
			dm.suffixes = append(dm.suffixes, "."+strings.ToLower(p.Suffix()))
		} else {
			dm.exact[strings.ToLower(p.String())] = struct{}{}
		}
	}
	return dm
}

func (d *DomainMatcher) Match(domain string) bool {
	if d == nil {
		return false
	}
	return d.matchNormalized(normalizeDomain(domain))
}

func (d *DomainMatcher) matchNormalized(norm string) bool {
	if d == nil || norm == "" {
		return false
	}
	if _, ok := d.exact[norm]; ok {
		return true
	}
	for _, suf := range d.suffixes {
		if len(norm) > len(suf) && strings.HasSuffix(norm, suf) {
			return true
		}
	}
	return false
}

func normalizeDomain(s string) string {
	s = strings.TrimSpace(s)
	s = strings.TrimSuffix(s, ".")
	if s == "" {
		return ""
	}
	return strings.ToLower(s)
}

type Query struct {
	DstIP   netip.Addr
	Domain  string
	App     config.ProcessName
	DstPort uint16
	Proto   config.Protocol
}

type CompiledRule struct {
	Index    int
	Action   config.RuleAction
	Domains  []config.DomainPattern
	CIDRs    []netip.Prefix
	Apps     []config.ProcessName
	Ports    []config.PortRange
	Protocol config.Protocol
}

type DomainRule struct {
	RuleIndex int
	Patterns  []config.DomainPattern
	Decision  Decision
}

type CompiledPlan struct {
	Rules          []CompiledRule
	DomainRules    []DomainRule
	CIDRRules      []CompiledRule
	L4Rules        []CompiledRule
	AppNames       []config.ProcessName
	AllowedIPs     []netip.Prefix
	PeerEndpoints  []netip.AddrPort
	HasDomainRules bool
	HasAppRules    bool
	HasL4Rules     bool
	FullTunnel     bool
}

type compiledEntry struct {
	index    int
	decision Decision
	domains  *DomainMatcher
	cidrs    *RuleSet
	apps     *ExactAppMatcher
	ports    []config.PortRange
	proto    config.Protocol
}

type Engine struct {
	entries  []compiledEntry
	fallback *RuleSet
	plan     CompiledPlan
}

func Compile(cfg *config.Config) (*Engine, error) {
	if cfg == nil {
		return nil, fmt.Errorf("rules: nil config")
	}
	var allowed []netip.Prefix
	var peerEndpoints []netip.AddrPort
	for _, p := range cfg.Peers {
		allowed = append(allowed, p.AllowedIPs.Prefixes()...)
		if !p.Endpoint.IsZero() {
			if addr, err := netip.ParseAddr(p.Endpoint.Host); err == nil {
				peerEndpoints = append(peerEndpoints, netip.AddrPortFrom(addr.Unmap(), p.Endpoint.Port.Uint16()))
			}
		}
	}
	fallback, err := New(allowed)
	if err != nil {
		return nil, err
	}

	plan := CompiledPlan{
		AllowedIPs:    fallback.Prefixes(),
		PeerEndpoints: peerEndpoints,
	}
	for _, p := range plan.AllowedIPs {
		if p.Bits() == 0 {
			plan.FullTunnel = true
			break
		}
	}

	entries := make([]compiledEntry, 0, len(cfg.Rules))
	seenApps := make(map[string]struct{})

	for i, r := range cfg.Rules {
		dec := actionToDecision(r.Action)
		e := compiledEntry{
			index:    i,
			decision: dec,
			proto:    r.Match.Protocol,
			ports:    slices.Clone(r.Match.Ports),
		}
		cr := CompiledRule{
			Index:    i,
			Action:   r.Action,
			Domains:  slices.Clone(r.Match.Domains),
			CIDRs:    r.Match.DestinationCIDR.Prefixes(),
			Apps:     slices.Clone(r.Match.Apps),
			Ports:    slices.Clone(r.Match.Ports),
			Protocol: r.Match.Protocol,
		}
		if len(r.Match.Domains) > 0 {
			e.domains = NewDomainMatcher(r.Match.Domains)
			plan.HasDomainRules = true
			plan.DomainRules = append(plan.DomainRules, DomainRule{
				RuleIndex: i,
				Patterns:  slices.Clone(r.Match.Domains),
				Decision:  dec,
			})
		}
		if len(r.Match.DestinationCIDR) > 0 {
			rs, err := New(r.Match.DestinationCIDR.Prefixes())
			if err != nil {
				return nil, fmt.Errorf("rules[%d].match.destination-cidr: %w", i, err)
			}
			e.cidrs = rs
			plan.CIDRRules = append(plan.CIDRRules, cr)
		}
		if len(r.Match.Apps) > 0 {
			e.apps = NewExactAppMatcher(r.Match.Apps)
			plan.HasAppRules = true
			for _, a := range r.Match.Apps {
				k := strings.ToLower(a.String())
				if _, dup := seenApps[k]; !dup {
					seenApps[k] = struct{}{}
					plan.AppNames = append(plan.AppNames, a)
				}
			}
		}
		if len(r.Match.Ports) > 0 || r.Match.Protocol != "" {
			plan.HasL4Rules = true
			plan.L4Rules = append(plan.L4Rules, cr)
		}
		plan.Rules = append(plan.Rules, cr)
		entries = append(entries, e)
	}

	return &Engine{
		entries:  entries,
		fallback: fallback,
		plan:     plan,
	}, nil
}

func actionToDecision(a config.RuleAction) Decision {
	if a == config.ActionTunnel {
		return Route
	}
	return Direct
}

func (e *Engine) Match(q Query) (Decision, bool) {
	if e == nil {
		return Direct, false
	}
	normDomain := normalizeDomain(q.Domain)
	for i := range e.entries {
		if e.entries[i].matchesNormalized(q, normDomain) {
			return e.entries[i].decision, true
		}
	}
	return Direct, false
}

func (e *Engine) Decide(q Query) Decision {
	if d, ok := e.Match(q); ok {
		return d
	}
	if e == nil || e.fallback == nil || !q.DstIP.IsValid() {
		return Direct
	}
	return e.fallback.Match(q.DstIP)
}

func (e *Engine) MatchDomainRule(domain string) (int, Decision, bool) {
	if e == nil {
		return -1, Direct, false
	}
	norm := normalizeDomain(domain)
	if norm == "" {
		return -1, Direct, false
	}
	for i := range e.entries {
		if e.entries[i].domains != nil && e.entries[i].domains.matchNormalized(norm) {
			return e.entries[i].index, e.entries[i].decision, true
		}
	}
	return -1, Direct, false
}

func (e *Engine) MatchDomain(domain string) (Decision, bool) {
	_, dec, ok := e.MatchDomainRule(domain)
	return dec, ok
}

func (e *Engine) DefaultTunnel() bool {
	return e != nil && e.plan.FullTunnel
}

func (e *Engine) Plan() CompiledPlan {
	if e == nil {
		return CompiledPlan{}
	}
	return e.plan
}

func (c *compiledEntry) matchesNormalized(q Query, normDomain string) bool {
	if c.domains != nil {
		if !c.domains.matchNormalized(normDomain) {
			return false
		}
	}
	if c.cidrs != nil {
		if !q.DstIP.IsValid() || c.cidrs.Match(q.DstIP) != Route {
			return false
		}
	}
	if c.apps != nil {
		if !c.apps.MatchApp(q.App) {
			return false
		}
	}
	if c.proto != "" {
		if !strings.EqualFold(string(q.Proto), string(c.proto)) {
			return false
		}
	}
	if len(c.ports) > 0 {
		if q.DstPort == 0 {
			return false
		}
		hit := false
		for _, pr := range c.ports {
			if q.DstPort >= pr.Start.Uint16() && q.DstPort <= pr.End.Uint16() {
				hit = true
				break
			}
		}
		if !hit {
			return false
		}
	}
	return true
}
