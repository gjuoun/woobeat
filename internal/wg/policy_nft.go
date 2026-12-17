package wg

import (
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	"woobeat/internal/config"
	"woobeat/internal/rules"
)

// NFTTableName is the single inet nftables table owned by woobeat on Linux.
const NFTTableName = "woobeat"

// ErrUnsupportedPolicy is returned when a config asks for a policy feature
// unavailable on the current OS (e.g., per-app rules on darwin).
var ErrUnsupportedPolicy = errors.New("unsupported policy on this platform")

// validateDarwinPolicy rejects per-app rules loudly on macOS rather than
// silently falling back to direct traffic.
func validateDarwinPolicy(plan rules.CompiledPlan) error {
	if plan.HasAppRules {
		return fmt.Errorf("%w: app rules are unsupported on darwin without Network Extension", ErrUnsupportedPolicy)
	}
	return nil
}

// AppCgroupName returns the deterministic cgroup v2 directory name under
// /sys/fs/cgroup for a process name.
func AppCgroupName(app config.ProcessName) string {
	s := strings.ToLower(strings.TrimSpace(app.String()))
	var b strings.Builder
	b.Grow(len("woobeat-app-") + len(s))
	b.WriteString("woobeat-app-")
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	return b.String()
}

// DomainSetName returns the nftables IPv4 timeout set name for rule idx.
func DomainSetName(ruleIndex int, action config.RuleAction) string {
	return "domain_r" + strconv.Itoa(ruleIndex) + "_" + string(action)
}

// DomainSetName6 returns the IPv6 counterpart of DomainSetName: the same
// per-rule domain set with a "6" suffix (e.g. domain_r0_tunnel6), holding
// ipv6_addr elements in the same inet table.
func DomainSetName6(ruleIndex int, action config.RuleAction) string {
	return DomainSetName(ruleIndex, action) + "6"
}

// nftAddElementArgs returns the argv after "nft" for one atomic
// `add element` against a woobeat dynamic set.
func nftAddElementArgs(setName string, elems []string) []string {
	return []string{"add", "element", "inet", NFTTableName, setName, "{ " + strings.Join(elems, ", ") + " }"}
}

// domainSetElems formats observer answers as nft timeout elements grouped
// by destination family. Classification follows dns.ExtractAnswerIPs:
// every address is Unmap()ed first, so a 4in6 address (Is6 and Is4In6)
// lands in the IPv4 set as a plain IPv4 literal, while a pure IPv6 address
// lands in the IPv6 set. Zone (never present in DNS answers) is stripped so
// no "%zone" reaches nft syntax.
func domainSetElems(ips []netip.Addr, secs int) (v4Elems, v6Elems []string) {
	for _, ip := range ips {
		if !ip.IsValid() {
			continue
		}
		u := ip.Unmap().WithZone("")
		elem := u.String() + " timeout " + strconv.Itoa(secs) + "s"
		switch {
		case u.Is4():
			v4Elems = append(v4Elems, elem)
		case u.Is6():
			v6Elems = append(v6Elems, elem)
		}
	}
	return v4Elems, v6Elems
}

// IPRuleSpec describes one `ip rule` entry installed by Linux policy routing.
type IPRuleSpec struct {
	Pref int
	Args []string // arguments after `ip rule add|del pref <Pref>`
}

// BuildIPRuleSpecs constructs the ordered Linux `ip rule` policy chain:
//   - pref 5180: fwmark 0x51820 lookup main        (WG outer packets + direct-marked flows)
//   - pref 5181: fwmark 0x51821 lookup 51820       (tunnel-marked flows)
//   - pref 5182: fwmark 0x51822 lookup main        (split DNS direct-upstream queries)
//   - pref 5183: fwmark 0x51823 lookup 51820       (split DNS tunnel-upstream queries)
//   - pref 5184: lookup main suppress_prefixlength 0  (only when FullTunnel 0.0.0.0/0)
//   - pref 5185: lookup 51820                         (only when FullTunnel 0.0.0.0/0)
func BuildIPRuleSpecs(plan rules.CompiledPlan) []IPRuleSpec {
	table := fmt.Sprintf("%d", PolicyRouteTable)
	specs := []IPRuleSpec{
		{Pref: 5180, Args: []string{"fwmark", fmt.Sprintf("0x%x", FirewallMarkDirect), "lookup", "main"}},
		{Pref: 5181, Args: []string{"fwmark", fmt.Sprintf("0x%x", FirewallMarkTunnel), "lookup", table}},
		{Pref: 5182, Args: []string{"fwmark", fmt.Sprintf("0x%x", FirewallMarkDNSDirect), "lookup", "main"}},
		{Pref: 5183, Args: []string{"fwmark", fmt.Sprintf("0x%x", FirewallMarkDNSTunnel), "lookup", table}},
	}
	if plan.FullTunnel {
		specs = append(specs,
			IPRuleSpec{Pref: 5184, Args: []string{"lookup", "main", "suppress_prefixlength", "0"}},
			IPRuleSpec{Pref: 5185, Args: []string{"lookup", table}},
		)
	}
	return specs
}

// NFTDeleteTableArgs returns the argv that removes woobeat's nftables table atomically.
func NFTDeleteTableArgs() []string {
	return []string{"nft", "delete", "table", "inet", NFTTableName}
}

// Pre-rendered firewall-mark literals. FirewallMark* are compile-time
// constants, so rendering the hex (and the repeated "meta mark set ... ct
// mark set ..." tail) once at init removes per-rule fmt work from
// RenderNFTPolicy without changing the emitted text.
const (
	markHexDirect    = "0x51820"
	markHexTunnel    = "0x51821"
	markHexDNSDirect = "0x51822"
	markHexDNSTunnel = "0x51823"
)

var (
	// markSet{Direct,Tunnel} is the " meta mark set 0xXXXXX ct mark set
	// 0xXXXXX" fragment appended to every rule expression, built once instead
	// of formatted per rule.
	markSetDirect = " meta mark set " + markHexDirect + " ct mark set " + markHexDirect
	markSetTunnel = " meta mark set " + markHexTunnel + " ct mark set " + markHexTunnel

	// Compile-time guards: the pre-rendered literals must track the
	// FirewallMark* constants in carrier.go (a changed mark breaks the build).
	_ [FirewallMarkDirect - 0x51820 + 1]byte
	_ [FirewallMarkTunnel - 0x51821 + 1]byte
	_ [FirewallMarkDNSDirect - 0x51822 + 1]byte
	_ [FirewallMarkDNSTunnel - 0x51823 + 1]byte
)

// writeUint16 appends p's decimal form to b, avoiding the reflection cost of
// fmt.Fprintf(&b, "%d", p) on the per-rule hot path.
func writeUint16(b *strings.Builder, p uint16) {
	b.WriteString(strconv.Itoa(int(p)))
}

// RenderNFTPolicy renders a complete atomic nftables ruleset for `table inet woobeat`.
//
// Fast-path design:
//   - `raw_output` / `raw_prerouting`: mark WireGuard outer encrypted UDP packets
//     (`meta mark 0x51820` on TX, peer endpoints on RX) `notrack` so they bypass
//     nf_conntrack completely.
//   - `output` (route/mangle): established/related connections restore their
//     first-packet decision from `ct mark` in O(1), skipping all domain-set,
//     cgroupv2, CIDR, and L4 lookups on steady-state packets. New connections
//     evaluate rules in strict declaration order (first-match-wins) and persist
//     the chosen mark into `ct mark`.
func RenderNFTPolicy(iface string, tunIP netip.Addr, plan rules.CompiledPlan, dnsCfg *config.DNSConfig) string {
	var b strings.Builder
	// Pre-size for the static chains plus a per-rule estimate; exact size is
	// not required, Grow just avoids repeated reallocation at 100+ rules.
	b.Grow(1024 + len(plan.Rules)*384)
	b.WriteString("table inet ")
	b.WriteString(NFTTableName)
	b.WriteString(" {\n")

	// 1. Dynamic timeout sets for domain rules: an IPv4 set and its IPv6
	//    counterpart per rule, both populated by the DNS observer.
	for _, r := range plan.Rules {
		if len(r.Domains) == 0 {
			continue
		}
		b.WriteString("    set ")
		b.WriteString(DomainSetName(r.Index, r.Action))
		b.WriteString(" {\n        type ipv4_addr\n        flags timeout\n    }\n")
		b.WriteString("    set ")
		b.WriteString(DomainSetName6(r.Index, r.Action))
		b.WriteString(" {\n        type ipv6_addr\n        flags timeout\n    }\n")
	}

	// 2. Raw hooks: bypass conntrack for WireGuard outer encrypted UDP traffic.
	//    At priority raw (-300), only sockets carrying SO_MARK=0x51820 (wireguard.ko)
	//    have that mark; app flows marked later in mangle (-150) stay tracked for SNAT.
	b.WriteString("    chain raw_output {\n")
	b.WriteString("        type filter hook output priority raw; policy accept;\n")
	b.WriteString("        meta mark ")
	b.WriteString(markHexDirect)
	b.WriteString(" notrack\n")
	b.WriteString("    }\n")

	// Pre-rendered mark constants: FirewallMark* are compile-time constants, so
	// the hex suffix strings are built once per render instead of per rule.
	var v4Peers, v6Peers []netip.AddrPort
	for _, ep := range plan.PeerEndpoints {
		if !ep.IsValid() {
			continue
		}
		if ep.Addr().Unmap().Is4() {
			v4Peers = append(v4Peers, ep)
		} else if ep.Addr().Is6() {
			v6Peers = append(v6Peers, ep)
		}
	}
	if len(v4Peers)+len(v6Peers) > 0 {
		b.WriteString("    chain raw_prerouting {\n")
		b.WriteString("        type filter hook prerouting priority raw; policy accept;\n")
		for _, ep := range v4Peers {
			b.WriteString("        ip saddr ")
			b.WriteString(ep.Addr().Unmap().String())
			b.WriteString(" udp sport ")
			writeUint16(&b, ep.Port())
			b.WriteString(" notrack\n")
		}
		for _, ep := range v6Peers {
			b.WriteString("        ip6 saddr ")
			b.WriteString(ep.Addr().String())
			b.WriteString(" udp sport ")
			writeUint16(&b, ep.Port())
			b.WriteString(" notrack\n")
		}
		b.WriteString("    }\n")
	}

	// 3. Output route/mangle chain: O(1) fast path for marked & established flows;
	//    ordered first-match-wins evaluation on new connections only.
	b.WriteString("    chain output {\n")
	b.WriteString("        type route hook output priority mangle; policy accept;\n")
	b.WriteString("        meta mark { ")
	b.WriteString(markHexDirect)
	b.WriteString(", ")
	b.WriteString(markHexTunnel)
	b.WriteString(", ")
	b.WriteString(markHexDNSDirect)
	b.WriteString(", ")
	b.WriteString(markHexDNSTunnel)
	b.WriteString(" } accept\n")
	b.WriteString("        ct state established,related meta mark set ct mark accept\n")
	b.WriteString("        oifname \"lo\" accept\n")

	// When DNS redirect is active, let unmarked port-53 traffic pass mangle unmarked
	// so dstnat captures it (even for apps whose normal traffic is direct).
	if dnsCfg != nil && dnsCfg.Redirect {
		b.WriteString("        udp dport 53 accept\n")
		b.WriteString("        tcp dport 53 accept\n")
	}

	for _, r := range plan.Rules {
		// markSuffix carries the constant mark hex for the rule's action so the
		// per-expression loop only concatenates, never formats.
		markSuffix := markSetDirect
		if r.Action == config.ActionTunnel {
			markSuffix = markSetTunnel
		}
		for _, expr := range renderRuleExpressions(r) {
			b.WriteString("        ")
			b.WriteString(expr)
			b.WriteString(markSuffix)
			b.WriteString(" counter accept\n")
		}
	}
	b.WriteString("    }\n")

	// 4. Postrouting source-NAT safety net: only invoked by Linux on new tracked
	//    connections; fires only when policy re-routing moves a flow across interfaces.
	b.WriteString("    chain postrouting {\n")
	b.WriteString("        type nat hook postrouting priority srcnat; policy accept;\n")
	if tunIP.IsValid() && tunIP.Is4() {
		b.WriteString("        oifname \"")
		b.WriteString(iface)
		b.WriteString("\" ip saddr != ")
		b.WriteString(tunIP.String())
		b.WriteString(" masquerade\n")
		b.WriteString("        oifname != \"")
		b.WriteString(iface)
		b.WriteString("\" oifname != \"lo\" ip saddr ")
		b.WriteString(tunIP.String())
		b.WriteString(" masquerade\n")
	}
	b.WriteString("    }\n")

	// 5. Optional transparent DNS redirect chain to eliminate hardcoded-DNS leaks.
	if dnsCfg != nil && dnsCfg.Redirect {
		b.WriteString("    chain dns_redirect {\n")
		b.WriteString("        type nat hook output priority dstnat; policy accept;\n")
		b.WriteString("        meta mark { ")
		b.WriteString(markHexDNSDirect)
		b.WriteString(", ")
		b.WriteString(markHexDNSTunnel)
		b.WriteString(" } accept\n")
		b.WriteString("        ip daddr 127.0.0.0/8 accept\n")
		if dnsCfg.Listen.Host == "127.0.0.1" || dnsCfg.Listen.Host == "0.0.0.0" {
			b.WriteString("        udp dport 53 redirect to :")
			writeUint16(&b, dnsCfg.Listen.Port.Uint16())
			b.WriteString("\n")
			b.WriteString("        tcp dport 53 redirect to :")
			writeUint16(&b, dnsCfg.Listen.Port.Uint16())
			b.WriteString("\n")
		} else {
			b.WriteString("        udp dport 53 dnat ip to ")
			b.WriteString(dnsCfg.Listen.Addr())
			b.WriteString("\n")
			b.WriteString("        tcp dport 53 dnat ip to ")
			b.WriteString(dnsCfg.Listen.Addr())
			b.WriteString("\n")
		}
		b.WriteString("    }\n")
	}

	b.WriteString("}\n")
	return b.String()
}

// splitCIDRPrefixes renders inline CIDR operands per family. A 4in6
// prefix with Bits() >= 96 unmaps to its IPv4 prefix (bits-96), matching
// ExtractAnswerIPs' Unmap()口径; narrower 4in6 prefixes stay IPv6 operands.
func splitCIDRPrefixes(cidrs []netip.Prefix) (v4, v6 []string) {
	for _, pfx := range cidrs {
		if !pfx.IsValid() {
			continue
		}
		if pfx.Addr().Is4In6() && pfx.Bits() >= 96 {
			v4 = append(v4, netip.PrefixFrom(pfx.Addr().Unmap(), pfx.Bits()-96).Masked().String())
			continue
		}
		m := pfx.Masked()
		switch {
		case m.Addr().Is4():
			v4 = append(v4, m.String())
		case m.Addr().Is6():
			v6 = append(v6, m.String())
		}
	}
	return v4, v6
}

// renderRuleExpressions renders one rule as per-family nft expressions:
// the IPv4 expression (`ip daddr ...`) and, when the rule carries a
// mirrorable destination condition, its IPv6 twin (`ip6 daddr ...`).
//
// Mirroring audit (sets): the only dynamic sets are the per-rule domain
// sets, so both actions (tunnel/direct) mirror directly -- domain set6
// plus `ip6 daddr @set6`. Inline CIDRs mirror the same way when a prefix
// of that family exists. There are no app sets: app rules are cgroupv2
// socket matches, family-agnostic by themselves, so an app+domain rule
// mirrors via its domain set6 expression per app, an app-only rule needs
// no twin, and no synthetic app v6 set is invented. The DNS observer
// fills domain sets by MatchDomainRule only, consistent with this.
//
// The port/protocol suffix is family-agnostic (th dport / meta l4proto in
// an inet table) but is attached only to a family expression that carries
// a daddr condition for that family; a v4-only CIDR+port rule must not
// leak into a bare v6 `tcp dport ...` rule. Known gap: a combined
// domain+CIDR rule whose CIDRs cover only one family still emits the
// other family's domain-set6 expression without a CIDR operand (the
// v6 CIDR constraint has no counterpart to conjoin), so for such mixed
// rules the v6 side relies on the domain set alone.
func renderRuleExpressions(r rules.CompiledRule) []string {
	var suffix string
	if len(r.Ports) > 0 {
		var sb strings.Builder
		protoPrefix := "th"
		if r.Protocol != "" {
			protoPrefix = string(r.Protocol)
		}
		sb.WriteString(protoPrefix)
		sb.WriteString(" dport { ")
		for i, pr := range r.Ports {
			if i > 0 {
				sb.WriteString(", ")
			}
			sb.WriteString(pr.String())
		}
		sb.WriteString(" }")
		suffix = sb.String()
	} else if r.Protocol != "" {
		suffix = "meta l4proto " + string(r.Protocol)
	}

	var v4Common, v6Common []string
	if len(r.Domains) > 0 {
		v4Common = append(v4Common, "ip daddr @"+DomainSetName(r.Index, r.Action))
		v6Common = append(v6Common, "ip6 daddr @"+DomainSetName6(r.Index, r.Action))
	}
	if len(r.CIDRs) > 0 {
		v4, v6 := splitCIDRPrefixes(r.CIDRs)
		if len(v4) > 0 {
			v4Common = append(v4Common, "ip daddr { "+strings.Join(v4, ", ")+" }")
		}
		if len(v6) > 0 {
			v6Common = append(v6Common, "ip6 daddr { "+strings.Join(v6, ", ")+" }")
		}
	}

	if len(r.Domains) > 0 || len(r.CIDRs) > 0 {
		if suffix != "" {
			if len(v4Common) > 0 {
				v4Common = append(v4Common, suffix)
			}
			if len(v6Common) > 0 {
				v6Common = append(v6Common, suffix)
			}
		}
	} else if suffix != "" {
		// No daddr dimension: one family-agnostic expression (no twin).
		v4Common = append(v4Common, suffix)
	}

	var famExprs []string
	if len(v4Common) > 0 {
		famExprs = append(famExprs, strings.Join(v4Common, " "))
	}
	if len(v6Common) > 0 {
		famExprs = append(famExprs, strings.Join(v6Common, " "))
	}

	if len(r.Apps) == 0 {
		return famExprs
	}
	out := make([]string, 0, len(r.Apps)*max(len(famExprs), 1))
	for _, app := range r.Apps {
		cg := fmt.Sprintf("socket cgroupv2 level 1 %q", AppCgroupName(app))
		if len(famExprs) == 0 {
			out = append(out, cg)
		} else {
			for _, e := range famExprs {
				out = append(out, cg+" "+e)
			}
		}
	}
	return out
}
