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

const NFTTableName = "woobeat"

var ErrUnsupportedPolicy = errors.New("unsupported policy on this platform")

func validateDarwinPolicy(plan rules.CompiledPlan) error {
	if plan.HasAppRules {
		return fmt.Errorf("%w: app rules are unsupported on darwin without Network Extension", ErrUnsupportedPolicy)
	}
	return nil
}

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

func DomainSetName(ruleIndex int, action config.RuleAction) string {
	return "domain_r" + strconv.Itoa(ruleIndex) + "_" + string(action)
}

func DomainSetName6(ruleIndex int, action config.RuleAction) string {
	return DomainSetName(ruleIndex, action) + "6"
}

func nftAddElementArgs(setName string, elems []string) []string {
	return []string{"add", "element", "inet", NFTTableName, setName, "{ " + strings.Join(elems, ", ") + " }"}
}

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

const (
	IPFamily4 = 4
	IPFamily6 = 6
)

type IPRuleSpec struct {
	Pref   int
	Family int
	Args   []string
}

func ipRuleArgs(sp IPRuleSpec, op string) []string {
	args := make([]string, 0, 5+len(sp.Args))
	if sp.Family == IPFamily6 {
		args = append(args, "-6")
	}
	args = append(args, "rule", op, "pref", strconv.Itoa(sp.Pref))
	args = append(args, sp.Args...)
	return args
}

func BuildIPRuleSpecs(plan rules.CompiledPlan, enableIPv6 ...bool) []IPRuleSpec {
	table := fmt.Sprintf("%d", PolicyRouteTable)
	specs := []IPRuleSpec{
		{Pref: 5180, Family: IPFamily4, Args: []string{"fwmark", fmt.Sprintf("0x%x", FirewallMarkDirect), "lookup", "main"}},
		{Pref: 5181, Family: IPFamily4, Args: []string{"fwmark", fmt.Sprintf("0x%x", FirewallMarkTunnel), "lookup", table}},
		{Pref: 5182, Family: IPFamily4, Args: []string{"fwmark", fmt.Sprintf("0x%x", FirewallMarkDNSDirect), "lookup", "main"}},
		{Pref: 5183, Family: IPFamily4, Args: []string{"fwmark", fmt.Sprintf("0x%x", FirewallMarkDNSTunnel), "lookup", table}},
	}
	if plan.FullTunnel {
		specs = append(specs,
			IPRuleSpec{Pref: 5184, Family: IPFamily4, Args: []string{"lookup", "main", "suppress_prefixlength", "0"}},
			IPRuleSpec{Pref: 5185, Family: IPFamily4, Args: []string{"lookup", table}},
		)
	}
	if len(enableIPv6) > 0 && enableIPv6[0] {
		v6 := make([]IPRuleSpec, len(specs))
		for i, sp := range specs {
			v6[i] = sp
			v6[i].Family = IPFamily6
		}
		specs = append(specs, v6...)
	}
	return specs
}

func NFTDeleteTableArgs() []string {
	return []string{"nft", "delete", "table", "inet", NFTTableName}
}

const (
	markHexDirect    = "0x51820"
	markHexTunnel    = "0x51821"
	markHexDNSDirect = "0x51822"
	markHexDNSTunnel = "0x51823"
)

var (
	markSetDirect = " meta mark set " + markHexDirect + " ct mark set " + markHexDirect
	markSetTunnel = " meta mark set " + markHexTunnel + " ct mark set " + markHexTunnel

	_ [FirewallMarkDirect - 0x51820 + 1]byte
	_ [FirewallMarkTunnel - 0x51821 + 1]byte
	_ [FirewallMarkDNSDirect - 0x51822 + 1]byte
	_ [FirewallMarkDNSTunnel - 0x51823 + 1]byte
)

func writeUint16(b *strings.Builder, p uint16) {
	b.WriteString(strconv.Itoa(int(p)))
}

func RenderNFTPolicy(iface string, tunIP netip.Addr, plan rules.CompiledPlan, dnsCfg *config.DNSConfig) string {
	return renderNFTPolicy(iface, tunIP, nil, plan, dnsCfg)
}

func renderNFTPolicy(iface string, tunIP netip.Addr, conf *config.Config, plan rules.CompiledPlan, dnsCfg *config.DNSConfig) string {
	var b strings.Builder
	b.Grow(1024 + len(plan.Rules)*384)
	b.WriteString("table inet ")
	b.WriteString(NFTTableName)
	b.WriteString(" {\n")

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

	b.WriteString("    chain raw_output {\n")
	b.WriteString("        type filter hook output priority raw; policy accept;\n")
	b.WriteString("        meta mark ")
	b.WriteString(markHexDirect)
	b.WriteString(" notrack\n")
	b.WriteString("    }\n")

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

	if dnsCfg != nil && dnsCfg.Redirect {
		b.WriteString("        udp dport 53 accept\n")
		b.WriteString("        tcp dport 53 accept\n")
	}

	for _, r := range plan.Rules {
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

	b.WriteString("    chain postrouting {\n")
	b.WriteString("        type nat hook postrouting priority srcnat; policy accept;\n")
	tun := tunIP.Unmap()
	if tunIP.IsValid() && tun.Is4() {
		b.WriteString("        oifname \"")
		b.WriteString(iface)
		b.WriteString("\" ip saddr != ")
		b.WriteString(tun.String())
		b.WriteString(" masquerade\n")
		b.WriteString("        oifname != \"")
		b.WriteString(iface)
		b.WriteString("\" oifname != \"lo\" ip saddr ")
		b.WriteString(tun.String())
		b.WriteString(" masquerade\n")
	}
	writePostroutingIPv6(&b, iface, tunIP, conf, plan)
	b.WriteString("    }\n")

	if dnsCfg != nil && dnsCfg.Redirect {
		b.WriteString("    chain dns_redirect {\n")
		b.WriteString("        type nat hook output priority dstnat; policy accept;\n")
		b.WriteString("        meta mark { ")
		b.WriteString(markHexDNSDirect)
		b.WriteString(", ")
		b.WriteString(markHexDNSTunnel)
		b.WriteString(" } accept\n")
		v4Listen, v6Listen := dnsListenFamilies(dnsCfg.Listen.Host)
		if v4Listen {
			b.WriteString("        ip daddr 127.0.0.0/8 accept\n")
			listenHost := normalizeDNSListenHost(dnsCfg.Listen.Host)
			if listenHost == "127.0.0.1" || listenHost == "0.0.0.0" {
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
		}
		if v6Listen {
			b.WriteString("        ip6 daddr ::1 udp dport 53 accept\n")
			b.WriteString("        ip6 daddr ::1 tcp dport 53 accept\n")
			b.WriteString("        udp dport 53 dnat ip6 to ")
			b.WriteString(dnsCfg.Listen.Addr())
			b.WriteString("\n")
			b.WriteString("        tcp dport 53 dnat ip6 to ")
			b.WriteString(dnsCfg.Listen.Addr())
			b.WriteString("\n")
		}
		b.WriteString("    }\n")
	}

	b.WriteString("}\n")
	return b.String()
}

func tunnelIPv6AddrsFromConfig(tunIP netip.Addr, conf *config.Config) []netip.Addr {
	var out []netip.Addr
	seen := make(map[netip.Addr]struct{})
	add := func(ip netip.Addr) {
		if !ip.IsValid() {
			return
		}
		u := ip.Unmap()
		if !u.Is6() {
			return
		}
		if _, dup := seen[u]; dup {
			return
		}
		seen[u] = struct{}{}
		out = append(out, u)
	}
	add(tunIP)
	if conf != nil {
		for _, p := range conf.Addresses.Prefixes() {
			add(p.Addr())
		}
	}
	return out
}

func writeIP6Masquerade(b *strings.Builder, iface, source string) {
	b.WriteString("        oifname \"")
	b.WriteString(iface)
	b.WriteString("\" ip6 saddr != ")
	b.WriteString(source)
	b.WriteString(" masquerade\n")
	b.WriteString("        oifname != \"")
	b.WriteString(iface)
	b.WriteString("\" oifname != \"lo\" ip6 saddr ")
	b.WriteString(source)
	b.WriteString(" masquerade\n")
}

func writePostroutingIPv6(b *strings.Builder, iface string, tunIP netip.Addr, conf *config.Config, plan rules.CompiledPlan) {
	if addrs := tunnelIPv6AddrsFromConfig(tunIP, conf); len(addrs) > 0 {
		source := addrs[0].String()
		if len(addrs) > 1 {
			parts := make([]string, len(addrs))
			for i, a := range addrs {
				parts[i] = a.String()
			}
			source = "{ " + strings.Join(parts, ", ") + " }"
		}
		writeIP6Masquerade(b, iface, source)
		return
	}
	_, v6Prefixes := splitCIDRPrefixes(plan.AllowedIPs)
	if len(v6Prefixes) > 0 {
		writeIP6Masquerade(b, iface, "{ "+strings.Join(v6Prefixes, ", ")+" }")
	}
}

func normalizeDNSListenHost(host string) string {
	h := strings.TrimSpace(host)
	if strings.HasPrefix(h, "[") && strings.HasSuffix(h, "]") {
		h = h[1 : len(h)-1]
	}
	return h
}

func dnsListenFamilies(host string) (v4, v6 bool) {
	h := normalizeDNSListenHost(host)
	if h == "" {
		return false, false
	}
	if ip, err := netip.ParseAddr(h); err == nil {
		if ip.Is4In6() || ip.Is4() {
			return true, false
		}
		if ip.Is6() {
			return false, true
		}
	}
	return true, true
}

func dnsListenNeedsRouteLocalnet(dnsCfg *config.DNSConfig) bool {
	if dnsCfg == nil || !dnsCfg.Redirect {
		return false
	}
	v4, _ := dnsListenFamilies(dnsCfg.Listen.Host)
	if !v4 {
		return false
	}
	h := normalizeDNSListenHost(dnsCfg.Listen.Host)
	return h != "127.0.0.1" && h != "0.0.0.0"
}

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
