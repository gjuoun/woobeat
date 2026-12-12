package wg

import (
	"errors"
	"fmt"
	"net/netip"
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
	return fmt.Sprintf("domain_r%d_%s", ruleIndex, action)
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

// RenderNFTPolicy renders a complete atomic nftables ruleset for `table inet woobeat`.
// Every rule in plan.Rules is emitted in exact declaration order (first-match-wins)
// with per-rule counters for live verification and zero userspace packet copies.
func RenderNFTPolicy(iface string, tunIP netip.Addr, plan rules.CompiledPlan, dnsCfg *config.DNSConfig) string {
	var b strings.Builder
	fmt.Fprintf(&b, "table inet %s {\n", NFTTableName)

	// 1. Dynamic IPv4 timeout sets for domain rules.
	for _, r := range plan.Rules {
		if len(r.Domains) == 0 {
			continue
		}
		setName := DomainSetName(r.Index, r.Action)
		fmt.Fprintf(&b, "    set %s {\n", setName)
		b.WriteString("        type ipv4_addr\n")
		b.WriteString("        flags timeout\n")
		b.WriteString("    }\n")
	}

	// 2. Output route/mangle chain: marks packets in declaration order so Linux
	//    re-routes via `ip rule` without touching userspace.
	b.WriteString("    chain output {\n")
	b.WriteString("        type route hook output priority mangle; policy accept;\n")
	fmt.Fprintf(&b, "        meta mark 0x%x counter accept\n", FirewallMarkDirect)
	fmt.Fprintf(&b, "        meta mark 0x%x counter accept\n", FirewallMarkTunnel)
	fmt.Fprintf(&b, "        meta mark 0x%x counter accept\n", FirewallMarkDNSDirect)
	fmt.Fprintf(&b, "        meta mark 0x%x counter accept\n", FirewallMarkDNSTunnel)
	b.WriteString("        oifname \"lo\" counter accept\n")

	// When DNS redirect is active, let unmarked port-53 traffic pass mangle unmarked
	// so dstnat captures it (even for apps whose normal traffic is direct).
	if dnsCfg != nil && dnsCfg.Redirect {
		b.WriteString("        udp dport 53 accept\n")
		b.WriteString("        tcp dport 53 accept\n")
	}

	for _, r := range plan.Rules {
		mark := FirewallMarkDirect
		if r.Action == config.ActionTunnel {
			mark = FirewallMarkTunnel
		}
		for _, expr := range renderRuleExpressions(r) {
			fmt.Fprintf(&b, "        %s meta mark set 0x%x counter accept\n", expr, mark)
		}
	}
	b.WriteString("    }\n")

	// 3. Postrouting source-NAT safety net: only fires when policy re-routing
	//    moves a packet onto a different interface than its initial connect()
	//    source address. Normal same-interface packets do not match.
	b.WriteString("    chain postrouting {\n")
	b.WriteString("        type nat hook postrouting priority srcnat; policy accept;\n")
	if tunIP.IsValid() && tunIP.Is4() {
		fmt.Fprintf(&b, "        oifname %q ip saddr != %s masquerade\n", iface, tunIP.String())
		fmt.Fprintf(&b, "        oifname != %q oifname != \"lo\" ip saddr %s masquerade\n", iface, tunIP.String())
	}
	b.WriteString("    }\n")

	// 4. Optional transparent DNS redirect chain to eliminate hardcoded-DNS leaks.
	if dnsCfg != nil && dnsCfg.Redirect {
		b.WriteString("    chain dns_redirect {\n")
		b.WriteString("        type nat hook output priority dstnat; policy accept;\n")
		fmt.Fprintf(&b, "        meta mark { 0x%x, 0x%x } accept\n", FirewallMarkDNSDirect, FirewallMarkDNSTunnel)
		b.WriteString("        ip daddr 127.0.0.0/8 accept\n")
		if dnsCfg.Listen.Host == "127.0.0.1" || dnsCfg.Listen.Host == "0.0.0.0" {
			fmt.Fprintf(&b, "        udp dport 53 redirect to :%d\n", dnsCfg.Listen.Port.Uint16())
			fmt.Fprintf(&b, "        tcp dport 53 redirect to :%d\n", dnsCfg.Listen.Port.Uint16())
		} else {
			fmt.Fprintf(&b, "        udp dport 53 dnat ip to %s\n", dnsCfg.Listen.Addr())
			fmt.Fprintf(&b, "        tcp dport 53 dnat ip to %s\n", dnsCfg.Listen.Addr())
		}
		b.WriteString("    }\n")
	}

	b.WriteString("}\n")
	return b.String()
}

func renderRuleExpressions(r rules.CompiledRule) []string {
	var common []string
	if len(r.Domains) > 0 {
		common = append(common, "ip daddr @"+DomainSetName(r.Index, r.Action))
	}
	if len(r.CIDRs) > 0 {
		var v4 []string
		for _, p := range r.CIDRs {
			if p.Addr().Is4() {
				v4 = append(v4, p.Masked().String())
			}
		}
		if len(v4) > 0 {
			common = append(common, "ip daddr { "+strings.Join(v4, ", ")+" }")
		}
	}
	if len(r.Ports) > 0 {
		ports := make([]string, 0, len(r.Ports))
		for _, pr := range r.Ports {
			ports = append(ports, pr.String())
		}
		protoPrefix := "th"
		if r.Protocol != "" {
			protoPrefix = string(r.Protocol)
		}
		common = append(common, fmt.Sprintf("%s dport { %s }", protoPrefix, strings.Join(ports, ", ")))
	} else if r.Protocol != "" {
		common = append(common, "meta l4proto "+string(r.Protocol))
	}

	if len(r.Apps) == 0 {
		if len(common) == 0 {
			return nil
		}
		return []string{strings.Join(common, " ")}
	}

	out := make([]string, 0, len(r.Apps))
	for _, app := range r.Apps {
		cg := fmt.Sprintf("socket cgroupv2 level 1 %q", AppCgroupName(app))
		if len(common) == 0 {
			out = append(out, cg)
		} else {
			out = append(out, cg+" "+strings.Join(common, " "))
		}
	}
	return out
}
