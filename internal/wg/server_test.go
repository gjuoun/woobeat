package wg

import (
	"errors"
	"fmt"
	"net/netip"
	"runtime"
	"strings"
	"testing"

	"woobeat/internal/config"
)

func serverTestConfig(t *testing.T, egress string, peerPrefixes ...string) *config.Config {
	t.Helper()
	priv, _ := genKey(t)
	peers := make([]config.Peer, len(peerPrefixes))
	for i, cidr := range peerPrefixes {
		_, pub := genKey(t)
		peers[i] = config.Peer{
			Name:       fmt.Sprintf("peer%d", i+1),
			PublicKey:  pub,
			AllowedIPs: mustPrefixList(t, cidr),
		}
	}
	return &config.Config{
		Addresses:  mustAddressList(t, "10.191.0.1/24"),
		PrivateKey: priv,
		MTU:        config.DefaultMTU,
		ListenPort: 51820,
		Carrier:    config.CarrierKernel,
		Mode:       config.ModeServer,
		Server: &config.ServerConfig{
			Egress:    egress,
			DNSSuffix: "woobeat",
		},
		Peers: peers,
	}
}

func TestServerNftScript(t *testing.T) {
	for _, egress := range []string{"wg-out", "eth1"} {
		conf := serverTestConfig(t, egress, "10.191.0.2/32")
		script := serverNftScript(conf)
		want := fmt.Sprintf("oifname %q masquerade", egress)
		if !strings.Contains(script, want) {
			t.Errorf("egress %q: script missing %q\n%s", egress, want, script)
		}
		other := "wg-out"
		if egress == other {
			other = "eth1"
		}
		if strings.Contains(script, fmt.Sprintf("oifname %q masquerade", other)) {
			t.Errorf("egress %q: script still contains masquerade for %q\n%s", egress, other, script)
		}
	}

	conf := serverTestConfig(t, "eth0", "10.191.0.2/32", "10.191.0.3/32", "10.191.0.4/32")
	script := serverNftScript(conf)
	if !strings.Contains(script, "table inet woobeat_srv {") {
		t.Errorf("script missing server table\n%s", script)
	}
	for _, line := range []string{
		`iifname "woobeat-srv" udp dport 53 accept`,
		`iifname "woobeat-srv" tcp dport 53 accept`,
		`iifname "woobeat-srv" oifname "eth0" ct state established,related accept`,
		`iifname "woobeat-srv" oifname "eth0" accept`,
		`oifname "eth0" masquerade`,
	} {
		if !strings.Contains(script, line) {
			t.Errorf("script missing line %q\n%s", line, script)
		}
	}

	dropLines := 0
	for _, line := range strings.Split(script, "\n") {
		if strings.HasSuffix(strings.TrimSpace(line), " drop") {
			dropLines++
		}
	}
	if dropLines != 3 {
		t.Errorf("isolation drop lines = %d, want 3\n%s", dropLines, script)
	}
	for _, line := range []string{
		`iifname "woobeat-srv" ip saddr 10.191.0.2/32 ip daddr { 10.191.0.3/32, 10.191.0.4/32 } counter drop`,
		`iifname "woobeat-srv" ip saddr 10.191.0.3/32 ip daddr { 10.191.0.2/32, 10.191.0.4/32 } counter drop`,
		`iifname "woobeat-srv" ip saddr 10.191.0.4/32 ip daddr { 10.191.0.2/32, 10.191.0.3/32 } counter drop`,
	} {
		if !strings.Contains(script, line) {
			t.Errorf("script missing aggregated isolation rule %q\n%s", line, script)
		}
	}
	if strings.Contains(script, `saddr 10.191.0.2/32 ip daddr 10.191.0.2/32`) {
		t.Errorf("script contains self-isolation rule\n%s", script)
	}
}

func TestServerNftScriptForPeersDropCounts(t *testing.T) {
	confTwo := serverTestConfig(t, "eth0", "10.191.0.2/32", "10.191.0.3/32")
	confThree := serverTestConfig(t, "eth0", "10.191.0.2/32", "10.191.0.3/32", "10.191.0.4/32")

	countDrops := func(script string) int {
		n := 0
		for _, line := range strings.Split(script, "\n") {
			if strings.HasSuffix(strings.TrimSpace(line), " drop") {
				n++
			}
		}
		return n
	}

	twoScript := serverNftScriptForPeers(confThree, confTwo.Peers)
	if got := countDrops(twoScript); got != 2 {
		t.Errorf("2-peer drop lines = %d, want 2\n%s", got, twoScript)
	}
	threeScript := serverNftScriptForPeers(confThree, confThree.Peers)
	if got := countDrops(threeScript); got != 3 {
		t.Errorf("3-peer drop lines = %d, want 3\n%s", got, threeScript)
	}
	emptyScript := serverNftScriptForPeers(confThree, nil)
	if got := countDrops(emptyScript); got != 0 {
		t.Errorf("0-peer drop lines = %d, want 0\n%s", got, emptyScript)
	}
}

func TestServerNftScriptIPv6Isolation(t *testing.T) {
	conf := serverTestConfig(t, "eth0", "fd00::2/128", "fd00::3/128")
	script := serverNftScript(conf)
	for _, rule := range []string{
		"ip6 saddr fd00::2/128 ip6 daddr fd00::3/128 counter drop",
		"ip6 saddr fd00::3/128 ip6 daddr fd00::2/128 counter drop",
	} {
		if !strings.Contains(script, rule) {
			t.Errorf("script missing IPv6 isolation rule %q\n%s", rule, script)
		}
	}
	if strings.Contains(script, "ip6 saddr fd00::2/128 ip6 daddr fd00::2/128 drop") {
		t.Errorf("script contains IPv6 self-isolation rule\n%s", script)
	}
}

func TestServerDecideIPForward(t *testing.T) {
	cases := []struct {
		current    int
		wantWrite  *int
		wantRecord *int
	}{
		{current: 0, wantWrite: intPtr(1), wantRecord: intPtr(0)},
		{current: 1, wantWrite: nil, wantRecord: nil},
		{current: 2, wantWrite: nil, wantRecord: nil},
		{current: -1, wantWrite: nil, wantRecord: nil},
	}
	for _, tc := range cases {
		write, record := decideIPForward(tc.current)
		if !sameIntPtr(write, tc.wantWrite) || !sameIntPtr(record, tc.wantRecord) {
			t.Errorf("decideIPForward(%d) = (%v, %v), want (%v, %v)",
				tc.current, intPtrString(write), intPtrString(record), intPtrString(tc.wantWrite), intPtrString(tc.wantRecord))
		}
	}
}

func TestServerBringUpServerStubOnNonLinux(t *testing.T) {
	if runtime.GOOS == "linux" {
		t.Skip("server_other stub applies only on non-linux")
	}
	priv, _ := genKey(t)
	clientConf := &config.Config{
		Addresses:  mustAddressList(t, "10.191.0.2/24"),
		PrivateKey: priv,
		Carrier:    config.CarrierKernel,
	}
	_, err := BringUpServer(clientConf, nil)
	if err == nil {
		t.Fatal("BringUpServer(client config) = nil error, want mode error")
	}
	if errors.Is(err, ErrUnsupportedServer) {
		t.Errorf("client config error wraps ErrUnsupportedServer: %v", err)
	}
	if !strings.Contains(strings.ToLower(err.Error()), "mode") {
		t.Errorf("client config error = %q, want mention of mode", err.Error())
	}

	_, err = BringUpServer(serverTestConfig(t, "eth0", "10.191.0.2/32"), nil)
	if !errors.Is(err, ErrUnsupportedServer) {
		t.Errorf("server config error = %v, want wrapping ErrUnsupportedServer", err)
	}
}

func intPtr(v int) *int { return &v }

func sameIntPtr(a, b *int) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}

func intPtrString(p *int) string {
	if p == nil {
		return "nil"
	}
	return fmt.Sprintf("%d", *p)
}

func peerWithCIDRs(name string, cidrs ...string) config.Peer {
	allowed := make(config.PrefixList, len(cidrs))
	for i, cidr := range cidrs {
		allowed[i] = netip.MustParsePrefix(cidr)
	}
	return config.Peer{Name: name, AllowedIPs: allowed}
}

func TestServerNftIsolationSemanticsEquivalent(t *testing.T) {
	conf := &config.Config{Server: &config.ServerConfig{Egress: "eth0"}}
	cases := []struct {
		name  string
		peers []config.Peer
	}{
		{
			name: "disjoint mixed families",
			peers: []config.Peer{
				peerWithCIDRs("peer0", "10.191.0.2/32", "10.191.1.0/24"),
				peerWithCIDRs("peer1", "10.191.0.3/32", "fd00::3/128"),
				peerWithCIDRs("peer2", "10.191.0.4/32", "fd00::4/128"),
				peerWithCIDRs("peer3", "fd00::5/128", "fd00:1::/64"),
			},
		},
		{
			name: "overlapping prefixes",
			peers: []config.Peer{
				peerWithCIDRs("peer0", "10.0.0.0/24", "fd00::/64"),
				peerWithCIDRs("peer1", "10.0.0.128/25", "fd00::/80"),
				peerWithCIDRs("peer2", "10.0.0.64/26", "10.0.1.0/24", "fd00::/96"),
				peerWithCIDRs("peer3"),
			},
		},
		{
			name: "duplicate address across peers",
			peers: []config.Peer{
				peerWithCIDRs("peer0", "10.5.0.1/32"),
				peerWithCIDRs("peer1", "10.5.0.1/32"),
				peerWithCIDRs("peer2", "10.5.0.2/32"),
			},
		},
		{
			name: "single peer no isolation",
			peers: []config.Peer{
				peerWithCIDRs("peer0", "10.5.0.1/32", "fd00::1/128"),
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			script := serverNftScriptForPeers(conf, tc.peers)
			rules := parseServerNFTDrops(t, script)
			sets := normalizedPeerPrefixSets(tc.peers)
			candidates := sampleIsolationAddrs(tc.peers)
			for _, src := range candidates {
				for _, dst := range candidates {
					want := referencePeerIsolationDrop(sets, src, dst)
					got := scriptDrops(rules, src, dst)
					if got != want {
						t.Fatalf("drop(%s -> %s) = %v, want %v\n%s", src, dst, got, want, script)
					}
				}
			}
		})
	}
}

func TestServerNftScriptScalesRules(t *testing.T) {
	conf := &config.Config{Server: &config.ServerConfig{Egress: "eth0"}}
	peers := benchServerPeers100()
	script := serverNftScriptForPeers(conf, peers)
	legacy := legacyServerNftScriptForPeers(conf, peers)
	if got := countScriptDrops(script); got != 100 {
		t.Errorf("100-peer drop rules = %d, want 100", got)
	}
	if got := countScriptDrops(legacy); got != 9900 {
		t.Errorf("legacy 100-peer drop rules = %d, want 9900", got)
	}
}

func countScriptDrops(script string) int {
	n := 0
	for _, line := range strings.Split(script, "\n") {
		if strings.HasSuffix(strings.TrimSpace(line), " drop") {
			n++
		}
	}
	return n
}

type nftDropRule struct {
	src []netip.Prefix
	dst []netip.Prefix
}

func parseServerNFTDrops(t *testing.T, script string) []nftDropRule {
	t.Helper()
	prefix := fmt.Sprintf("iifname %q ", serverInterfaceName)
	const suffix = " counter drop"
	var rules []nftDropRule
	for _, raw := range strings.Split(script, "\n") {
		line := strings.TrimSpace(raw)
		if !strings.HasSuffix(line, suffix) {
			continue
		}
		if !strings.HasPrefix(line, prefix) {
			t.Fatalf("unexpected drop line %q", line)
		}
		rest := strings.TrimPrefix(line, prefix)
		var proto string
		switch {
		case strings.HasPrefix(rest, "ip6 saddr "):
			proto = "ip6"
			rest = strings.TrimPrefix(rest, "ip6 saddr ")
		case strings.HasPrefix(rest, "ip saddr "):
			proto = "ip"
			rest = strings.TrimPrefix(rest, "ip saddr ")
		default:
			t.Fatalf("drop line %q missing saddr family", line)
		}
		marker := " " + proto + " daddr "
		idx := strings.Index(rest, marker)
		if idx < 0 {
			t.Fatalf("drop line %q missing daddr", line)
		}
		srcExpr := rest[:idx]
		dstExpr := strings.TrimSuffix(rest[idx+len(marker):], suffix)
		rules = append(rules, nftDropRule{
			src: parseNftAddrExpr(t, srcExpr),
			dst: parseNftAddrExpr(t, dstExpr),
		})
	}
	return rules
}

func parseNftAddrExpr(t *testing.T, expr string) []netip.Prefix {
	t.Helper()
	expr = strings.TrimSpace(expr)
	parts := []string{expr}
	if strings.HasPrefix(expr, "{") && strings.HasSuffix(expr, "}") {
		inner := strings.TrimSpace(expr[1 : len(expr)-1])
		if inner == "" {
			return nil
		}
		parts = strings.Split(inner, ",")
	}
	out := make([]netip.Prefix, 0, len(parts))
	for _, part := range parts {
		p, err := netip.ParsePrefix(strings.TrimSpace(part))
		if err != nil {
			t.Fatalf("parse nft address %q: %v", part, err)
		}
		out = append(out, p)
	}
	return out
}

func normalizedPeerPrefixSets(peers []config.Peer) [][]netip.Prefix {
	out := make([][]netip.Prefix, len(peers))
	for i, p := range peers {
		for _, raw := range p.AllowedIPs.Prefixes() {
			out[i] = append(out[i], normalizeServerPrefix(raw).Masked())
		}
	}
	return out
}

func referencePeerIsolationDrop(sets [][]netip.Prefix, src, dst netip.Addr) bool {
	if src.Is4() != dst.Is4() {
		return false
	}
	for i := range sets {
		if !addrMatchesAny(sets[i], src) {
			continue
		}
		for j := range sets {
			if i == j {
				continue
			}
			if addrMatchesAny(sets[j], dst) {
				return true
			}
		}
	}
	return false
}

func scriptDrops(rules []nftDropRule, src, dst netip.Addr) bool {
	for _, rule := range rules {
		if addrMatchesAny(rule.src, src) && addrMatchesAny(rule.dst, dst) {
			return true
		}
	}
	return false
}

func addrMatchesAny(prefixes []netip.Prefix, addr netip.Addr) bool {
	for _, p := range prefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

func sampleIsolationAddrs(peers []config.Peer) []netip.Addr {
	seen := make(map[netip.Addr]bool)
	var out []netip.Addr
	add := func(a netip.Addr) {
		if a.IsValid() && !seen[a] {
			seen[a] = true
			out = append(out, a)
		}
	}
	for _, p := range peers {
		for _, raw := range p.AllowedIPs.Prefixes() {
			pref := normalizeServerPrefix(raw).Masked()
			add(pref.Addr())
			add(prefixLastAddr(pref))
			if next := pref.Addr().Next(); pref.Contains(next) {
				add(next)
			}
		}
	}
	for _, raw := range []string{"192.0.2.1", "198.51.100.7", "10.99.99.99", "2001:db8::1", "fdff::9"} {
		add(netip.MustParseAddr(raw))
	}
	return out
}

func prefixLastAddr(p netip.Prefix) netip.Addr {
	a := p.Masked().Addr()
	buf := a.AsSlice()
	for bit := p.Bits(); bit < a.BitLen(); bit++ {
		buf[bit/8] |= 1 << (7 - uint(bit%8))
	}
	out, ok := netip.AddrFromSlice(buf)
	if !ok {
		return netip.Addr{}
	}
	return out
}

func benchServerPeers100() []config.Peer {
	peers := make([]config.Peer, 100)
	for i := range peers {
		addr := netip.AddrFrom4([4]byte{10, 60, 0, byte(i + 1)})
		peers[i] = config.Peer{
			Name:       fmt.Sprintf("peer%02d", i),
			AllowedIPs: config.PrefixList{netip.PrefixFrom(addr, 32)},
		}
	}
	return peers
}

func legacyServerNftScriptForPeers(conf *config.Config, peers []config.Peer) string {
	type peerAddrs struct {
		v4 []string
		v6 []string
	}
	addrs := make([]peerAddrs, len(peers))
	for i, p := range peers {
		for _, prefix := range p.AllowedIPs.Prefixes() {
			prefix = normalizeServerPrefix(prefix).Masked()
			switch {
			case prefix.Addr().Is4():
				addrs[i].v4 = append(addrs[i].v4, prefix.String())
			case prefix.Addr().Is6():
				addrs[i].v6 = append(addrs[i].v6, prefix.String())
			}
		}
	}
	var b strings.Builder
	fmt.Fprintf(&b, "table inet %s {\n", ServerNFTTableName)
	b.WriteString("    chain forward {\n")
	for i := range peers {
		for j := range peers {
			if i == j {
				continue
			}
			if len(addrs[i].v4) > 0 && len(addrs[j].v4) > 0 {
				fmt.Fprintf(&b, "        iifname %q ip saddr %s ip daddr %s counter drop\n",
					serverInterfaceName, nftAddrSet(addrs[i].v4), nftAddrSet(addrs[j].v4))
			}
			if len(addrs[i].v6) > 0 && len(addrs[j].v6) > 0 {
				fmt.Fprintf(&b, "        iifname %q ip6 saddr %s ip6 daddr %s counter drop\n",
					serverInterfaceName, nftAddrSet(addrs[i].v6), nftAddrSet(addrs[j].v6))
			}
		}
	}
	b.WriteString("    }\n}\n")
	return b.String()
}

func BenchmarkServerNftScriptForPeers100(b *testing.B) {
	conf := &config.Config{Server: &config.ServerConfig{Egress: "eth0"}}
	peers := benchServerPeers100()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = serverNftScriptForPeers(conf, peers)
	}
}

func BenchmarkLegacyServerNftScriptForPeers100(b *testing.B) {
	conf := &config.Config{Server: &config.ServerConfig{Egress: "eth0"}}
	peers := benchServerPeers100()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = legacyServerNftScriptForPeers(conf, peers)
	}
}
