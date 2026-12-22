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
	returnLines := 0
	for _, line := range strings.Split(script, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasSuffix(trimmed, " counter drop") {
			dropLines++
		}
		if strings.HasSuffix(trimmed, " return") {
			returnLines++
		}
	}
	if dropLines != 1 {
		t.Errorf("isolation drop lines = %d, want 1 final family drop\n%s", dropLines, script)
	}
	if returnLines != 3 {
		t.Errorf("isolation return lines = %d, want 3 (one per peer)\n%s", returnLines, script)
	}
	for _, line := range []string{
		"set wb_peers_v4 {",
		"elements = { 10.191.0.2/31, 10.191.0.4/32 }",
		"iifname \"woobeat-srv\" jump peer_isolation",
		"iifname \"woobeat-srv\" ip saddr @wb_peer_0_v4 ip daddr @wb_peer_0_v4 return",
		"iifname \"woobeat-srv\" ip saddr @wb_peer_1_v4 ip daddr @wb_peer_1_v4 return",
		"iifname \"woobeat-srv\" ip saddr @wb_peer_2_v4 ip daddr @wb_peer_2_v4 return",
		"iifname \"woobeat-srv\" ip saddr @wb_peers_v4 ip daddr @wb_peers_v4 counter drop",
	} {
		if !strings.Contains(script, line) {
			t.Errorf("script missing named-set isolation line %q\n%s", line, script)
		}
	}
	for _, absent := range []string{"wb_peer_0_v6", "wb_peers_v6"} {
		if strings.Contains(script, absent) {
			t.Errorf("script contains unexpected %q\n%s", absent, script)
		}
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
	if got := countDrops(twoScript); got != 1 {
		t.Errorf("2-peer drop lines = %d, want 1 final family drop\n%s", got, twoScript)
	}
	if got := countScriptReturns(twoScript); got != 2 {
		t.Errorf("2-peer return lines = %d, want 2\n%s", got, twoScript)
	}
	threeScript := serverNftScriptForPeers(confThree, confThree.Peers)
	if got := countDrops(threeScript); got != 1 {
		t.Errorf("3-peer drop lines = %d, want 1 final family drop\n%s", got, threeScript)
	}
	if got := countScriptReturns(threeScript); got != 3 {
		t.Errorf("3-peer return lines = %d, want 3\n%s", got, threeScript)
	}
}

func TestServerNftScriptIPv6Isolation(t *testing.T) {
	conf := serverTestConfig(t, "eth0", "fd00::2/128", "fd00::3/128")
	script := serverNftScript(conf)
	for _, rule := range []string{
		"set wb_peers_v6 {",
		"elements = { fd00::2/127 }",
		"iifname \"woobeat-srv\" ip6 saddr @wb_peer_0_v6 ip6 daddr @wb_peer_0_v6 return",
		"iifname \"woobeat-srv\" ip6 saddr @wb_peer_1_v6 ip6 daddr @wb_peer_1_v6 return",
		"iifname \"woobeat-srv\" ip6 saddr @wb_peers_v6 ip6 daddr @wb_peers_v6 counter drop",
	} {
		if !strings.Contains(script, rule) {
			t.Errorf("script missing IPv6 isolation rule %q\n%s", rule, script)
		}
	}
	if strings.Contains(script, "wb_peers_v4") || strings.Contains(script, "ip saddr @wb_peers_v4") {
		t.Errorf("script contains IPv4 isolation for v6-only peers\n%s", script)
	}
}

func relayTestConfig(egress string, pairs []config.RelayPair, peers ...config.Peer) *config.Config {
	conf := &config.Config{
		Server: &config.ServerConfig{Egress: egress, Coord: &config.CoordConfig{RelayPairs: pairs}},
		Peers:  peers,
	}
	return conf
}

func TestServerNftScriptDefaultRelayOffOutput(t *testing.T) {
	conf := serverTestConfig(t, "eth0", "10.191.0.2/32", "10.191.0.3/32")
	want := "table inet woobeat_srv {\n    set wb_peers_v4 {\n        type ipv4_addr\n        flags interval\n        elements = { 10.191.0.2/31 }\n    }\n    set wb_peer_0_v4 {\n        type ipv4_addr\n        flags interval\n        elements = { 10.191.0.2/32 }\n    }\n    set wb_peer_1_v4 {\n        type ipv4_addr\n        flags interval\n        elements = { 10.191.0.3/32 }\n    }\n    chain input {\n        type filter hook input priority filter; policy accept;\n        iifname \"woobeat-srv\" udp dport 53 accept\n        iifname \"woobeat-srv\" tcp dport 53 accept\n    }\n    chain forward {\n        type filter hook forward priority filter; policy accept;\n        iifname \"woobeat-srv\" jump peer_isolation\n        iifname \"woobeat-srv\" oifname \"eth0\" ct state established,related accept\n        iifname \"woobeat-srv\" oifname \"eth0\" accept\n    }\n    chain peer_isolation {\n        iifname \"woobeat-srv\" ip saddr @wb_peer_0_v4 ip daddr @wb_peer_0_v4 return\n        iifname \"woobeat-srv\" ip saddr @wb_peer_1_v4 ip daddr @wb_peer_1_v4 return\n        iifname \"woobeat-srv\" ip saddr @wb_peers_v4 ip daddr @wb_peers_v4 counter drop\n    }\n    chain postrouting {\n        type nat hook postrouting priority srcnat; policy accept;\n        oifname \"eth0\" masquerade\n    }\n}\n" + ""
	if got := serverNftScript(conf); got != want {
		t.Errorf("default script changed:\n got:\n%s\nwant:\n%s", got, want)
	}
	for _, coord := range []*config.CoordConfig{nil, {}, {RelayPairs: nil}} {
		conf.Server.Coord = coord
		if got := serverNftScript(conf); got != want {
			t.Errorf("coord=%+v script changed:\n%s", coord, got)
		}
	}
}

func TestServerNftScriptRelayWhitelistBidirectionalAndBeforeDrops(t *testing.T) {
	peers := []config.Peer{
		peerWithCIDRs("alice", "10.191.0.2/32"),
		peerWithCIDRs("bob", "10.191.0.3/32"),
		peerWithCIDRs("carol", "10.191.0.4/32"),
	}
	conf := relayTestConfig("eth0", []config.RelayPair{{A: "bob", B: "alice"}}, peers...)
	script := serverNftScript(conf)
	lines := strings.Split(script, "\n")
	findLine := func(needle string) int {
		for i, line := range lines {
			if strings.TrimSpace(line) == needle {
				return i
			}
		}
		return -1
	}
	ab := "iifname \"woobeat-srv\" oifname \"woobeat-srv\" ip saddr 10.191.0.2/32 ip daddr 10.191.0.3/32 counter accept comment \"woobeat-relay:ip:alice->bob\""
	ba := "iifname \"woobeat-srv\" oifname \"woobeat-srv\" ip saddr 10.191.0.3/32 ip daddr 10.191.0.2/32 counter accept comment \"woobeat-relay:ip:bob->alice\""
	jump := "iifname \"woobeat-srv\" jump peer_isolation"
	dropLine := "iifname \"woobeat-srv\" ip saddr @wb_peers_v4 ip daddr @wb_peers_v4 counter drop"
	iAB, iBA, iJump, iDrop := findLine(ab), findLine(ba), findLine(jump), findLine(dropLine)
	if iAB < 0 || iBA < 0 || iJump < 0 || iDrop < 0 {
		t.Fatalf("missing relay/jump/drop lines ab=%d ba=%d jump=%d drop=%d\n%s", iAB, iBA, iJump, iDrop, script)
	}
	if iAB >= iBA || iBA >= iJump || iJump >= iDrop {
		t.Errorf("order relay=%d,%d jump=%d drop=%d, want relay accepts before jump before drop\n%s", iAB, iBA, iJump, iDrop, script)
	}
	if got := countScriptDrops(script); got != 1 {
		t.Errorf("drop lines = %d, want 1 final family drop\n%s", got, script)
	}
	if got := countScriptReturns(script); got != 3 {
		t.Errorf("return lines = %d, want 3\n%s", got, script)
	}
	for _, forbidden := range []string{"woobeat-relay:ip:alice->carol", "woobeat-relay:ip:carol->alice", "woobeat-relay:ip:bob->carol"} {
		if strings.Contains(script, forbidden) {
			t.Errorf("non-whitelisted relay rule %q present\n%s", forbidden, script)
		}
	}
}

func TestServerNftScriptRelayIPv6AndMixedFamilies(t *testing.T) {
	peers := []config.Peer{
		peerWithCIDRs("alice", "fd00::2/128"),
		peerWithCIDRs("bob", "fd00::3/128"),
		peerWithCIDRs("carol", "fd00::4/128"),
	}
	conf := relayTestConfig("eth0", []config.RelayPair{{A: "alice", B: "bob"}}, peers...)
	script := serverNftScript(conf)
	for _, rule := range []string{
		`iifname "woobeat-srv" oifname "woobeat-srv" ip6 saddr fd00::2/128 ip6 daddr fd00::3/128 counter accept comment "woobeat-relay:ip6:alice->bob"`,
		`iifname "woobeat-srv" oifname "woobeat-srv" ip6 saddr fd00::3/128 ip6 daddr fd00::2/128 counter accept comment "woobeat-relay:ip6:bob->alice"`,
	} {
		idx := strings.Index(script, rule)
		if idx < 0 {
			t.Fatalf("missing IPv6 relay rule %q\n%s", rule, script)
		}
		dropIdx := strings.Index(script, "ip6 saddr @wb_peers_v6 ip6 daddr @wb_peers_v6 counter drop")
		if dropIdx < 0 {
			t.Fatalf("missing IPv6 isolation drop\n%s", script)
		}
		if idx > dropIdx {
			t.Errorf("IPv6 relay rule appears after drop\n%s", script)
		}
	}
	if strings.Contains(script, "woobeat-relay:ip6:alice->carol") || strings.Contains(script, "woobeat-relay:ip6:carol->") {
		t.Errorf("non-whitelisted IPv6 relay rule present\n%s", script)
	}
	if strings.Contains(script, "woobeat-relay:ip:") {
		t.Errorf("unexpected ip-family relay rule for IPv6-only peers\n%s", script)
	}

	multis := []config.Peer{
		peerWithCIDRs("alice", "10.191.0.2/32", "10.191.0.10/32", "fd00::2/128"),
		peerWithCIDRs("bob", "10.191.0.3/32", "10.191.0.11/32", "fd00::3/128"),
		peerWithCIDRs("carol", "10.191.0.4/32", "fd00::4/128"),
	}
	multiScript := serverNftScript(relayTestConfig("eth0", []config.RelayPair{{A: "alice", B: "bob"}}, multis...))
	for _, rule := range []string{
		`iifname "woobeat-srv" oifname "woobeat-srv" ip saddr { 10.191.0.2/32, 10.191.0.10/32 } ip daddr { 10.191.0.3/32, 10.191.0.11/32 } counter accept comment "woobeat-relay:ip:alice->bob"`,
		`iifname "woobeat-srv" oifname "woobeat-srv" ip saddr { 10.191.0.3/32, 10.191.0.11/32 } ip daddr { 10.191.0.2/32, 10.191.0.10/32 } counter accept comment "woobeat-relay:ip:bob->alice"`,
		`iifname "woobeat-srv" oifname "woobeat-srv" ip6 saddr fd00::2/128 ip6 daddr fd00::3/128 counter accept comment "woobeat-relay:ip6:alice->bob"`,
	} {
		if !strings.Contains(multiScript, rule) {
			t.Errorf("multi-prefix script missing %q\n%s", rule, multiScript)
		}
	}
}

func TestServerNftScriptRelayFailClosedUnknownAndDuplicateNames(t *testing.T) {
	peers := []config.Peer{
		peerWithCIDRs("alice", "10.191.0.2/32"),
		peerWithCIDRs("bob", "10.191.0.3/32"),
	}
	conf := relayTestConfig("eth0", []config.RelayPair{{A: "alice", B: "carol"}}, peers...)
	script := serverNftScript(conf)
	if strings.Contains(script, "woobeat-relay:") {
		t.Errorf("unknown relay name generated rules\n%s", script)
	}
	if got := countScriptDrops(script); got != 1 {
		t.Errorf("drop lines with unknown relay name = %d, want 1 final family drop\n%s", got, script)
	}

	dupPeers := []config.Peer{
		peerWithCIDRs("alice", "10.191.0.2/32"),
		peerWithCIDRs("alice", "10.191.0.5/32"),
		peerWithCIDRs("bob", "10.191.0.3/32"),
	}
	dupScript := serverNftScript(relayTestConfig("eth0", []config.RelayPair{{A: "alice", B: "bob"}}, dupPeers...))
	if strings.Contains(dupScript, "woobeat-relay:") {
		t.Errorf("duplicate relay name generated rules\n%s", dupScript)
	}
	if strings.Contains(dupScript, "saddr 10.191.0.2/32 ip daddr 10.191.0.3/32 accept") ||
		strings.Contains(dupScript, "saddr 10.191.0.5/32 ip daddr 10.191.0.3/32 accept") {
		t.Errorf("duplicate relay name whitelisted an address\n%s", dupScript)
	}
}

func TestServerNftScriptRelayOrderIsDeterministic(t *testing.T) {
	peers := []config.Peer{
		peerWithCIDRs("carol", "10.191.0.4/32", "fd00::4/128"),
		peerWithCIDRs("bob", "10.191.0.3/32", "fd00::3/128"),
		peerWithCIDRs("alice", "10.191.0.2/32", "fd00::2/128"),
	}
	pairsA := []config.RelayPair{{A: "carol", B: "alice"}, {A: "alice", B: "bob"}, {A: "carol", B: "alice"}}
	pairsB := []config.RelayPair{{A: "bob", B: "alice"}, {A: "alice", B: "carol"}}
	scriptA := serverNftScript(relayTestConfig("eth0", pairsA, peers...))
	scriptB := serverNftScript(relayTestConfig("eth0", pairsB, peers...))
	if scriptA != scriptB {
		t.Errorf("relay rule render order depends on input pair order\nA:\n%s\nB:\n%s", scriptA, scriptB)
	}
	order := []string{
		`woobeat-relay:ip:alice->bob`,
		`woobeat-relay:ip:bob->alice`,
		`woobeat-relay:ip:alice->carol`,
		`woobeat-relay:ip:carol->alice`,
		`woobeat-relay:ip6:`,
	}
	last := -1
	for _, token := range order {
		idx := strings.Index(scriptA, token)
		if idx < 0 {
			t.Fatalf("missing relay token %q\n%s", token, scriptA)
		}
		if idx < last {
			t.Errorf("relay token %q out of order\n%s", token, scriptA)
		}
		last = idx
	}
}

func TestServerNftSignatureTracksResolvedRelay(t *testing.T) {
	conf := relayTestConfig("eth0", []config.RelayPair{{A: "alice", B: "bob"}})
	alice := peerWithCIDRs("alice", "10.191.0.2/32")
	bob := peerWithCIDRs("bob", "10.191.0.3/32")
	base := serverNftSignature(conf, []config.Peer{alice, bob})
	if got := serverNftSignature(conf, []config.Peer{alice, bob}); got != base {
		t.Errorf("signature changed for identical input")
	}
	renamed := alice
	renamed.Name = "renamed"
	if got := serverNftSignature(conf, []config.Peer{renamed, bob}); got == base {
		t.Errorf("signature unchanged after rename that drops relay resolution")
	}
	confNoRelay := relayTestConfig("eth0", nil)
	if a, b := serverNftSignature(confNoRelay, []config.Peer{alice, bob}), serverNftSignature(confNoRelay, []config.Peer{renamed, bob}); a != b {
		t.Errorf("signature changed on rename with relay disabled")
	}
	onlyAlice := serverNftSignature(conf, []config.Peer{alice})
	if a, b := serverNftSignature(conf, []config.Peer{alice}), onlyAlice; a != b {
		t.Errorf("signature unstable without resolved relay")
	}
	if got := serverNftSignature(confNoRelay, []config.Peer{alice}); got != onlyAlice {
		t.Errorf("unresolved relay changed signature despite no rendered rules")
	}
	renamedOnlyAlice := alice
	renamedOnlyAlice.Name = "renamed"
	if got := serverNftSignature(conf, []config.Peer{renamedOnlyAlice}); got != onlyAlice {
		t.Errorf("rename changed signature while relay pair was unresolved")
	}
	if base == onlyAlice {
		t.Errorf("signature unchanged when relay peer registration completes resolution")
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

func TestServerDecideIPv6Forward(t *testing.T) {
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
		write, record := decideIPv6Forward(tc.current)
		if !sameIntPtr(write, tc.wantWrite) || !sameIntPtr(record, tc.wantRecord) {
			t.Errorf("decideIPv6Forward(%d) = (%v, %v), want (%v, %v)",
				tc.current, intPtrString(write), intPtrString(record), intPtrString(tc.wantWrite), intPtrString(tc.wantRecord))
		}
	}
}

func TestServerConfHasIPv6Address(t *testing.T) {
	if confHasIPv6Address(nil) {
		t.Error("confHasIPv6Address(nil) = true, want false")
	}
	if confHasIPv6Address(&config.Config{}) {
		t.Error("confHasIPv6Address(empty) = true, want false")
	}
	v4 := &config.Config{Addresses: mustAddressList(t, "10.191.0.1/24")}
	if confHasIPv6Address(v4) {
		t.Error("confHasIPv6Address(v4-only) = true, want false")
	}
	v6 := &config.Config{Addresses: mustAddressList(t, "fd00::1/64")}
	if !confHasIPv6Address(v6) {
		t.Error("confHasIPv6Address(v6) = false, want true")
	}
	dual := &config.Config{Addresses: mustAddressList(t, "10.191.0.1/24", "fd00::1/64")}
	if !confHasIPv6Address(dual) {
		t.Error("confHasIPv6Address(dual-stack) = false, want true")
	}
}

func TestServerStateIncludesIPv6ForwardOrig(t *testing.T) {
	orig := 0
	tun := &ServerTunnel{
		conf:            serverTestConfig(t, "eth0", "10.191.0.2/32"),
		origIPv6Forward: &orig,
	}
	st := tun.State("/tmp/server.yaml")
	if st.IPv6ForwardOrig == nil || *st.IPv6ForwardOrig != 0 {
		t.Errorf("State().IPv6ForwardOrig = %v, want non-nil 0", st.IPv6ForwardOrig)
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
		name         string
		peers        []config.Peer
		conf         *config.Config
		relayAccepts [][2]netip.Addr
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
		{
			name: "relay accept before isolation",
			conf: relayTestConfig("eth0", []config.RelayPair{{A: "alice", B: "bob"}},
				peerWithCIDRs("alice", "10.191.0.2/32"),
				peerWithCIDRs("bob", "10.191.0.3/32"),
				peerWithCIDRs("carol", "10.191.0.4/32"),
			),
			peers: []config.Peer{
				peerWithCIDRs("alice", "10.191.0.2/32"),
				peerWithCIDRs("bob", "10.191.0.3/32"),
				peerWithCIDRs("carol", "10.191.0.4/32"),
			},
			relayAccepts: [][2]netip.Addr{
				{netip.MustParseAddr("10.191.0.2"), netip.MustParseAddr("10.191.0.3")},
				{netip.MustParseAddr("10.191.0.3"), netip.MustParseAddr("10.191.0.2")},
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			useConf := conf
			if tc.conf != nil {
				useConf = tc.conf
			}
			script := serverNftScriptForPeers(useConf, tc.peers)
			rules := parseServerNFTIsolation(t, script)
			sets := normalizedPeerPrefixSets(tc.peers)
			candidates := sampleIsolationAddrs(tc.peers)
			for _, src := range candidates {
				for _, dst := range candidates {
					want := referencePeerIsolationDrop(sets, src, dst)
					if relayVerdictAccepts(tc.relayAccepts, src, dst) {
						want = false
					}
					got := scriptIsolationDrop(rules, src, dst)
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
	if got := countScriptDrops(script); got != 1 {
		t.Errorf("100-peer drop rules = %d, want 1 final family drop\n%s", got, script)
	}
	if got := countScriptReturns(script); got != 100 {
		t.Errorf("100-peer return rules = %d, want 100 (one per peer)\n%s", got, script)
	}
	if got := countScriptDrops(legacy); got != 9900 {
		t.Errorf("legacy 100-peer drop rules = %d, want 9900", got)
	}
	if len(script) >= len(legacy)/4 {
		t.Errorf("100-peer script bytes = %d, want < legacy/4 = %d (script=%dB legacy=%dB)", len(script), len(legacy)/4, len(script), len(legacy))
	}
	if len(script) >= 30000 {
		t.Errorf("100-peer script bytes = %d, want < 30000 absolute bound", len(script))
	}
	for _, line := range []string{
		"set wb_peers_v4 {",
		"iifname \"woobeat-srv\" ip saddr @wb_peers_v4 ip daddr @wb_peers_v4 counter drop",
	} {
		if !strings.Contains(script, line) {
			t.Errorf("100-peer script missing %q", line)
		}
	}
}

func countScriptReturns(script string) int {
	n := 0
	for _, line := range strings.Split(script, "\n") {
		if strings.HasSuffix(strings.TrimSpace(line), " return") {
			n++
		}
	}
	return n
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

type nftIsolationRule struct {
	sets          map[string][]netip.Prefix
	relay         []nftDropRule
	returns       [][2]string
	drops         [][2]string
	jumpInForward bool
}

func parseServerNFTIsolation(t *testing.T, script string) nftIsolationRule {
	t.Helper()
	rule := nftIsolationRule{sets: make(map[string][]netip.Prefix)}
	lines := strings.Split(script, "\n")
	inSets := make(map[string]bool)
	for i := 0; i < len(lines); i++ {
		line := strings.TrimSpace(lines[i])
		if strings.HasPrefix(line, "set ") && strings.HasSuffix(line, "{") {
			name := strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(line, "set "), " {"))
			if inSets[name] {
				t.Fatalf("duplicate set %q", name)
			}
			inSets[name] = true
			for j := i + 1; j < len(lines); j++ {
				inner := strings.TrimSpace(lines[j])
				if strings.HasPrefix(inner, "elements = ") {
					elements := strings.TrimPrefix(inner, "elements = ")
					rule.sets[name] = parseNftAddrExpr(t, elements)
				}
				if inner == "}" {
					i = j
					break
				}
			}
			continue
		}
		if strings.Contains(line, "jump peer_isolation") {
			rule.jumpInForward = true
			continue
		}
		if strings.HasSuffix(line, " return") {
			srcSet, dstSet := parseSetRuleRefs(t, line)
			rule.returns = append(rule.returns, [2]string{srcSet, dstSet})
			continue
		}
		if strings.HasSuffix(line, " counter drop") {
			srcSet, dstSet := parseSetRuleRefs(t, line)
			rule.drops = append(rule.drops, [2]string{srcSet, dstSet})
			continue
		}
		if strings.Contains(line, "counter accept") && strings.Contains(line, "woobeat-relay:") {
			relay := parseRelayLine(t, line)
			rule.relay = append(rule.relay, relay)
			continue
		}
	}
	return rule
}

func setRef(line, marker string) (string, bool) {
	idx := strings.Index(line, marker)
	if idx < 0 {
		return "", false
	}
	fields := strings.Fields(line[idx+len(marker):])
	if len(fields) == 0 {
		return "", false
	}
	return fields[0], true
}

func parseSetRuleRefs(t *testing.T, line string) (string, string) {
	t.Helper()
	src, ok1 := setRef(line, "saddr @")
	dst, ok2 := setRef(line, "daddr @")
	if !ok1 || !ok2 {
		t.Fatalf("set rule line %q missing @set refs", line)
	}
	return src, dst
}

func parseRelayLine(t *testing.T, line string) nftDropRule {
	t.Helper()
	proto := "ip"
	if strings.Contains(line, "ip6 ") {
		proto = "ip6"
	}
	srcExpr, ok := relayAddrExpr(line, proto+" saddr ")
	if !ok {
		t.Fatalf("relay line %q missing saddr", line)
	}
	dstExpr, ok := relayAddrExpr(line, proto+" daddr ")
	if !ok {
		t.Fatalf("relay line %q missing daddr", line)
	}
	return nftDropRule{src: parseNftAddrExpr(t, srcExpr), dst: parseNftAddrExpr(t, dstExpr)}
}

func relayAddrExpr(line, marker string) (string, bool) {
	idx := strings.Index(line, marker)
	if idx < 0 {
		return "", false
	}
	rest := strings.TrimSpace(line[idx+len(marker):])
	if strings.HasPrefix(rest, "{") {
		end := strings.Index(rest, "}")
		if end < 0 {
			return "", false
		}
		return rest[:end+1], true
	}
	fields := strings.Fields(rest)
	if len(fields) == 0 {
		return "", false
	}
	return fields[0], true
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
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		p, err := netip.ParsePrefix(part)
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

func relayVerdictAccepts(pairs [][2]netip.Addr, src, dst netip.Addr) bool {
	for _, pr := range pairs {
		if pr[0] == src && pr[1] == dst {
			return true
		}
	}
	return false
}

func scriptIsolationDrop(rules nftIsolationRule, src, dst netip.Addr) bool {
	if src.Is4() != dst.Is4() {
		return false
	}
	for _, relay := range rules.relay {
		if addrMatchesAny(relay.src, src) && addrMatchesAny(relay.dst, dst) {
			return false
		}
	}
	if !rules.jumpInForward {
		return false
	}
	for _, ret := range rules.returns {
		if addrMatchesAny(rules.sets[ret[0]], src) && addrMatchesAny(rules.sets[ret[1]], dst) {
			return false
		}
	}
	for _, drop := range rules.drops {
		if addrMatchesAny(rules.sets[drop[0]], src) && addrMatchesAny(rules.sets[drop[1]], dst) {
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

type serverUserspaceStateCarrier struct {
	status CarrierStatus
	err    error
}

func (c *serverUserspaceStateCarrier) Name() string { return c.status.Interface }
func (c *serverUserspaceStateCarrier) Kind() config.Carrier {
	return config.CarrierUserspace
}

func (c *serverUserspaceStateCarrier) Status() (CarrierStatus, error) {
	return c.status, c.err
}
func (c *serverUserspaceStateCarrier) UpdatePeers([]config.Peer) error { return nil }
func (c *serverUserspaceStateCarrier) Close() error                    { return nil }

func TestUAPIFromConfigServerEndpointlessPeers(t *testing.T) {
	conf := serverTestConfig(t, "eth0", "10.191.0.2/32", "10.191.0.3/32")
	conf.Carrier = config.CarrierUserspace
	uapi := UAPIFromConfig(conf)
	if !strings.Contains(uapi, "listen_port=51820\n") {
		t.Fatalf("UAPIFromConfig missing listen_port=51820:\n%s", uapi)
	}
	if strings.Contains(uapi, "endpoint=") {
		t.Fatalf("UAPIFromConfig emitted endpoint for passive server peers:\n%s", uapi)
	}
	if got := strings.Count(uapi, "replace_allowed_ips=true\n"); got != len(conf.Peers) {
		t.Fatalf("UAPIFromConfig replace_allowed_ips count = %d, want %d:\n%s", got, len(conf.Peers), uapi)
	}

	tdev := newFakeTUN(serverInterfaceName, conf.MTU.Int())
	d, err := New(conf, tdev)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer d.Close()
	raw, err := d.IpcGet()
	if err != nil {
		t.Fatalf("IpcGet: %v", err)
	}
	if !strings.Contains(raw, "listen_port=51820\n") {
		t.Errorf("IpcGet missing listen_port=51820:\n%s", raw)
	}
	if strings.Contains(raw, "endpoint=") {
		t.Errorf("IpcGet has endpoint for passive server peers:\n%s", raw)
	}
	if got := strings.Count(raw, "public_key="); got != len(conf.Peers) {
		t.Errorf("IpcGet public_key count = %d, want %d:\n%s", got, len(conf.Peers), raw)
	}
	for _, p := range conf.Peers {
		for _, prefix := range p.AllowedIPs.Prefixes() {
			if !strings.Contains(raw, "allowed_ip="+prefix.String()+"\n") {
				t.Errorf("IpcGet missing allowed_ip=%s:\n%s", prefix, raw)
			}
		}
	}
}

func TestServerUserspaceStateAndStatus(t *testing.T) {
	conf := serverTestConfig(t, "eth0", "10.191.0.2/32")
	conf.Carrier = config.CarrierUserspace
	want := CarrierStatus{Interface: serverInterfaceName, Carrier: config.CarrierUserspace, ListenPort: 51820}
	tun := &ServerTunnel{
		iface:      serverInterfaceName,
		conf:       conf,
		carrier:    &serverUserspaceStateCarrier{status: want},
		egress:     "eth0",
		listenPort: 51820,
	}
	st := tun.State("/tmp/server.yaml")
	if st.Carrier != "userspace" {
		t.Errorf("State().Carrier = %q, want userspace", st.Carrier)
	}
	if st.Interface != serverInterfaceName {
		t.Errorf("State().Interface = %q, want %s", st.Interface, serverInterfaceName)
	}
	if st.ListenPort != 51820 {
		t.Errorf("State().ListenPort = %d, want 51820", st.ListenPort)
	}
	status, err := tun.Status()
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	if status.Carrier != config.CarrierUserspace || status.Interface != serverInterfaceName || status.ListenPort != 51820 {
		t.Errorf("Status() = %+v, want userspace %s listen 51820", status, serverInterfaceName)
	}
}
