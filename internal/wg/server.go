package wg

import (
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"woobeat/internal/config"
	"woobeat/internal/dns"
)

// ErrUnsupportedServer marks a server bring-up this build cannot do.
var ErrUnsupportedServer = errors.New("server mode needs Linux + kernel carrier only")

// ServerNFTTableName is the dedicated nftables table owned by server mode.
// Keeping it separate from the client table lets teardown delete it as a unit.
const ServerNFTTableName = "woobeat_srv"

// serverInterfaceName is the WireGuard interface name for server mode.
const serverInterfaceName = "woobeat-srv"

// ServerTunnel is a live egress-node tunnel.
type ServerTunnel struct {
	mu              sync.Mutex
	iface           string
	conf            *config.Config
	carrier         Carrier
	peersList       []config.Peer
	appliedNFTSig   string
	egress          string
	origIPForward   *int
	origIPv6Forward *int
	listenPort      int
	dnsServer       *dns.AuthoritativeServer
	dnsCloser       io.Closer
	closeFn         func() error
}

// Interface returns the tunnel interface name.
func (t *ServerTunnel) Interface() string { return t.iface }

// PeerCount returns how many passive peers are configured.
func (t *ServerTunnel) PeerCount() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.peersList)
}

// State builds the on-disk record for this server tunnel.
func (t *ServerTunnel) State(confPath string) State {
	t.mu.Lock()
	defer t.mu.Unlock()
	addr := ""
	if t.conf != nil && len(t.conf.Addresses.Prefixes()) > 0 {
		addr = t.conf.Addresses.Prefixes()[0].String()
	}
	carrierKind := "kernel"
	if t.carrier != nil {
		carrierKind = string(t.carrier.Kind())
	}
	return State{Interface: t.iface, Address: addr, Carrier: carrierKind, Config: confPath, PID: os.Getpid(), StartedAt: time.Now(), Kind: "server", Egress: t.egress, IPForwardOrig: t.origIPForward, IPv6ForwardOrig: t.origIPv6Forward, NATTable: ServerNFTTableName, ListenPort: t.listenPort}
}

// Close tears the server tunnel down. It is safe to call more than once.
func (t *ServerTunnel) Close() error {
	var errs []error
	if t.dnsCloser != nil {
		if err := t.dnsCloser.Close(); err != nil {
			errs = append(errs, fmt.Errorf("close authoritative dns: %w", err))
		}
		t.dnsCloser = nil
	}
	if t.closeFn != nil {
		if err := t.closeFn(); err != nil {
			errs = append(errs, err)
		}
		t.closeFn = nil
	}
	return errors.Join(errs...)
}

// validateServerMode rejects client configs before any platform-specific work.
func validateServerMode(conf *config.Config) error {
	if !conf.IsServer() {
		mode := config.Mode("")
		if conf != nil {
			mode = conf.Mode
		}
		return fmt.Errorf("server bring-up requires mode: server (got mode %q)", mode)
	}
	return nil
}

// decideIPForward chooses whether to write /proc/sys/net/ipv4/ip_forward.
// current=0 means we enable it and remember the original 0; current=1 means
// forwarding is already on so we leave it alone and record nothing. Other
// values are rejected by the caller.
func decideIPForward(current int) (write *int, record *int) {
	if current == 0 {
		on, orig := 1, 0
		return &on, &orig
	}
	return nil, nil
}

// decideIPv6Forward mirrors decideIPForward for
// /proc/sys/net/ipv6/conf/all/forwarding: current=0 enables forwarding and
// records the original 0; current=1 leaves it alone and records nothing.
func decideIPv6Forward(current int) (write *int, record *int) {
	if current == 0 {
		on, orig := 1, 0
		return &on, &orig
	}
	return nil, nil
}

// confHasIPv6Address reports whether any configured [Interface] Address is
// IPv6. Server bring-up only touches IPv6 forwarding when it will actually
// carry IPv6 traffic.
func confHasIPv6Address(conf *config.Config) bool {
	if conf == nil {
		return false
	}
	for _, p := range conf.Addresses.Prefixes() {
		if p.Addr().Unmap().Is6() {
			return true
		}
	}
	return false
}

// serverNftScript renders the deterministic server-side nftables ruleset for
// conf.Peers. It is a wrapper around serverNftScriptForPeers kept for existing
// callers and tests.
func serverNftScript(conf *config.Config) string {
	var peers []config.Peer
	if conf != nil {
		peers = conf.Peers
	}
	return serverNftScriptForPeers(conf, peers)
}

// serverNftScriptForPeers renders the deterministic server-side nftables
// ruleset for an explicit peer list: tunnel DNS ingress, peer isolation drops,
// egress forwarding, and masquerade.
func serverEgress(conf *config.Config) string {
	if conf != nil && conf.Server != nil {
		return conf.Server.Egress
	}
	return ""
}

// serverPeerAddrs holds one peer's normalized (masked, 4-in-6 unmapped),
// deduplicated, sorted v4/v6 prefix lists.
type serverPeerAddrs struct {
	v4 []netip.Prefix
	v6 []netip.Prefix
}

// serverNFTModel is the single collect result consumed by both the nft
// signature and the script renderer, so an update collects peer addresses
// and resolves relay rules exactly once.
type serverNFTModel struct {
	egress string
	peers  []serverPeerAddrs
	relay  []serverRelayRule
}

func collectServerNFTModel(conf *config.Config, peers []config.Peer) serverNFTModel {
	addrs := collectServerPeerAddrs(peers)
	m := serverNFTModel{
		egress: serverEgress(conf),
		peers:  addrs,
	}
	m.relay = serverRelayRules(conf, peers, addrs)
	return m
}

func collectServerPeerAddrs(peers []config.Peer) []serverPeerAddrs {
	addrs := make([]serverPeerAddrs, len(peers))
	for i, p := range peers {
		seen4 := make(map[string]bool)
		seen6 := make(map[string]bool)
		for _, prefix := range p.AllowedIPs.Prefixes() {
			if !prefix.IsValid() {
				continue
			}
			prefix = normalizeServerPrefix(prefix).Masked()
			raw := prefix.String()
			switch {
			case prefix.Addr().Is4():
				if !seen4[raw] {
					seen4[raw] = true
					addrs[i].v4 = append(addrs[i].v4, prefix)
				}
			case prefix.Addr().Is6():
				if !seen6[raw] {
					seen6[raw] = true
					addrs[i].v6 = append(addrs[i].v6, prefix)
				}
			}
		}
		sortServerPrefixes(addrs[i].v4)
		sortServerPrefixes(addrs[i].v6)
	}
	return addrs
}

func sortServerPrefixes(prefixes []netip.Prefix) {
	sort.Slice(prefixes, func(i, j int) bool {
		if c := prefixes[i].Addr().Compare(prefixes[j].Addr()); c != 0 {
			return c < 0
		}
		return prefixes[i].Bits() < prefixes[j].Bits()
	})
}

// unionServerPrefixes merges the union of all peer prefixes into a
// non-overlapping sorted list (adjacent blocks coalesced). nft interval
// sets reject conflicting (overlapping) elements, so the all-peers sets
// must be emitted merged; semantics (address claimed by >=1 peer) are
// unchanged.
func unionServerPrefixes(addrs []serverPeerAddrs, pick func(serverPeerAddrs) []netip.Prefix) []netip.Prefix {
	seen := make(map[string]bool)
	var all []netip.Prefix
	for _, pa := range addrs {
		for _, p := range pick(pa) {
			raw := p.String()
			if !seen[raw] {
				seen[raw] = true
				all = append(all, p)
			}
		}
	}
	sortServerPrefixes(all)
	return mergeServerPrefixes(all)
}

// mergeServerPrefixes coalesces overlapping or adjacent blocks in a
// sorted list. Result blocks are pairwise disjoint and non-adjacent,
// which nft interval sets accept.
func mergeServerPrefixes(prefixes []netip.Prefix) []netip.Prefix {
	if len(prefixes) == 0 {
		return nil
	}
	out := []netip.Prefix{prefixes[0]}
	for _, p := range prefixes[1:] {
		last := out[len(out)-1]
		if merged, ok := mergeTwoServerPrefixes(last, p); ok {
			out[len(out)-1] = merged
			continue
		}
		out = append(out, p)
	}
	return out
}

func mergeTwoServerPrefixes(a, b netip.Prefix) (netip.Prefix, bool) {
	if a.Bits() <= b.Bits() && a.Contains(b.Addr()) {
		return a, true
	}
	if b.Bits() < a.Bits() && b.Contains(a.Addr()) {
		return b, true
	}
	if a.Bits() == b.Bits() && a.Bits() > 0 {
		// Adjacent equal-size blocks in sorted order coalesce iff they are
		// the two halves of their shared parent.
		parent := parentServerPrefix(a)
		if parent.Contains(b.Addr()) {
			halves := splitServerPrefix(parent)
			if halves[0] == a && halves[1] == b {
				return parent, true
			}
		}
	}
	return a, false
}

func parentServerPrefix(p netip.Prefix) netip.Prefix {
	if p.Bits() == 0 {
		return p
	}
	return netip.PrefixFrom(p.Addr(), p.Bits()-1).Masked()
}

func exclusiveServerPrefixes(addrs []serverPeerAddrs, pick func(serverPeerAddrs) []netip.Prefix) [][]netip.Prefix {
	out := make([][]netip.Prefix, len(addrs))
	for i := range addrs {
		// Subtract each other peer's prefixes in place, one at a time,
		// without materializing an O(N) others slice per peer. Disjoint
		// subtrahends are skipped by prefixSubtractOne without copying.
		result := append([]netip.Prefix(nil), pick(addrs[i])...)
		for j := range addrs {
			if j == i {
				continue
			}
			for _, sub := range pick(addrs[j]) {
				result = prefixSubtractOne(result, sub)
				if len(result) == 0 {
					break
				}
			}
			if len(result) == 0 {
				break
			}
		}
		sortServerPrefixes(result)
		out[i] = mergeServerPrefixes(result)
	}
	return out
}

// prefixSubtractOne returns mine minus sub. Prefixes are CIDR blocks: two
// blocks are either disjoint or nested, so a partially overlapping
// subtrahend strictly inside a mine prefix splits that prefix into halves
// recursively (prefixSplitExcluding). Subtrahends disjoint from every
// surviving piece are skipped without copying (the common disjoint /32
// case then costs only containment checks).
func prefixSubtractOne(mine []netip.Prefix, sub netip.Prefix) []netip.Prefix {
	overlaps := false
	for _, p := range mine {
		if p.Addr().Is4() == sub.Addr().Is4() && (p.Contains(sub.Addr()) || sub.Contains(p.Addr())) {
			overlaps = true
			break
		}
	}
	if !overlaps {
		return mine
	}
	var next []netip.Prefix
	for _, p := range mine {
		next = append(next, prefixSubtract(p, sub)...)
	}
	return next
}

func prefixSubtract(p, sub netip.Prefix) []netip.Prefix {
	if p.Addr().Is4() != sub.Addr().Is4() {
		return []netip.Prefix{p}
	}
	if !p.Contains(sub.Addr()) && !sub.Contains(p.Addr()) {
		return []netip.Prefix{p}
	}
	if sub.Bits() <= p.Bits() {
		return nil
	}
	return prefixSplitExcluding(p, sub)
}

func prefixSplitExcluding(p, sub netip.Prefix) []netip.Prefix {
	// Disjoint check first: equal-bit disjoint prefixes must survive.
	if !p.Contains(sub.Addr()) && !sub.Contains(p.Addr()) {
		return []netip.Prefix{p}
	}
	if sub.Bits() <= p.Bits() {
		return nil
	}
	halves := splitServerPrefix(p)
	var out []netip.Prefix
	for _, h := range halves {
		out = append(out, prefixSplitExcluding(h, sub)...)
	}
	return out
}

func splitServerPrefix(p netip.Prefix) [2]netip.Prefix {
	bits := p.Bits() + 1
	first := netip.PrefixFrom(p.Addr(), bits)
	buf := p.Addr().AsSlice()
	buf[(bits-1)/8] |= 1 << (7 - uint((bits-1)%8))
	secondAddr, ok := netip.AddrFromSlice(buf)
	if !ok {
		return [2]netip.Prefix{first, first}
	}
	return [2]netip.Prefix{first, netip.PrefixFrom(secondAddr, bits)}
}

// serverNftScriptForPeers renders the deterministic server-side nftables
// ruleset for an explicit peer list: tunnel DNS ingress, whitelisted hub-relay
// accepts, peer isolation, egress forwarding, and masquerade. It collects
// the shared model once and renders from it.
func serverNftScriptForPeers(conf *config.Config, peers []config.Peer) string {
	return serverNftScriptForModel(collectServerNFTModel(conf, peers))
}

// serverNftScriptForModel renders a previously collected model. Total
// rendered elements are O(total prefixes): the all-peers sets hold the union
// once, and each per-peer exclusive set holds that peer's own prefixes minus
// every other peer's prefixes.
func serverNftScriptForModel(m serverNFTModel) string {
	// Sets are derived here (render-only); the signature over the same
	// model needs only egress + per-peer lists + resolved relay rules.
	allV4 := unionServerPrefixes(m.peers, func(a serverPeerAddrs) []netip.Prefix { return a.v4 })
	allV6 := unionServerPrefixes(m.peers, func(a serverPeerAddrs) []netip.Prefix { return a.v6 })
	exclV4 := exclusiveServerPrefixes(m.peers, func(a serverPeerAddrs) []netip.Prefix { return a.v4 })
	exclV6 := exclusiveServerPrefixes(m.peers, func(a serverPeerAddrs) []netip.Prefix { return a.v6 })
	var b strings.Builder
	b.Grow(serverNFTScriptSizeHint(m, allV4, allV6, exclV4, exclV6))
	fmt.Fprintf(&b, "table inet %s {\n", ServerNFTTableName)
	writeServerNFTSet(&b, "wb_peers_v4", "ipv4_addr", allV4)
	writeServerNFTSet(&b, "wb_peers_v6", "ipv6_addr", allV6)
	for i := range m.peers {
		writeServerNFTSet(&b, fmt.Sprintf("wb_peer_%d_v4", i), "ipv4_addr", exclV4[i])
		writeServerNFTSet(&b, fmt.Sprintf("wb_peer_%d_v6", i), "ipv6_addr", exclV6[i])
	}

	b.WriteString("    chain input {\n")
	b.WriteString("        type filter hook input priority filter; policy accept;\n")
	fmt.Fprintf(&b, "        iifname %q udp dport 53 accept\n", serverInterfaceName)
	fmt.Fprintf(&b, "        iifname %q tcp dport 53 accept\n", serverInterfaceName)
	b.WriteString("    }\n")

	b.WriteString("    chain forward {\n")
	b.WriteString("        type filter hook forward priority filter; policy accept;\n")
	writeServerRelayAccepts(&b, m.relay)
	writeServerIsolationJump(&b, allV4, allV6)
	fmt.Fprintf(&b, "        iifname %q oifname %q ct state established,related accept\n", serverInterfaceName, m.egress)
	fmt.Fprintf(&b, "        iifname %q oifname %q accept\n", serverInterfaceName, m.egress)
	b.WriteString("    }\n")

	writeServerIsolationChain(&b, m, allV4, allV6, exclV4, exclV6)

	b.WriteString("    chain postrouting {\n")
	b.WriteString("        type nat hook postrouting priority srcnat; policy accept;\n")
	fmt.Fprintf(&b, "        oifname %q masquerade\n", m.egress)
	b.WriteString("    }\n")

	b.WriteString("}\n")
	return b.String()
}

func serverNFTScriptSizeHint(m serverNFTModel, allV4, allV6 []netip.Prefix, exclV4, exclV6 [][]netip.Prefix) int {
	n := 1024 + len(allV4)*20 + len(allV6)*24 + len(m.relay)*160
	for i := range m.peers {
		n += len(exclV4[i])*20 + len(exclV6[i])*24 + 80
	}
	return n
}

func writeServerNFTSet(b *strings.Builder, name, fam string, prefixes []netip.Prefix) {
	if len(prefixes) == 0 {
		return
	}
	fmt.Fprintf(b, "    set %s {\n", name)
	fmt.Fprintf(b, "        type %s\n", fam)
	b.WriteString("        flags interval\n")
	b.WriteString("        elements = { ")
	for i, p := range prefixes {
		if i > 0 {
			b.WriteString(", ")
		}
		b.WriteString(p.String())
	}
	b.WriteString(" }\n")
	b.WriteString("    }\n")
}

// writeServerIsolationJump emits the forward-chain jump into peer_isolation
// only when at least one family has an all-peers set.
func writeServerIsolationJump(b *strings.Builder, allV4, allV6 []netip.Prefix) {
	if len(allV4) == 0 && len(allV6) == 0 {
		return
	}
	fmt.Fprintf(b, "        iifname %q jump peer_isolation\n", serverInterfaceName)
}

// writeServerIsolationChain renders the peer_isolation chain: one return per
// peer/family whose exclusive set is non-empty, then one final drop per
// family with a non-empty all-peers set. Return exits peer_isolation back
// to forward after the jump (legacy own-peer fall-through); non-exclusive
// peer traffic falls through to the drops.
func writeServerIsolationChain(b *strings.Builder, m serverNFTModel, allV4, allV6 []netip.Prefix, exclV4, exclV6 [][]netip.Prefix) {
	if len(allV4) == 0 && len(allV6) == 0 {
		return
	}
	b.WriteString("    chain peer_isolation {\n")
	for i := range m.peers {
		if len(exclV4[i]) > 0 {
			fmt.Fprintf(b, "        iifname %q ip saddr @wb_peer_%d_v4 ip daddr @wb_peer_%d_v4 return\n", serverInterfaceName, i, i)
		}
	}
	for i := range m.peers {
		if len(exclV6[i]) > 0 {
			fmt.Fprintf(b, "        iifname %q ip6 saddr @wb_peer_%d_v6 ip6 daddr @wb_peer_%d_v6 return\n", serverInterfaceName, i, i)
		}
	}
	if len(allV4) > 0 {
		fmt.Fprintf(b, "        iifname %q ip saddr @wb_peers_v4 ip daddr @wb_peers_v4 counter drop\n", serverInterfaceName)
	}
	if len(allV6) > 0 {
		fmt.Fprintf(b, "        iifname %q ip6 saddr @wb_peers_v6 ip6 daddr @wb_peers_v6 counter drop\n", serverInterfaceName)
	}
	b.WriteString("    }\n")
}

// serverRelayRule is one resolved, renderable hub-relay accept rule.
type serverRelayRule struct {
	proto    string
	srcAddrs []netip.Prefix
	dstAddrs []netip.Prefix
	from     string
	to       string
}

// serverRelayPairs returns the configured relay pair whitelist in canonical
// sorted order with duplicates removed. Pair order is normalized so rendering
// and signatures stay deterministic even if callers build config directly.
func serverRelayPairs(conf *config.Config) []config.RelayPair {
	if conf == nil || conf.Server == nil || conf.Server.Coord == nil {
		return nil
	}
	raw := conf.Server.Coord.RelayPairs
	if len(raw) == 0 {
		return nil
	}
	pairs := make([]config.RelayPair, 0, len(raw))
	for _, p := range raw {
		if p.A == "" || p.B == "" || p.A == p.B {
			continue
		}
		if p.A > p.B {
			p.A, p.B = p.B, p.A
		}
		pairs = append(pairs, p)
	}
	sort.Slice(pairs, func(i, j int) bool {
		if pairs[i].A != pairs[j].A {
			return pairs[i].A < pairs[j].A
		}
		return pairs[i].B < pairs[j].B
	})
	out := pairs[:0]
	for _, p := range pairs {
		if len(out) > 0 && out[len(out)-1] == p {
			continue
		}
		out = append(out, p)
	}
	return out
}

// serverRelayRules resolves relay-pairs names against the active peer list.
// Resolution is fail-closed: a pair with an unknown name, or a name that maps
// to more than one peer, contributes no rules at all.
func serverRelayRules(conf *config.Config, peers []config.Peer, addrs []serverPeerAddrs) []serverRelayRule {
	pairs := serverRelayPairs(conf)
	if len(pairs) == 0 {
		return nil
	}
	nameCount := make(map[string]int, len(peers))
	nameIndex := make(map[string]int, len(peers))
	for i, p := range peers {
		if p.Name == "" {
			continue
		}
		nameCount[p.Name]++
		if nameCount[p.Name] == 1 {
			nameIndex[p.Name] = i
		}
	}
	resolve := func(name string) (int, bool) {
		if nameCount[name] != 1 {
			return 0, false
		}
		idx, ok := nameIndex[name]
		return idx, ok
	}

	var rules []serverRelayRule
	for _, proto := range []string{"ip", "ip6"} {
		for _, pair := range pairs {
			ia, okA := resolve(pair.A)
			ib, okB := resolve(pair.B)
			if !okA || !okB || ia == ib {
				continue
			}
			var srcA, srcB []netip.Prefix
			if proto == "ip" {
				srcA, srcB = addrs[ia].v4, addrs[ib].v4
			} else {
				srcA, srcB = addrs[ia].v6, addrs[ib].v6
			}
			if len(srcA) == 0 || len(srcB) == 0 {
				continue
			}
			rules = append(rules,
				serverRelayRule{proto: proto, srcAddrs: srcA, dstAddrs: srcB, from: pair.A, to: pair.B},
				serverRelayRule{proto: proto, srcAddrs: srcB, dstAddrs: srcA, from: pair.B, to: pair.A},
			)
		}
	}
	return rules
}

func writeServerRelayAccepts(b *strings.Builder, rules []serverRelayRule) {
	for _, r := range rules {
		comment := fmt.Sprintf("woobeat-relay:%s:%s->%s", r.proto, r.from, r.to)
		fmt.Fprintf(b, "        iifname %q oifname %q %s saddr %s %s daddr %s counter accept comment %q\n",
			serverInterfaceName, serverInterfaceName, r.proto, nftPrefixAddrSet(r.srcAddrs), r.proto, nftPrefixAddrSet(r.dstAddrs), comment)
	}
}

func nftPrefixAddrSet(prefixes []netip.Prefix) string {
	if len(prefixes) == 1 {
		return prefixes[0].String()
	}
	parts := make([]string, len(prefixes))
	for i, p := range prefixes {
		parts[i] = p.String()
	}
	return "{ " + strings.Join(parts, ", ") + " }"
}

// serverNftSignature captures every input that serverNftScriptForPeers
// renders, so hot updates can skip an unchanged nftables reload.
func serverNftSignature(conf *config.Config, peers []config.Peer) string {
	return serverNftSignatureForModel(collectServerNFTModel(conf, peers))
}

// serverNftSignatureForModel derives the signature from an already
// collected model. It changes iff egress, any per-peer address set, or any
// resolved relay rule changes; unresolved relay pairs contribute nothing.
func serverNftSignatureForModel(m serverNFTModel) string {
	var b strings.Builder
	b.Grow(serverNftSignatureSizeHint(m))
	b.WriteString(m.egress)
	for _, pa := range m.peers {
		b.WriteByte(0)
		for _, p := range pa.v4 {
			b.WriteString(p.String())
			b.WriteByte(',')
		}
		b.WriteByte(1)
		for _, p := range pa.v6 {
			b.WriteString(p.String())
			b.WriteByte(',')
		}
	}
	for _, r := range m.relay {
		b.WriteByte(2)
		b.WriteString(r.proto)
		b.WriteByte(0)
		b.WriteString(r.from)
		b.WriteString("->")
		b.WriteString(r.to)
		b.WriteByte(1)
		for _, p := range r.srcAddrs {
			b.WriteString(p.String())
			b.WriteByte(',')
		}
		b.WriteByte(1)
		for _, p := range r.dstAddrs {
			b.WriteString(p.String())
			b.WriteByte(',')
		}
	}
	return b.String()
}

func serverNftSignatureSizeHint(m serverNFTModel) int {
	n := len(m.egress) + 8
	for _, pa := range m.peers {
		n += 2 + (len(pa.v4)+len(pa.v6))*20
	}
	for _, r := range m.relay {
		n += 4 + len(r.proto) + len(r.from) + len(r.to) + (len(r.srcAddrs)+len(r.dstAddrs))*20
	}
	return n
}

func normalizeServerPrefix(p netip.Prefix) netip.Prefix {
	addr := p.Addr()
	if addr.Is4In6() && p.Bits() >= 96 {
		return netip.PrefixFrom(addr.Unmap(), p.Bits()-96)
	}
	return p
}

func nftAddrSet(addrs []string) string {
	if len(addrs) == 1 {
		return addrs[0]
	}
	return "{ " + strings.Join(addrs, ", ") + " }"
}
