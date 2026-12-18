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

type serverPeerAddrs struct {
	v4 []string
	v6 []string
}

func collectServerPeerAddrs(peers []config.Peer) []serverPeerAddrs {
	addrs := make([]serverPeerAddrs, len(peers))
	for i, p := range peers {
		for _, prefix := range p.AllowedIPs.Prefixes() {
			prefix = normalizeServerPrefix(prefix).Masked()
			raw := prefix.String()
			switch {
			case prefix.Addr().Is4():
				addrs[i].v4 = appendUniqueAddr(addrs[i].v4, raw)
			case prefix.Addr().Is6():
				addrs[i].v6 = appendUniqueAddr(addrs[i].v6, raw)
			}
		}
	}
	return addrs
}

func appendUniqueAddr(dst []string, addr string) []string {
	for _, existing := range dst {
		if existing == addr {
			return dst
		}
	}
	return append(dst, addr)
}

// serverNftScriptForPeers renders the deterministic server-side nftables
// ruleset for an explicit peer list: tunnel DNS ingress, whitelisted hub-relay
// accepts, peer isolation drops, egress forwarding, and masquerade.
//
// Peer isolation is rendered as one drop rule per source peer whose
// destination set is the union of every other peer's addresses. Because all
// isolation rules are drops, this is the same set of (source, destination)
// pairs as the pairwise O(N^2) expansion, with O(N) rules instead.
func serverNftScriptForPeers(conf *config.Config, peers []config.Peer) string {
	egress := serverEgress(conf)
	addrs := collectServerPeerAddrs(peers)
	v4 := make([][]string, len(addrs))
	v6 := make([][]string, len(addrs))
	for i := range addrs {
		v4[i] = addrs[i].v4
		v6[i] = addrs[i].v6
	}
	relayRules := serverRelayRules(conf, peers, addrs)

	var b strings.Builder
	fmt.Fprintf(&b, "table inet %s {\n", ServerNFTTableName)

	b.WriteString("    chain input {\n")
	b.WriteString("        type filter hook input priority filter; policy accept;\n")
	fmt.Fprintf(&b, "        iifname %q udp dport 53 accept\n", serverInterfaceName)
	fmt.Fprintf(&b, "        iifname %q tcp dport 53 accept\n", serverInterfaceName)
	b.WriteString("    }\n")

	b.WriteString("    chain forward {\n")
	b.WriteString("        type filter hook forward priority filter; policy accept;\n")
	writeServerRelayAccepts(&b, relayRules)
	writeServerIsolationDrops(&b, "ip", v4)
	writeServerIsolationDrops(&b, "ip6", v6)
	fmt.Fprintf(&b, "        iifname %q oifname %q ct state established,related accept\n", serverInterfaceName, egress)
	fmt.Fprintf(&b, "        iifname %q oifname %q accept\n", serverInterfaceName, egress)
	b.WriteString("    }\n")

	b.WriteString("    chain postrouting {\n")
	b.WriteString("        type nat hook postrouting priority srcnat; policy accept;\n")
	fmt.Fprintf(&b, "        oifname %q masquerade\n", egress)
	b.WriteString("    }\n")

	b.WriteString("}\n")
	return b.String()
}

// serverRelayRule is one resolved, renderable hub-relay accept rule.
type serverRelayRule struct {
	proto    string
	srcAddrs []string
	dstAddrs []string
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
			var srcA, srcB []string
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
			serverInterfaceName, serverInterfaceName, r.proto, nftAddrSet(r.srcAddrs), r.proto, nftAddrSet(r.dstAddrs), comment)
	}
}

// writeServerIsolationDrops renders drop rules equivalent to every ordered
// cross-peer pair: for source peer i, drop traffic to the union of all peer j
// address sets with j != i. Address multiplicity is tracked so overlapping
// peer prefixes keep the exact pairwise semantics.
func writeServerIsolationDrops(b *strings.Builder, proto string, peerSets [][]string) {
	counts := make(map[string]int)
	var order []string
	for _, set := range peerSets {
		for _, addr := range set {
			if counts[addr] == 0 {
				order = append(order, addr)
			}
			counts[addr]++
		}
	}
	if len(order) == 0 {
		return
	}
	for _, src := range peerSets {
		if len(src) == 0 {
			continue
		}
		own := make(map[string]bool, len(src))
		for _, addr := range src {
			own[addr] = true
		}
		dest := make([]string, 0, len(order))
		for _, addr := range order {
			n := counts[addr]
			if own[addr] {
				n--
			}
			if n > 0 {
				dest = append(dest, addr)
			}
		}
		if len(dest) == 0 {
			continue
		}
		fmt.Fprintf(b, "        iifname %q %s saddr %s %s daddr %s counter drop\n",
			serverInterfaceName, proto, nftAddrSet(src), proto, nftAddrSet(dest))
	}
}

// serverNftSignature captures every input that serverNftScriptForPeers
// renders, so hot updates can skip an unchanged nftables reload.
func serverNftSignature(conf *config.Config, peers []config.Peer) string {
	peerAddrs := collectServerPeerAddrs(peers)
	var b strings.Builder
	b.WriteString(serverEgress(conf))
	for _, pa := range peerAddrs {
		b.WriteByte(0)
		for _, addr := range pa.v4 {
			b.WriteString(addr)
			b.WriteByte(',')
		}
		b.WriteByte(1)
		for _, addr := range pa.v6 {
			b.WriteString(addr)
			b.WriteByte(',')
		}
	}
	for _, r := range serverRelayRules(conf, peers, peerAddrs) {
		b.WriteByte(2)
		b.WriteString(r.proto)
		b.WriteByte(0)
		b.WriteString(r.from)
		b.WriteString("->")
		b.WriteString(r.to)
		b.WriteByte(1)
		for _, addr := range r.srcAddrs {
			b.WriteString(addr)
			b.WriteByte(',')
		}
		b.WriteByte(1)
		for _, addr := range r.dstAddrs {
			b.WriteString(addr)
			b.WriteByte(',')
		}
	}
	return b.String()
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
