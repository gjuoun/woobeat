package main

import (
	"crypto/sha256"
	"fmt"
	"net"
	"net/netip"
	"os"
	"runtime"
	"slices"
	"strings"
	"time"

	"woobeat/internal/config"
	"woobeat/internal/coord"
)

// endpointCandidateStrings renders candidate endpoints as sorted,
// deduplicated "ip:port" strings so reporting and change detection are
// deterministic.
func endpointCandidateStrings(candidates []netip.AddrPort) []string {
	out := make([]string, 0, len(candidates))
	for _, ap := range candidates {
		if !ap.IsValid() {
			continue
		}
		out = append(out, ap.String())
	}
	return normalizeEndpointStrings(out)
}

// normalizeEndpointStrings trims, drops blanks, deduplicates and sorts a
// reported endpoint list. The returned slice is always non-nil.
func normalizeEndpointStrings(eps []string) []string {
	out := make([]string, 0, len(eps))
	seen := make(map[string]struct{}, len(eps))
	for _, ep := range eps {
		ep = strings.TrimSpace(ep)
		if ep == "" {
			continue
		}
		if _, dup := seen[ep]; dup {
			continue
		}
		seen[ep] = struct{}{}
		out = append(out, ep)
	}
	slices.Sort(out)
	return out
}

// sameEndpointList reports whether two endpoint lists describe the same set.
func sameEndpointList(a, b []string) bool {
	return slices.Equal(normalizeEndpointStrings(a), normalizeEndpointStrings(b))
}

// endpointsChanged reports whether the current candidate list differs from
// the last successfully reported one.
func endpointsChanged(last, current []string) bool {
	return !sameEndpointList(last, current)
}

// endpointResampleInterval is how often the client re-enumerates local
// interface addresses. Local network changes do not bump the coordinator
// snapshot version, so without a periodic trigger new candidates would never
// be reported. 30s keeps snapshot candidates fresh within the 35s acceptance
// bound while avoiding constant interface enumeration.
const endpointResampleInterval = 30 * time.Second

// endpointRefreshState tracks one client's endpoint advertisement decisions.
// Methods are pure state transitions (no I/O) so periodic trigger behavior is
// unit-testable.
type endpointRefreshState struct {
	advertise    bool
	lastReported []string
	haveReported bool
	resamples    int
}

// endpointReportDecision decides whether the sampled candidate list must be
// PUT to the coordinator. With advertising enabled only a normalized change
// from the last successful report triggers a PUT. With advertising disabled
// the desired list is empty, so an earlier run's candidates are withdrawn
// once and nothing is reported afterwards.
func endpointReportDecision(advertise bool, candidates, lastReported []string, haveReported bool) (report bool, desired []string) {
	desired = []string{}
	if advertise {
		desired = normalizeEndpointStrings(candidates)
	}
	if haveReported && !endpointsChanged(lastReported, desired) {
		return false, desired
	}
	return true, desired
}

// decide returns whether (and with what list) the sampled candidates must be
// reported now.
func (s *endpointRefreshState) decide(candidates []string) (report bool, desired []string) {
	return endpointReportDecision(s.advertise, candidates, s.lastReported, s.haveReported)
}

// onPeriodicTick records a periodic resample trigger. It returns false when
// advertisement is disabled so the caller neither samples nor reports.
func (s *endpointRefreshState) onPeriodicTick() bool {
	if !s.advertise {
		return false
	}
	s.resamples++
	return true
}

// commit records a successful report so identical samples are not re-PUT.
func (s *endpointRefreshState) commit(desired []string) {
	s.lastReported = append([]string(nil), desired...)
	s.haveReported = true
}

// loadBootstrapTokenHashes reads one bootstrap token per line, trims
// whitespace, skips blank lines and # comments, and returns sha256 hashes in
// the form coord.Registry.AddBootstrapHashes expects.
func loadBootstrapTokenHashes(path string) ([][]byte, error) {
	// Token files (bootstrap tokens and the admin token, which shares this
	// reader) must be mode 0600; refuse group/other-readable files instead
	// of silently trusting them. Windows synthesizes permissive mode bits
	// in Go, so the check is skipped there.
	if runtime.GOOS != "windows" {
		info, err := os.Stat(path)
		if err != nil {
			return nil, fmt.Errorf("read bootstrap tokens %s: %w", path, err)
		}
		if info.Mode().Perm()&0o077 != 0 {
			return nil, fmt.Errorf("read bootstrap tokens %s: mode %04o is too permissive: chmod 600 %s", path, info.Mode().Perm(), path)
		}
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read bootstrap tokens %s: %w", path, err)
	}
	var hashes [][]byte
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		sum := sha256.Sum256([]byte(line))
		hashes = append(hashes, append([]byte(nil), sum[:]...))
	}
	return hashes, nil
}

// parseConfigKey decodes a base64 WireGuard public key from a snapshot.
func parseConfigKey(s string) (config.Key, error) {
	var k config.Key
	if err := k.UnmarshalText([]byte(strings.TrimSpace(s))); err != nil {
		return config.Key{}, fmt.Errorf("public key %q: %w", s, err)
	}
	return k, nil
}

// serverPeerFromSnapshot builds the client's single server peer from a
// coordinator snapshot.
// tunnelDestinationCIDRs returns the destination CIDRs named by tunnel rules.
// A coordinator snapshot only grants the pool, so a destination outside it
// (for example a server egress network) needs its CIDR added to the server
// peer's allowed-ips too, or WireGuard has no cryptokey route for it.
func tunnelDestinationCIDRs(conf *config.Config) []netip.Prefix {
	if conf == nil {
		return nil
	}
	var out []netip.Prefix
	for _, r := range conf.Rules {
		if r.Action != config.ActionTunnel {
			continue
		}
		out = append(out, r.Match.DestinationCIDR.Prefixes()...)
	}
	return out
}

func serverPeerFromSnapshotWithRoutes(snap coord.Snapshot, extra []netip.Prefix) (config.Peer, error) {
	peer, err := serverPeerFromSnapshot(snap)
	if err != nil {
		return config.Peer{}, err
	}
	all := append(peer.AllowedIPs.Prefixes(), extra...)
	allowed, err := config.NewPrefixList(all)
	if err != nil {
		return config.Peer{}, fmt.Errorf("coordinator server allowed-ips: %w", err)
	}
	peer.AllowedIPs = allowed
	return peer, nil
}

func serverPeerFromSnapshot(snap coord.Snapshot) (config.Peer, error) {
	key, err := parseConfigKey(snap.Server.PublicKey)
	if err != nil {
		return config.Peer{}, fmt.Errorf("coordinator server %w", err)
	}
	endpoint, err := config.ParseEndpoint(strings.TrimSpace(snap.Server.Endpoint))
	if err != nil {
		return config.Peer{}, fmt.Errorf("coordinator server endpoint: %w", err)
	}
	pool, err := netip.ParsePrefix(strings.TrimSpace(snap.Server.Pool))
	if err != nil {
		return config.Peer{}, fmt.Errorf("coordinator server pool %q: %w", snap.Server.Pool, err)
	}
	allowed, err := config.NewPrefixList([]netip.Prefix{pool})
	if err != nil {
		return config.Peer{}, fmt.Errorf("coordinator server allowed-ips: %w", err)
	}
	return config.Peer{PublicKey: key, Endpoint: endpoint, AllowedIPs: allowed}, nil
}

// peersFromSnapshot converts every node in the coordinator snapshot into a
// server peer with a host route (/32 for IPv4, /128 for IPv6). Entries with malformed keys
// or addresses are skipped so one bad record cannot block the rest of the
// peer set from being applied.
func peersFromSnapshot(snap coord.Snapshot) []config.Peer {
	out := make([]config.Peer, 0, len(snap.Peers))
	for _, node := range snap.Peers {
		key, err := parseConfigKey(node.PublicKey)
		if err != nil {
			continue
		}
		ip, err := netip.ParseAddr(strings.TrimSpace(node.AllowedIP))
		if err != nil {
			continue
		}
		prefix := netip.PrefixFrom(ip, ip.BitLen())
		allowed, err := config.NewPrefixList([]netip.Prefix{prefix})
		if err != nil {
			continue
		}
		out = append(out, config.Peer{Name: node.Name, PublicKey: key, AllowedIPs: allowed})
	}
	return out
}

// directCandidatesFromSnapshot builds the ordered direct-peer candidate
// queues from a coordinator snapshot. The local node (matched by public
// key) and peers without any usable endpoint are skipped. Queue order is
// same-subnet advertised > server-observed > remaining advertised (see
// orderedDirectEndpoints); the tracker installs the queue head first.
func directCandidatesFromSnapshot(snap coord.Snapshot, ownPub string, localAddrs []netip.Addr) []directPeerCandidate {
	ownPub = strings.TrimSpace(ownPub)
	out := make([]directPeerCandidate, 0, len(snap.Peers))
	for _, node := range snap.Peers {
		if ownPub != "" && strings.TrimSpace(node.PublicKey) == ownPub {
			continue
		}
		cand := directPeerCandidatesFromNode(node, localAddrs)
		if cand == nil {
			continue
		}
		out = append(out, *cand)
	}
	return out
}

// localRecordsFromSnapshot maps snapshot DNS short names to addresses.
// Malformed entries are skipped rather than failing the update: one bad
// record from the coordinator should not take down the local DNS table.
func localRecordsFromSnapshot(snap coord.Snapshot) map[string]netip.Addr {
	out := make(map[string]netip.Addr, len(snap.DNS))
	for name, raw := range snap.DNS {
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		addr, err := netip.ParseAddr(strings.TrimSpace(raw))
		if err != nil {
			continue
		}
		out[name] = addr
	}
	return out
}

// tunnelAddrHost extracts the IP part of a snapshot TunnelAddr, accepting a
// bare IP, an IP:port, or a host:port pair.
func tunnelAddrHost(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if addr, err := netip.ParseAddr(s); err == nil {
		return addr.String(), nil
	}
	if ap, err := netip.ParseAddrPort(s); err == nil {
		return ap.Addr().String(), nil
	}
	host, _, err := net.SplitHostPort(s)
	if err != nil {
		return "", fmt.Errorf("%q is not an IP or host:port", raw)
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return "", fmt.Errorf("%q: %w", raw, err)
	}
	return addr.String(), nil
}

// applySnapshotToConfig rewrites a client config from a coordinator snapshot.
// The local node is matched by public key first, then by name. The interface
// address keeps the node IP with the pool prefix length, and the server peer
// owns the whole pool.
func applySnapshotToConfig(conf *config.Config, snap coord.Snapshot, ownPubkey, ownName string) error {
	ownPubkey = strings.TrimSpace(ownPubkey)
	ownName = strings.TrimSpace(ownName)

	var own *coord.Node
	for i := range snap.Peers {
		if ownPubkey != "" && snap.Peers[i].PublicKey == ownPubkey {
			own = &snap.Peers[i]
			break
		}
	}
	if own == nil {
		for i := range snap.Peers {
			if snap.Peers[i].Name == ownName {
				own = &snap.Peers[i]
				break
			}
		}
	}
	if own == nil {
		return fmt.Errorf("coordinator snapshot has no node matching public key %q or name %q", ownPubkey, ownName)
	}

	ownIP, err := netip.ParseAddr(strings.TrimSpace(own.AllowedIP))
	if err != nil {
		return fmt.Errorf("coordinator node %q allowed ip %q: %w", own.Name, own.AllowedIP, err)
	}
	pool, err := netip.ParsePrefix(strings.TrimSpace(snap.Server.Pool))
	if err != nil {
		return fmt.Errorf("coordinator server pool %q: %w", snap.Server.Pool, err)
	}
	if pool.Addr().Is4() != ownIP.Is4() || pool.Bits() > ownIP.BitLen() {
		return fmt.Errorf("coordinator node address %s does not fit pool %s", ownIP, pool)
	}
	addresses, err := config.NewAddressList([]netip.Prefix{netip.PrefixFrom(ownIP, pool.Bits())})
	if err != nil {
		return fmt.Errorf("coordinator address: %w", err)
	}
	serverPeer, err := serverPeerFromSnapshotWithRoutes(snap, tunnelDestinationCIDRs(conf))
	if err != nil {
		return err
	}

	conf.Addresses = addresses
	conf.Peers = []config.Peer{serverPeer}

	if conf.DNS != nil {
		conf.DNS.LocalSuffix = snap.Server.DNSSuffix
		conf.DNS.LocalRecords = localRecordsFromSnapshot(snap)
		if len(conf.DNS.TunnelUpstream) == 0 {
			host, err := tunnelAddrHost(snap.Server.TunnelAddr)
			if err != nil {
				return fmt.Errorf("coordinator tunnel address: %w", err)
			}
			conf.DNS.TunnelUpstream = []config.Endpoint{{Host: host, Port: config.Port(53)}}
		}
	}
	return nil
}
