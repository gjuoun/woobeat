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

func sameEndpointList(a, b []string) bool {
	return slices.Equal(normalizeEndpointStrings(a), normalizeEndpointStrings(b))
}

func endpointsChanged(last, current []string) bool {
	return !sameEndpointList(last, current)
}

const endpointResampleInterval = 30 * time.Second

type endpointRefreshState struct {
	advertise    bool
	lastReported []string
	haveReported bool
	resamples    int
}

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

func (s *endpointRefreshState) decide(candidates []string) (report bool, desired []string) {
	return endpointReportDecision(s.advertise, candidates, s.lastReported, s.haveReported)
}

func (s *endpointRefreshState) onPeriodicTick() bool {
	if !s.advertise {
		return false
	}
	s.resamples++
	return true
}

func (s *endpointRefreshState) commit(desired []string) {
	s.lastReported = append([]string(nil), desired...)
	s.haveReported = true
}

func loadBootstrapTokenHashes(path string) ([][]byte, error) {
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

func parseConfigKey(s string) (config.Key, error) {
	var k config.Key
	if err := k.UnmarshalText([]byte(strings.TrimSpace(s))); err != nil {
		return config.Key{}, fmt.Errorf("public key %q: %w", s, err)
	}
	return k, nil
}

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
