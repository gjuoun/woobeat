package main

import (
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"woobeat/internal/config"
	"woobeat/internal/coord"
)

// Direct-peer policy timeouts. A freshly added direct peer that never
// handshakes is dropped after directNoHandshakeTimeout; a peer that did
// handshake but whose last handshake is older than directStaleTimeout is
// dropped. Either drop starts a directCooldown during which the peer is not
// re-added, so a flapping peer cannot churn UpdatePeers every second.
const (
	directNoHandshakeTimeout = 15 * time.Second
	directStaleTimeout       = 30 * time.Second
	directCooldown           = 60 * time.Second
)

// localInterfaceAddrs enumerates local unicast interface addresses for
// same-subnet endpoint selection. Unspecified, multicast and loopback
// addresses are dropped (they are never advertised candidates either).
func localInterfaceAddrs() []netip.Addr {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	seen := make(map[netip.Addr]struct{})
	out := make([]netip.Addr, 0)
	for _, iface := range ifaces {
		// Point-to-point interfaces are tunnels (ours included): their
		// addresses are overlay addresses, never LAN endpoint candidates.
		if iface.Flags&net.FlagPointToPoint != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			var ip netip.Addr
			switch v := a.(type) {
			case *net.IPNet:
				ip, _ = netip.AddrFromSlice(v.IP)
			case *net.IPAddr:
				ip, _ = netip.AddrFromSlice(v.IP)
			default:
				continue
			}
			if !ip.IsValid() {
				continue
			}
			ip = ip.Unmap()
			if ip.IsUnspecified() || ip.IsMulticast() || ip.IsLoopback() {
				continue
			}
			if _, dup := seen[ip]; dup {
				continue
			}
			seen[ip] = struct{}{}
			out = append(out, ip)
		}
	}
	slices.SortFunc(out, func(a, b netip.Addr) int { return a.Compare(b) })
	return out
}

// candidateIP extracts the IP literal from a "host:port" endpoint string.
// Hostname endpoints have no IP literal and report false; they can still be
// selected by the sorted fallback in selectDirectEndpoint.
func candidateIP(endpoint string) (netip.Addr, bool) {
	host, _, err := net.SplitHostPort(strings.TrimSpace(endpoint))
	if err != nil {
		return netip.Addr{}, false
	}
	ip, err := netip.ParseAddr(strings.TrimSpace(host))
	if err != nil {
		return netip.Addr{}, false
	}
	return ip.Unmap(), true
}

// sameDirectSubnet reports whether cand shares a LAN subnet with local.
// localAddrs are bare addresses without a prefix length, so the conventional
// LAN segment sizes are used: /24 for IPv4 and /64 for IPv6.
func sameDirectSubnet(local, cand netip.Addr) bool {
	local = local.Unmap()
	cand = cand.Unmap()
	if !local.IsValid() || !cand.IsValid() || local.Is4() != cand.Is4() {
		return false
	}
	bits := 64
	if local.Is4() {
		bits = 24
	}
	return netip.PrefixFrom(local, bits).Contains(cand)
}

// selectDirectEndpoint picks one endpoint from an already sorted candidate
// list: the first candidate sharing a subnet with any local address wins,
// otherwise the sorted-first candidate is the deterministic fallback.
func selectDirectEndpoint(sorted []string, localAddrs []netip.Addr) (string, bool) {
	for _, ep := range sorted {
		ip, ok := candidateIP(ep)
		if !ok {
			continue
		}
		for _, local := range localAddrs {
			if sameDirectSubnet(local, ip) {
				return ep, true
			}
		}
	}
	if len(sorted) > 0 {
		return sorted[0], true
	}
	return "", false
}

// directPeersFromSnapshot builds direct WireGuard peers from a coordinator
// snapshot. The local node (matched by public key) and peers without any
// usable endpoint candidates are skipped. Each peer gets the selected
// endpoint (same "host:port" form as Node.Endpoints) and a single host
// route for its AllowedIP (/32 for IPv4, /128 for IPv6).
func directPeersFromSnapshot(snap coord.Snapshot, ownPub string, localAddrs []netip.Addr) []config.Peer {
	ownPub = strings.TrimSpace(ownPub)
	out := make([]config.Peer, 0, len(snap.Peers))
	for _, node := range snap.Peers {
		if ownPub != "" && strings.TrimSpace(node.PublicKey) == ownPub {
			continue
		}
		candidates := normalizeEndpointStrings(node.Endpoints)
		if len(candidates) == 0 {
			continue
		}
		parsed := make(map[string]config.Endpoint, len(candidates))
		valid := make([]string, 0, len(candidates))
		for _, epStr := range candidates {
			ep, err := config.ParseEndpoint(epStr)
			if err != nil {
				continue
			}
			parsed[epStr] = ep
			valid = append(valid, epStr)
		}
		if len(valid) == 0 {
			continue
		}
		selected, ok := selectDirectEndpoint(valid, localAddrs)
		if !ok {
			continue
		}
		key, err := parseConfigKey(node.PublicKey)
		if err != nil {
			continue
		}
		ip, err := netip.ParseAddr(strings.TrimSpace(node.AllowedIP))
		if err != nil {
			continue
		}
		allowed, err := config.NewPrefixList([]netip.Prefix{netip.PrefixFrom(ip, ip.BitLen())})
		if err != nil {
			continue
		}
		out = append(out, config.Peer{
			Name:       node.Name,
			PublicKey:  key,
			Endpoint:   parsed[selected],
			AllowedIPs: allowed,
		})
	}
	return out
}

// mergePeerLists concatenates peer lists in order, dropping zero-key peers
// and later duplicates of an already-seen public key (earlier lists win).
// It is the one merge used to build UpdatePeers lists: server peer first,
// then static config peers, then active direct peers.
func mergePeerLists(lists ...[]config.Peer) []config.Peer {
	out := make([]config.Peer, 0)
	seen := make(map[string]struct{})
	for _, list := range lists {
		for _, p := range list {
			if p.PublicKey.IsZero() {
				continue
			}
			k := p.PublicKey.String()
			if _, dup := seen[k]; dup {
				continue
			}
			seen[k] = struct{}{}
			out = append(out, p)
		}
	}
	return out
}

// directPeerState is the tracker record for one public key. An entry is
// either active (installed in the tunnel) or inactive-cooling (removed after
// an expiry, waiting out cooldownUntil before it may be re-added).
type directPeerState struct {
	peer          config.Peer
	addedAt       time.Time
	everHandshake bool
	lastHandshake time.Time
	removedAt     time.Time
	cooldownUntil time.Time
	active        bool
}

// directTracker is the direct-peer state machine. It is driven purely by
// the injected clock (now) and handshake map passed to Observe, so tests do
// not need real time or a tunnel. The zero value is usable; concurrent
// Observe calls (snapshot poll and the 1s status ticker) are serialized by
// the internal mutex.
type directTracker struct {
	mu      sync.Mutex
	entries map[string]*directPeerState
	desired []config.Peer
}

func newDirectTracker() *directTracker {
	return &directTracker{entries: make(map[string]*directPeerState)}
}

// Observe advances the state machine to now given the desired direct peers
// (latest snapshot selection) and the latest handshake time per public key
// (nil/empty when unknown). It returns peers to install and public keys to
// uninstall.
//
// Rules:
//   - desired and not active and now >= cooldownUntil: add (addedAt = now).
//   - active, never handshaked, and now-addedAt > 15s: remove + 60s cooldown.
//   - active, handshaked, and now-lastHandshake > 30s: remove + 60s cooldown.
//   - active but absent from desired (peer offline, or direct peers
//     disabled by the snapshot): remove immediately with no cooldown, so a
//     peer that reappears in desired can be added again right away.
//   - a non-zero handshake time marks everHandshake and records lastHandshake.
func (t *directTracker) Observe(now time.Time, desired []config.Peer, handshakes map[string]time.Time) (add []config.Peer, remove []string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.entries == nil {
		t.entries = make(map[string]*directPeerState)
	}

	desiredByKey := make(map[string]config.Peer, len(desired))
	order := make([]string, 0, len(desired))
	for _, p := range desired {
		if p.PublicKey.IsZero() {
			continue
		}
		k := p.PublicKey.String()
		if _, dup := desiredByKey[k]; dup {
			continue
		}
		desiredByKey[k] = p
		order = append(order, k)
	}
	t.desired = make([]config.Peer, 0, len(order))
	for _, k := range order {
		t.desired = append(t.desired, desiredByKey[k])
	}

	applyHandshake := func(k string, st *directPeerState) {
		hs, ok := handshakes[k]
		if !ok || hs.IsZero() {
			return
		}
		st.everHandshake = true
		if hs.After(st.lastHandshake) {
			st.lastHandshake = hs
		}
	}

	activeKeys := make([]string, 0, len(t.entries))
	for k, st := range t.entries {
		if st.active {
			activeKeys = append(activeKeys, k)
		}
	}
	slices.Sort(activeKeys)

	// Desired disappeared: remove now, no cooldown (entry deleted).
	for _, k := range activeKeys {
		if _, wanted := desiredByKey[k]; !wanted {
			delete(t.entries, k)
			remove = append(remove, k)
		}
	}

	// Expiry for peers that are still desired.
	for _, k := range activeKeys {
		st, ok := t.entries[k]
		if !ok {
			continue
		}
		st.peer = desiredByKey[k]
		applyHandshake(k, st)
		expired := (!st.everHandshake && now.Sub(st.addedAt) > directNoHandshakeTimeout) ||
			(st.everHandshake && !st.lastHandshake.IsZero() && now.Sub(st.lastHandshake) > directStaleTimeout)
		if expired {
			st.active = false
			st.removedAt = now
			st.cooldownUntil = now.Add(directCooldown)
			remove = append(remove, k)
		}
	}

	// Additions, in desired order, honoring cooldown.
	for _, k := range order {
		if st, ok := t.entries[k]; ok {
			if st.active || now.Before(st.cooldownUntil) {
				continue
			}
		}
		st := &directPeerState{peer: desiredByKey[k], addedAt: now, active: true}
		applyHandshake(k, st)
		t.entries[k] = st
		add = append(add, desiredByKey[k])
	}

	slices.Sort(remove)
	return add, remove
}

// ActivePeers returns the currently active direct peers, sorted by public
// key for a deterministic UpdatePeers list.
func (t *directTracker) ActivePeers() []config.Peer {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := make([]config.Peer, 0, len(t.entries))
	for _, st := range t.entries {
		if st.active {
			out = append(out, st.peer)
		}
	}
	slices.SortFunc(out, func(a, b config.Peer) int {
		return strings.Compare(a.PublicKey.String(), b.PublicKey.String())
	})
	return out
}

// lastDesired returns the desired peer list from the most recent Observe
// call, so the status ticker can re-observe handshakes without a snapshot.
func (t *directTracker) lastDesired() []config.Peer {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := make([]config.Peer, len(t.desired))
	copy(out, t.desired)
	return out
}
