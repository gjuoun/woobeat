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

// orderedDirectEndpoints ranks a peer's endpoint candidates deterministically:
//
//  1. same-subnet advertised endpoints (string-sorted within the tier),
//  2. server-observed endpoints (string-sorted) not already in tier 1,
//  3. remaining advertised endpoints (string-sorted).
//
// advertised is the node's full Endpoints union (already normalized) and
// observed is the node's ObservedEndpoints subset (normalized). Only valid,
// parseable endpoints reach here; tier membership is by exact string.
func orderedDirectEndpoints(advertised, observed []string, localAddrs []netip.Addr) []string {
	observedSet := make(map[string]struct{}, len(observed))
	for _, ep := range observed {
		observedSet[ep] = struct{}{}
	}
	var sameSubnet, observedTier, rest []string
	seen := make(map[string]struct{}, len(advertised))
	for _, ep := range advertised {
		if _, dup := seen[ep]; dup {
			continue
		}
		seen[ep] = struct{}{}
		if ip, ok := candidateIP(ep); ok {
			same := false
			for _, local := range localAddrs {
				if sameDirectSubnet(local, ip) {
					same = true
					break
				}
			}
			if same {
				sameSubnet = append(sameSubnet, ep)
				continue
			}
		}
		if _, isObserved := observedSet[ep]; isObserved {
			observedTier = append(observedTier, ep)
		} else {
			rest = append(rest, ep)
		}
	}
	slices.Sort(sameSubnet)
	slices.Sort(observedTier)
	slices.Sort(rest)
	out := make([]string, 0, len(advertised))
	out = append(out, sameSubnet...)
	out = append(out, observedTier...)
	out = append(out, rest...)
	return out
}

// selectDirectEndpoint picks the head of the ordered candidate queue: the
// first candidate sharing a subnet with any local address wins, otherwise
// the sorted-first candidate is the deterministic fallback. It is kept as
// the single-candidate view of orderedDirectEndpoints for peers without
// server-observed endpoints.
func selectDirectEndpoint(sorted []string, localAddrs []netip.Addr) (string, bool) {
	ordered := orderedDirectEndpoints(sorted, nil, localAddrs)
	if len(ordered) > 0 {
		return ordered[0], true
	}
	return "", false
}

// directPeerCandidate is one direct peer plus its ordered endpoint queue
// (same-subnet advertised > server-observed > remaining advertised).
// headPeer renders the queue head for installation; the tracker rotates
// through the remaining candidates when the head stops handshaking.
type directPeerCandidate struct {
	Name       string
	PublicKey  config.Key
	AllowedIPs config.PrefixList
	Endpoints  []config.Endpoint // ordered queue, head first; never empty
}

// headPeer returns the peer with the queue-head endpoint installed.
func (c *directPeerCandidate) headPeer() config.Peer {
	return config.Peer{Name: c.Name, PublicKey: c.PublicKey, Endpoint: c.Endpoints[0], AllowedIPs: c.AllowedIPs}
}

// directPeerCandidatesFromNode builds the ordered candidate queue for one
// snapshot node, or nil when the node has no usable endpoint. Observed
// endpoints are ranked by exact string against the Endpoints union, so an
// observed value absent from the union is ignored (the registry merges it
// into the union whenever it is exposed).
func directPeerCandidatesFromNode(node coord.Node, localAddrs []netip.Addr) *directPeerCandidate {
	candidates := normalizeEndpointStrings(node.Endpoints)
	if len(candidates) == 0 {
		return nil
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
		return nil
	}
	ordered := orderedDirectEndpoints(valid, normalizeEndpointStrings(node.ObservedEndpoints), localAddrs)
	key, err := parseConfigKey(node.PublicKey)
	if err != nil {
		return nil
	}
	ip, err := netip.ParseAddr(strings.TrimSpace(node.AllowedIP))
	if err != nil {
		return nil
	}
	allowed, err := config.NewPrefixList([]netip.Prefix{netip.PrefixFrom(ip, ip.BitLen())})
	if err != nil {
		return nil
	}
	endpoints := make([]config.Endpoint, 0, len(ordered))
	for _, epStr := range ordered {
		endpoints = append(endpoints, parsed[epStr])
	}
	return &directPeerCandidate{Name: node.Name, PublicKey: key, AllowedIPs: allowed, Endpoints: endpoints}
}

// directPeersFromSnapshot builds direct WireGuard peers from a coordinator
// snapshot. The local node (matched by public key) and peers without any
// usable endpoint candidates are skipped. Each peer gets the head of its
// ordered candidate queue and a single host route for its AllowedIP
// (/32 for IPv4, /128 for IPv6).
func directPeersFromSnapshot(snap coord.Snapshot, ownPub string, localAddrs []netip.Addr) []config.Peer {
	cands := directCandidatesFromSnapshot(snap, ownPub, localAddrs)
	out := make([]config.Peer, 0, len(cands))
	for i := range cands {
		out = append(out, cands[i].headPeer())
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
// either active (installed in the tunnel, working through its ordered
// endpoint queue) or inactive-cooling (removed after every candidate plus
// the last-good retry failed, waiting out cooldownUntil before re-adding).
type directPeerState struct {
	name          string
	pub           config.Key
	allowed       config.PrefixList
	queue         []config.Endpoint // ordered candidates, head first
	idx           int               // current candidate in queue
	windowStart   time.Time         // when the current candidate was installed
	hsThisAttempt bool              // handshake observed on the current candidate
	everHandshake bool              // handshake observed on any candidate
	lastHandshake time.Time         // latest handshake time seen for this peer
	lastGood      config.Endpoint   // last candidate that handshaked
	hasLastGood   bool
	triedLastGood bool // last-good retry already consumed in this cycle
	removedAt     time.Time
	cooldownUntil time.Time
	active        bool
}

// peer renders the currently installed peer (queue head at idx).
func (st *directPeerState) peer() config.Peer {
	return config.Peer{Name: st.name, PublicKey: st.pub, Endpoint: st.queue[st.idx], AllowedIPs: st.allowed}
}

// directTracker is the direct-peer state machine. It is driven purely by
// the injected clock (now) and handshake map passed to Observe, so tests do
// not need real time or a tunnel. The zero value is usable; concurrent
// Observe calls (snapshot poll and the 1s status ticker) are serialized by
// the internal mutex.
type directTracker struct {
	mu      sync.Mutex
	entries map[string]*directPeerState
	desired []directPeerCandidate
}

func newDirectTracker() *directTracker {
	return &directTracker{entries: make(map[string]*directPeerState)}
}

// Observe advances the state machine to now given the desired direct peers
// (latest snapshot candidate queues) and the latest handshake time per
// public key (nil/empty when unknown). It returns peers to install, public
// keys to uninstall, and whether any active peer's endpoint changed
// (rotation) so the caller re-applies UpdatePeers for a same-peer endpoint
// switch, not only for add/remove.
//
// Rules:
//   - desired and not active and now >= cooldownUntil: add queue head
//     (windowStart = now).
//   - active on a candidate with no handshake on it for >15s, or with a
//     handshake on it now >30s stale: rotate to the next untried
//     candidate; switching resets that peer's window clock. The last-good
//     candidate (one that handshaked earlier) is skipped in the forward
//     scan and retried once after the queue is exhausted; if it is also
//     the current candidate, exhaustion removes the peer instead.
//   - queue exhausted (including the last-good retry): remove + 60s
//     cooldown.
//   - active but absent from desired: remove immediately, entry deleted
//     with no cooldown, so a reappearing peer can be added at once.
//   - a handshake at or after the current candidate's windowStart marks
//     that candidate last-good; older handshake times only update
//     everHandshake/lastHandshake bookkeeping.
func (t *directTracker) Observe(now time.Time, desired []directPeerCandidate, handshakes map[string]time.Time) (add []config.Peer, remove []string, changed bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.entries == nil {
		t.entries = make(map[string]*directPeerState)
	}

	desiredByKey := make(map[string]*directPeerCandidate, len(desired))
	order := make([]string, 0, len(desired))
	for i := range desired {
		cand := desired[i]
		if cand.PublicKey.IsZero() || len(cand.Endpoints) == 0 {
			continue
		}
		k := cand.PublicKey.String()
		if _, dup := desiredByKey[k]; dup {
			continue
		}
		cp := cand
		cp.Endpoints = append([]config.Endpoint(nil), cand.Endpoints...)
		desiredByKey[k] = &cp
		order = append(order, k)
	}
	t.desired = make([]directPeerCandidate, 0, len(order))
	for _, k := range order {
		cp := *desiredByKey[k]
		cp.Endpoints = append([]config.Endpoint(nil), cp.Endpoints...)
		t.desired = append(t.desired, cp)
	}

	// creditHandshake records a handshake time for st. It returns the
	// credited time (zero when none). A handshake only credits the current
	// candidate when it is not before that candidate's windowStart.
	creditHandshake := func(k string, st *directPeerState) time.Time {
		hs, ok := handshakes[k]
		if !ok || hs.IsZero() {
			return time.Time{}
		}
		st.everHandshake = true
		if hs.After(st.lastHandshake) {
			st.lastHandshake = hs
		}
		if !hs.Before(st.windowStart) {
			st.hsThisAttempt = true
			return hs
		}
		return time.Time{}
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

	// Sync queues, credit handshakes, rotate or expire still-desired peers.
	for _, k := range activeKeys {
		st, ok := t.entries[k]
		if !ok {
			continue
		}
		cand := desiredByKey[k]
		syncCandidateQueue(st, cand, now)
		if credited := creditHandshake(k, st); !credited.IsZero() {
			st.lastGood = st.queue[st.idx]
			st.hasLastGood = true
		}
		expired := false
		if st.hsThisAttempt {
			expired = !st.lastHandshake.IsZero() && now.Sub(st.lastHandshake) > directStaleTimeout
		} else {
			expired = now.Sub(st.windowStart) > directNoHandshakeTimeout
		}
		if !expired {
			continue
		}
		if rotateOrRemove(st, now) {
			changed = true
		} else {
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
		cand := desiredByKey[k]
		st := &directPeerState{
			name: cand.Name, pub: cand.PublicKey, allowed: cand.AllowedIPs,
			queue:       append([]config.Endpoint(nil), cand.Endpoints...),
			windowStart: now, active: true,
		}
		if credited := creditHandshake(k, st); !credited.IsZero() {
			st.lastGood = st.queue[st.idx]
			st.hasLastGood = true
		}
		t.entries[k] = st
		add = append(add, st.peer())
	}

	slices.Sort(remove)
	return add, remove, changed
}

// syncCandidateQueue replaces st's queue with the desired one. When the
// endpoint at the current index changes (snapshot made a new head, or the
// queue shrank under idx), the attempt restarts: window clock reset,
// per-attempt handshake cleared, last-good retry re-armed. A last-good
// endpoint no longer in the queue is forgotten.
func syncCandidateQueue(st *directPeerState, cand *directPeerCandidate, now time.Time) {
	oldIdx := st.idx
	var oldEp config.Endpoint
	if oldIdx >= 0 && oldIdx < len(st.queue) {
		oldEp = st.queue[oldIdx]
	}
	st.name = cand.Name
	st.pub = cand.PublicKey
	st.allowed = cand.AllowedIPs
	st.queue = append([]config.Endpoint(nil), cand.Endpoints...)
	if st.idx >= len(st.queue) {
		st.idx = len(st.queue) - 1
	}
	if st.idx < 0 {
		st.idx = 0
	}
	if st.hasLastGood {
		found := false
		for _, ep := range st.queue {
			if ep == st.lastGood {
				found = true
				break
			}
		}
		if !found {
			st.hasLastGood = false
			st.triedLastGood = false
			st.lastGood = config.Endpoint{}
		}
	}
	if st.queue[st.idx] != oldEp {
		st.windowStart = now
		st.hsThisAttempt = false
		st.triedLastGood = false
	}
}

// rotateOrRemove advances st to the next untried candidate, resetting its
// window clock, and reports true. The last-good candidate is skipped in the
// forward scan; once the queue is exhausted it gets one retry (unless it is
// already current). Returns false when nothing remains to try.
func rotateOrRemove(st *directPeerState, now time.Time) bool {
	// The last-good retry already ran and failed: the queue is exhausted.
	// (Without this guard the forward scan would bounce back into
	// candidates tried before the retry.)
	if st.hasLastGood && st.triedLastGood && st.queue[st.idx] == st.lastGood {
		return false
	}
	restart := func(idx int) bool {
		st.idx = idx
		st.windowStart = now
		st.hsThisAttempt = false
		return true
	}
	for j := st.idx + 1; j < len(st.queue); j++ {
		if st.hasLastGood && st.queue[j] == st.lastGood {
			continue
		}
		return restart(j)
	}
	if st.hasLastGood && !st.triedLastGood && st.queue[st.idx] != st.lastGood {
		for j, ep := range st.queue {
			if ep == st.lastGood {
				st.triedLastGood = true
				return restart(j)
			}
		}
	}
	return false
}

// ActivePeers returns the currently active direct peers (queue head at the
// current rotation index), sorted by public key for a deterministic
// UpdatePeers list.
func (t *directTracker) ActivePeers() []config.Peer {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := make([]config.Peer, 0, len(t.entries))
	for _, st := range t.entries {
		if st.active {
			out = append(out, st.peer())
		}
	}
	slices.SortFunc(out, func(a, b config.Peer) int {
		return strings.Compare(a.PublicKey.String(), b.PublicKey.String())
	})
	return out
}

// lastDesired returns the desired candidate queues from the most recent
// Observe call, so the status ticker can re-observe handshakes without a
// snapshot.
func (t *directTracker) lastDesired() []directPeerCandidate {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := make([]directPeerCandidate, len(t.desired))
	for i := range t.desired {
		out[i] = t.desired[i]
		out[i].Endpoints = append([]config.Endpoint(nil), t.desired[i].Endpoints...)
	}
	return out
}
