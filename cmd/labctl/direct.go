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

const (
	directNoHandshakeTimeout = 15 * time.Second
	directStaleTimeout       = 30 * time.Second
	directCooldown           = 60 * time.Second
)

func localInterfaceAddrs() []netip.Addr {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	seen := make(map[netip.Addr]struct{})
	out := make([]netip.Addr, 0)
	for _, iface := range ifaces {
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

type directPeerCandidate struct {
	Name       string
	PublicKey  config.Key
	AllowedIPs config.PrefixList
	Endpoints  []config.Endpoint
}

func (c *directPeerCandidate) headPeer() config.Peer {
	return config.Peer{Name: c.Name, PublicKey: c.PublicKey, Endpoint: c.Endpoints[0], AllowedIPs: c.AllowedIPs}
}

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

func directPeersFromSnapshot(snap coord.Snapshot, ownPub string, localAddrs []netip.Addr) []config.Peer {
	cands := directCandidatesFromSnapshot(snap, ownPub, localAddrs)
	out := make([]config.Peer, 0, len(cands))
	for i := range cands {
		out = append(out, cands[i].headPeer())
	}
	return out
}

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

type directPeerState struct {
	name          string
	pub           config.Key
	allowed       config.PrefixList
	queue         []config.Endpoint
	idx           int
	windowStart   time.Time
	hsThisAttempt bool
	everHandshake bool
	lastHandshake time.Time
	lastGood      config.Endpoint
	hasLastGood   bool
	triedLastGood bool
	removedAt     time.Time
	cooldownUntil time.Time
	active        bool
}

func (st *directPeerState) peer() config.Peer {
	return config.Peer{Name: st.name, PublicKey: st.pub, Endpoint: st.queue[st.idx], AllowedIPs: st.allowed}
}

type directTracker struct {
	mu      sync.Mutex
	entries map[string]*directPeerState
	desired []directPeerCandidate
}

func newDirectTracker() *directTracker {
	return &directTracker{entries: make(map[string]*directPeerState)}
}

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

	for _, k := range activeKeys {
		if _, wanted := desiredByKey[k]; !wanted {
			delete(t.entries, k)
			remove = append(remove, k)
		}
	}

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

func rotateOrRemove(st *directPeerState, now time.Time) bool {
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
