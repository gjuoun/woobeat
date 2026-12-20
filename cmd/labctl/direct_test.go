package main

import (
	"net/netip"
	"slices"
	"testing"
	"time"

	"woobeat/internal/config"
	"woobeat/internal/coord"
)

func TestDirectPeersFromSnapshotSelection(t *testing.T) {
	snap := coord.Snapshot{
		Peers: []coord.Node{
			{Name: "alice", PublicKey: testPubKey(3), AllowedIP: "10.191.0.2", Endpoints: []string{"192.168.1.2:51820"}},
			{Name: "bob", PublicKey: testPubKey(4), AllowedIP: "10.191.0.3", Endpoints: []string{"192.168.1.9:51820", "10.9.9.9:51820"}},
			{Name: "carol", PublicKey: testPubKey(5), AllowedIP: "10.191.0.4"},
			{Name: "dave", PublicKey: testPubKey(6), AllowedIP: "10.191.0.5", Endpoints: []string{"203.0.113.5:51820", "198.51.100.5:51820"}},
		},
	}
	local := []netip.Addr{mustAddr(t, "192.168.1.10"), mustAddr(t, "198.51.100.20")}
	got := directPeersFromSnapshot(snap, testPubKey(3), local[:1])
	if len(got) != 2 {
		t.Fatalf("directPeersFromSnapshot len = %d, want 2 (%v)", len(got), got)
	}

	bob := got[0]
	if bob.Name != "bob" || bob.PublicKey.String() != testPubKey(4) {
		t.Errorf("first peer = %+v, want bob/%s", bob, testPubKey(4))
	}
	if bob.Endpoint.String() != "192.168.1.9:51820" {
		t.Errorf("bob endpoint = %q, want same-subnet 192.168.1.9:51820", bob.Endpoint.String())
	}
	bobAllowed := bob.AllowedIPs.Prefixes()
	if len(bobAllowed) != 1 || bobAllowed[0] != mustPrefix(t, "10.191.0.3/32") || bobAllowed[0].Bits() != 32 {
		t.Errorf("bob allowed-ips = %v, want exactly [10.191.0.3/32]", bobAllowed)
	}

	dave := got[1]
	if dave.Name != "dave" || dave.PublicKey.String() != testPubKey(6) {
		t.Errorf("second peer = %+v, want dave/%s", dave, testPubKey(6))
	}
	if dave.Endpoint.String() != "198.51.100.5:51820" {
		t.Errorf("dave endpoint = %q, want sorted-first 198.51.100.5:51820", dave.Endpoint.String())
	}
	daveAllowed := dave.AllowedIPs.Prefixes()
	if len(daveAllowed) != 1 || daveAllowed[0] != mustPrefix(t, "10.191.0.5/32") || daveAllowed[0].Bits() != 32 {
		t.Errorf("dave allowed-ips = %v, want exactly [10.191.0.5/32]", daveAllowed)
	}
}

func TestDirectPeersFromSnapshotIPv6SameSubnet(t *testing.T) {
	snap := coord.Snapshot{
		Peers: []coord.Node{
			{Name: "eve", PublicKey: testPubKey(7), AllowedIP: "fd00::3", Endpoints: []string{"[fd00::9]:51820", "[2001:db8::9]:51820"}},
		},
	}
	got := directPeersFromSnapshot(snap, testPubKey(3), []netip.Addr{mustAddr(t, "fd00::1")})
	if len(got) != 1 {
		t.Fatalf("len = %d, want 1", len(got))
	}
	if got[0].Endpoint.String() != "[fd00::9]:51820" {
		t.Errorf("endpoint = %q, want same-/64 [fd00::9]:51820", got[0].Endpoint.String())
	}
	allowed := got[0].AllowedIPs.Prefixes()
	if len(allowed) != 1 || allowed[0].Bits() != 128 {
		t.Errorf("allowed-ips = %v, want one /128 host route", allowed)
	}
}

func TestOrderedDirectEndpointsTiers(t *testing.T) {
	advertised := []string{
		"203.0.113.5:51820",
		"192.168.1.9:51820",
		"198.51.100.5:51820",
		"192.168.1.10:51820",
		"203.0.113.9:51820",
	}
	observed := []string{
		"203.0.113.9:51820",
		"192.168.1.9:51820",
		"203.0.113.5:51820",
		"203.0.113.99:51820",
	}
	local := []netip.Addr{mustAddr(t, "192.168.1.20")}
	got := orderedDirectEndpoints(advertised, observed, local)
	want := []string{
		"192.168.1.10:51820",
		"192.168.1.9:51820",
		"203.0.113.5:51820",
		"203.0.113.9:51820",
		"198.51.100.5:51820",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("ordered = %v, want %v", got, want)
	}

	got = orderedDirectEndpoints(advertised, nil, local)
	want = []string{
		"192.168.1.10:51820",
		"192.168.1.9:51820",
		"198.51.100.5:51820",
		"203.0.113.5:51820",
		"203.0.113.9:51820",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("ordered(no observed) = %v, want %v", got, want)
	}

	got = orderedDirectEndpoints(advertised, observed, nil)
	want = []string{
		"192.168.1.9:51820",
		"203.0.113.5:51820",
		"203.0.113.9:51820",
		"192.168.1.10:51820",
		"198.51.100.5:51820",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("ordered(no local) = %v, want %v", got, want)
	}
}

func TestDirectCandidatesFromSnapshotObservedRanking(t *testing.T) {
	snap := coord.Snapshot{
		Peers: []coord.Node{
			{
				Name: "bob", PublicKey: testPubKey(4), AllowedIP: "10.191.0.3",
				Endpoints:         []string{"198.51.100.5:51820", "203.0.113.5:51820", "192.168.7.9:51820"},
				ObservedEndpoints: []string{"203.0.113.5:51820"},
			},
		},
	}
	local := []netip.Addr{mustAddr(t, "192.168.7.20")}
	cands := directCandidatesFromSnapshot(snap, testPubKey(3), local)
	if len(cands) != 1 {
		t.Fatalf("candidates = %d, want 1", len(cands))
	}
	var got []string
	for _, ep := range cands[0].Endpoints {
		got = append(got, ep.String())
	}
	want := []string{"192.168.7.9:51820", "203.0.113.5:51820", "198.51.100.5:51820"}
	if !slices.Equal(got, want) {
		t.Fatalf("queue = %v, want %v", got, want)
	}
	if head := cands[0].headPeer().Endpoint.String(); head != want[0] {
		t.Fatalf("head = %q, want %q", head, want[0])
	}
}

func directTestCandidate(t *testing.T, seed byte, name, ip string, eps ...string) directPeerCandidate {
	t.Helper()
	allowed, err := config.NewPrefixList([]netip.Prefix{mustPrefix(t, ip+"/32")})
	if err != nil {
		t.Fatalf("allowed-ips: %v", err)
	}
	endpoints := make([]config.Endpoint, 0, len(eps))
	for _, s := range eps {
		ep, err := config.ParseEndpoint(s)
		if err != nil {
			t.Fatalf("endpoint %q: %v", s, err)
		}
		endpoints = append(endpoints, ep)
	}
	return directPeerCandidate{Name: name, PublicKey: mustConfigKey(t, testPubKey(seed)), AllowedIPs: allowed, Endpoints: endpoints}
}

func mustConfigKey(t *testing.T, s string) config.Key {
	t.Helper()
	k, err := parseConfigKey(s)
	if err != nil {
		t.Fatalf("parseConfigKey: %v", err)
	}
	return k
}

func activeEndpoint(t *testing.T, tr *directTracker, key string) string {
	t.Helper()
	for _, p := range tr.ActivePeers() {
		if p.PublicKey.String() == key {
			return p.Endpoint.String()
		}
	}
	return ""
}

func TestDirectTrackerNoHandshakeExpiryAndCooldown(t *testing.T) {
	tr := newDirectTracker()
	cand := directTestCandidate(t, 4, "bob", "10.191.0.3", "203.0.113.5:51820")
	key := cand.PublicKey.String()
	t0 := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)

	add, remove, changed := tr.Observe(t0, []directPeerCandidate{cand}, nil)
	if len(add) != 1 || add[0].PublicKey.String() != key || len(remove) != 0 || changed {
		t.Fatalf("initial Observe add=%v remove=%v changed=%v, want add bob only", add, remove, changed)
	}

	add, remove, changed = tr.Observe(t0.Add(15*time.Second), []directPeerCandidate{cand}, nil)
	if len(add) != 0 || len(remove) != 0 || changed {
		t.Fatalf("at +15s add=%v remove=%v changed=%v, want no change", add, remove, changed)
	}

	add, remove, changed = tr.Observe(t0.Add(16*time.Second), []directPeerCandidate{cand}, map[string]time.Time{key: {}})
	if len(add) != 0 || !slices.Equal(remove, []string{key}) || changed {
		t.Fatalf("at +16s add=%v remove=%v changed=%v, want remove bob", add, remove, changed)
	}

	for _, at := range []time.Duration{20 * time.Second, 75 * time.Second} {
		add, remove, changed = tr.Observe(t0.Add(at), []directPeerCandidate{cand}, nil)
		if len(add) != 0 || len(remove) != 0 || changed {
			t.Fatalf("at +%v add=%v remove=%v changed=%v, want cooldown no-op", at, add, remove, changed)
		}
	}
	if active := tr.ActivePeers(); len(active) != 0 {
		t.Fatalf("active during cooldown = %v, want none", active)
	}

	add, remove, changed = tr.Observe(t0.Add(76*time.Second), []directPeerCandidate{cand}, nil)
	if len(add) != 1 || len(remove) != 0 || changed {
		t.Fatalf("at +76s add=%v remove=%v changed=%v, want re-add bob", add, remove, changed)
	}
	if active := tr.ActivePeers(); len(active) != 1 {
		t.Fatalf("active after re-add = %v, want 1", active)
	}
}

func TestDirectTrackerHandshakeThenStaleExpiry(t *testing.T) {
	tr := newDirectTracker()
	cand := directTestCandidate(t, 4, "bob", "10.191.0.3", "203.0.113.5:51820")
	key := cand.PublicKey.String()
	t0 := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	hs := t0.Add(10 * time.Second)

	if add, _, _ := tr.Observe(t0, []directPeerCandidate{cand}, nil); len(add) != 1 {
		t.Fatalf("initial add = %v, want 1", add)
	}
	add, remove, changed := tr.Observe(hs, []directPeerCandidate{cand}, map[string]time.Time{key: hs})
	if len(add) != 0 || len(remove) != 0 || changed {
		t.Fatalf("at handshake add=%v remove=%v changed=%v, want no change", add, remove, changed)
	}
	add, remove, changed = tr.Observe(t0.Add(25*time.Second), []directPeerCandidate{cand}, map[string]time.Time{key: hs})
	if len(add) != 0 || len(remove) != 0 || changed {
		t.Fatalf("at +25s add=%v remove=%v changed=%v, want kept", add, remove, changed)
	}
	add, remove, changed = tr.Observe(t0.Add(40*time.Second), []directPeerCandidate{cand}, map[string]time.Time{key: hs})
	if len(add) != 0 || len(remove) != 0 || changed {
		t.Fatalf("at +40s add=%v remove=%v changed=%v, want kept", add, remove, changed)
	}
	add, remove, changed = tr.Observe(t0.Add(41*time.Second), []directPeerCandidate{cand}, map[string]time.Time{key: hs})
	if len(add) != 0 || !slices.Equal(remove, []string{key}) || changed {
		t.Fatalf("at +41s add=%v remove=%v changed=%v, want remove bob", add, remove, changed)
	}
	add, remove, changed = tr.Observe(t0.Add(50*time.Second), []directPeerCandidate{cand}, nil)
	if len(add) != 0 || len(remove) != 0 || changed {
		t.Fatalf("at +50s (cooldown) add=%v remove=%v changed=%v, want no re-add", add, remove, changed)
	}
}

func TestDirectTrackerRotationResetsWindowAndExhaustionCooldowns(t *testing.T) {
	tr := newDirectTracker()
	cand := directTestCandidate(t, 4, "bob", "10.191.0.3", "203.0.113.5:51820", "198.51.100.5:51820")
	key := cand.PublicKey.String()
	t0 := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)

	add, remove, changed := tr.Observe(t0, []directPeerCandidate{cand}, nil)
	if len(add) != 1 || add[0].Endpoint.String() != "203.0.113.5:51820" || len(remove) != 0 || changed {
		t.Fatalf("initial add=%v remove=%v changed=%v, want head installed", add, remove, changed)
	}
	add, remove, changed = tr.Observe(t0.Add(16*time.Second), []directPeerCandidate{cand}, nil)
	if len(add) != 0 || len(remove) != 0 || !changed {
		t.Fatalf("at +16s add=%v remove=%v changed=%v, want rotation", add, remove, changed)
	}
	if ep := activeEndpoint(t, tr, key); ep != "198.51.100.5:51820" {
		t.Fatalf("active endpoint at +16s = %q, want second candidate", ep)
	}
	add, remove, changed = tr.Observe(t0.Add(31*time.Second), []directPeerCandidate{cand}, nil)
	if len(add) != 0 || len(remove) != 0 || changed {
		t.Fatalf("at +31s add=%v remove=%v changed=%v, want kept on second candidate", add, remove, changed)
	}
	add, remove, changed = tr.Observe(t0.Add(32*time.Second), []directPeerCandidate{cand}, nil)
	if len(add) != 0 || !slices.Equal(remove, []string{key}) || changed {
		t.Fatalf("at +32s add=%v remove=%v changed=%v, want remove+cooldown", add, remove, changed)
	}
	if ep := activeEndpoint(t, tr, key); ep != "" {
		t.Fatalf("active endpoint during cooldown = %q, want none", ep)
	}
	add, remove, changed = tr.Observe(t0.Add(91*time.Second), []directPeerCandidate{cand}, nil)
	if len(add) != 0 || len(remove) != 0 || changed {
		t.Fatalf("at +91s (cooldown) add=%v remove=%v changed=%v, want no re-add", add, remove, changed)
	}
	add, remove, changed = tr.Observe(t0.Add(92*time.Second), []directPeerCandidate{cand}, nil)
	if len(add) != 1 || add[0].Endpoint.String() != "203.0.113.5:51820" || len(remove) != 0 || changed {
		t.Fatalf("at +92s add=%v remove=%v changed=%v, want re-add at head", add, remove, changed)
	}
}

func TestDirectTrackerLastGoodReturnAndExhaustion(t *testing.T) {
	tr := newDirectTracker()
	cand := directTestCandidate(t, 4, "bob", "10.191.0.3", "203.0.113.5:51820", "198.51.100.5:51820")
	key := cand.PublicKey.String()
	t0 := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	hs1 := t0.Add(5 * time.Second)

	if add, _, _ := tr.Observe(t0, []directPeerCandidate{cand}, nil); len(add) != 1 {
		t.Fatalf("initial add = %v, want 1", add)
	}
	if _, remove, changed := tr.Observe(hs1, []directPeerCandidate{cand}, map[string]time.Time{key: hs1}); len(remove) != 0 || changed {
		t.Fatalf("at handshake remove=%v changed=%v, want no change", remove, changed)
	}
	add, remove, changed := tr.Observe(t0.Add(36*time.Second), []directPeerCandidate{cand}, map[string]time.Time{key: hs1})
	if len(add) != 0 || len(remove) != 0 || !changed {
		t.Fatalf("at +36s add=%v remove=%v changed=%v, want rotate to candidate 2", add, remove, changed)
	}
	if ep := activeEndpoint(t, tr, key); ep != "198.51.100.5:51820" {
		t.Fatalf("active endpoint at +36s = %q, want second candidate", ep)
	}
	add, remove, changed = tr.Observe(t0.Add(52*time.Second), []directPeerCandidate{cand}, map[string]time.Time{key: hs1})
	if len(add) != 0 || len(remove) != 0 || !changed {
		t.Fatalf("at +52s add=%v remove=%v changed=%v, want last-good fallback", add, remove, changed)
	}
	if ep := activeEndpoint(t, tr, key); ep != "203.0.113.5:51820" {
		t.Fatalf("active endpoint at +52s = %q, want last-good head", ep)
	}
	hs2 := t0.Add(55 * time.Second)
	add, remove, changed = tr.Observe(hs2, []directPeerCandidate{cand}, map[string]time.Time{key: hs2})
	if len(add) != 0 || len(remove) != 0 || changed {
		t.Fatalf("at +55s add=%v remove=%v changed=%v, want kept on last-good", add, remove, changed)
	}
	if ep := activeEndpoint(t, tr, key); ep != "203.0.113.5:51820" {
		t.Fatalf("active endpoint at +55s = %q, want last-good head", ep)
	}
	add, remove, changed = tr.Observe(t0.Add(86*time.Second), []directPeerCandidate{cand}, map[string]time.Time{key: hs2})
	if len(add) != 0 || !slices.Equal(remove, []string{key}) || changed {
		t.Fatalf("at +86s add=%v remove=%v changed=%v, want remove after last-good stale", add, remove, changed)
	}
	add, remove, changed = tr.Observe(t0.Add(100*time.Second), []directPeerCandidate{cand}, nil)
	if len(add) != 0 || len(remove) != 0 || changed {
		t.Fatalf("at +100s (cooldown) add=%v remove=%v changed=%v, want no re-add/bounce", add, remove, changed)
	}
}

func TestDirectTrackerDesiredDisappearsNoCooldown(t *testing.T) {
	tr := newDirectTracker()
	cand := directTestCandidate(t, 4, "bob", "10.191.0.3", "203.0.113.5:51820", "198.51.100.5:51820")
	key := cand.PublicKey.String()
	t0 := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)

	if add, _, _ := tr.Observe(t0, []directPeerCandidate{cand}, nil); len(add) != 1 {
		t.Fatalf("initial add = %v, want 1", add)
	}
	add, remove, changed := tr.Observe(t0.Add(5*time.Second), nil, nil)
	if len(add) != 0 || !slices.Equal(remove, []string{key}) || changed {
		t.Fatalf("at +5s desired=nil add=%v remove=%v changed=%v, want remove bob", add, remove, changed)
	}
	add, remove, changed = tr.Observe(t0.Add(6*time.Second), []directPeerCandidate{cand}, nil)
	if len(add) != 1 || len(remove) != 0 || changed {
		t.Fatalf("at +6s add=%v remove=%v changed=%v, want immediate re-add", add, remove, changed)
	}
}
