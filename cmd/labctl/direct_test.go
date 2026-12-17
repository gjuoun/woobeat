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
			// Own node: excluded even though it has endpoints.
			{Name: "alice", PublicKey: testPubKey(3), AllowedIP: "10.191.0.2", Endpoints: []string{"192.168.1.2:51820"}},
			// Sorted-first is 10.9.9.9..., but 192.168.1.9 shares the local
			// /24 and must win. Candidates are deliberately unsorted.
			{Name: "bob", PublicKey: testPubKey(4), AllowedIP: "10.191.0.3", Endpoints: []string{"192.168.1.9:51820", "10.9.9.9:51820"}},
			// No endpoints: skipped.
			{Name: "carol", PublicKey: testPubKey(5), AllowedIP: "10.191.0.4"},
			// No same-subnet candidate: sorted-first fallback wins
			// ("198.51.100.5:51820" < "203.0.113.5:51820").
			{Name: "dave", PublicKey: testPubKey(6), AllowedIP: "10.191.0.5", Endpoints: []string{"203.0.113.5:51820", "198.51.100.5:51820"}},
		},
	}
	local := []netip.Addr{mustAddr(t, "192.168.1.10"), mustAddr(t, "198.51.100.20")}
	// Note: dave's 198.51.100.5 shares a /24 with the second local address,
	// so to exercise the pure sorted fallback use only the first local.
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

func directTestPeer(t *testing.T, seed byte, name, ip string) config.Peer {
	t.Helper()
	allowed, err := config.NewPrefixList([]netip.Prefix{mustPrefix(t, ip+"/32")})
	if err != nil {
		t.Fatalf("allowed-ips: %v", err)
	}
	return config.Peer{Name: name, PublicKey: mustConfigKey(t, testPubKey(seed)), AllowedIPs: allowed}
}

func mustConfigKey(t *testing.T, s string) config.Key {
	t.Helper()
	k, err := parseConfigKey(s)
	if err != nil {
		t.Fatalf("parseConfigKey: %v", err)
	}
	return k
}

func TestDirectTrackerNoHandshakeExpiryAndCooldown(t *testing.T) {
	tr := newDirectTracker()
	peer := directTestPeer(t, 4, "bob", "10.191.0.3")
	key := peer.PublicKey.String()
	t0 := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)

	add, remove := tr.Observe(t0, []config.Peer{peer}, nil)
	if len(add) != 1 || add[0].PublicKey.String() != key || len(remove) != 0 {
		t.Fatalf("initial Observe add=%v remove=%v, want add bob only", add, remove)
	}

	// Exactly 15s without a handshake: not yet expired (rule is > 15s).
	add, remove = tr.Observe(t0.Add(15*time.Second), []config.Peer{peer}, nil)
	if len(add) != 0 || len(remove) != 0 {
		t.Fatalf("at +15s add=%v remove=%v, want no change", add, remove)
	}

	// Zero handshake times do not count as a handshake.
	add, remove = tr.Observe(t0.Add(16*time.Second), []config.Peer{peer}, map[string]time.Time{key: {}})
	if len(add) != 0 || !slices.Equal(remove, []string{key}) {
		t.Fatalf("at +16s add=%v remove=%v, want remove bob", add, remove)
	}

	// Inside the 60s cooldown (until t0+76s) the peer is not re-added.
	for _, at := range []time.Duration{20 * time.Second, 75 * time.Second} {
		add, remove = tr.Observe(t0.Add(at), []config.Peer{peer}, nil)
		if len(add) != 0 || len(remove) != 0 {
			t.Fatalf("at +%v add=%v remove=%v, want cooldown no-op", at, add, remove)
		}
	}
	if active := tr.ActivePeers(); len(active) != 0 {
		t.Fatalf("active during cooldown = %v, want none", active)
	}

	// Cooldown expires at exactly removal+60s: re-add is allowed (>=).
	add, remove = tr.Observe(t0.Add(76*time.Second), []config.Peer{peer}, nil)
	if len(add) != 1 || len(remove) != 0 {
		t.Fatalf("at +76s add=%v remove=%v, want re-add bob", add, remove)
	}
	if active := tr.ActivePeers(); len(active) != 1 {
		t.Fatalf("active after re-add = %v, want 1", active)
	}
}

func TestDirectTrackerHandshakeThenStaleExpiry(t *testing.T) {
	tr := newDirectTracker()
	peer := directTestPeer(t, 4, "bob", "10.191.0.3")
	key := peer.PublicKey.String()
	t0 := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	hs := t0.Add(10 * time.Second)

	if add, _ := tr.Observe(t0, []config.Peer{peer}, nil); len(add) != 1 {
		t.Fatalf("initial add = %v, want 1", add)
	}
	// Handshake at +10s: the 15s no-handshake rule no longer applies.
	add, remove := tr.Observe(hs, []config.Peer{peer}, map[string]time.Time{key: hs})
	if len(add) != 0 || len(remove) != 0 {
		t.Fatalf("at handshake add=%v remove=%v, want no change", add, remove)
	}
	// +25s is past the 15s no-handshake deadline but only 15s after the
	// handshake: must be kept (stale rule is > 30s after last handshake).
	add, remove = tr.Observe(t0.Add(25*time.Second), []config.Peer{peer}, map[string]time.Time{key: hs})
	if len(add) != 0 || len(remove) != 0 {
		t.Fatalf("at +25s add=%v remove=%v, want kept", add, remove)
	}
	// Exactly 30s after the last handshake: not yet stale (> 30s).
	add, remove = tr.Observe(t0.Add(40*time.Second), []config.Peer{peer}, map[string]time.Time{key: hs})
	if len(add) != 0 || len(remove) != 0 {
		t.Fatalf("at +40s add=%v remove=%v, want kept", add, remove)
	}
	// 31s after the last handshake: remove and cool down.
	add, remove = tr.Observe(t0.Add(41*time.Second), []config.Peer{peer}, map[string]time.Time{key: hs})
	if len(add) != 0 || !slices.Equal(remove, []string{key}) {
		t.Fatalf("at +41s add=%v remove=%v, want remove bob", add, remove)
	}
	add, remove = tr.Observe(t0.Add(50*time.Second), []config.Peer{peer}, nil)
	if len(add) != 0 || len(remove) != 0 {
		t.Fatalf("at +50s (cooldown) add=%v remove=%v, want no re-add", add, remove)
	}
}

func TestDirectTrackerDesiredDisappearsNoCooldown(t *testing.T) {
	tr := newDirectTracker()
	peer := directTestPeer(t, 4, "bob", "10.191.0.3")
	key := peer.PublicKey.String()
	t0 := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)

	if add, _ := tr.Observe(t0, []config.Peer{peer}, nil); len(add) != 1 {
		t.Fatalf("initial add = %v, want 1", add)
	}
	// Desired disappears (peer offline / direct disabled): remove at once,
	// without setting a cooldown.
	add, remove := tr.Observe(t0.Add(5*time.Second), nil, nil)
	if len(add) != 0 || !slices.Equal(remove, []string{key}) {
		t.Fatalf("at +5s desired=nil add=%v remove=%v, want remove bob", add, remove)
	}
	// Reappearing one second later is added immediately (no cooldown).
	add, remove = tr.Observe(t0.Add(6*time.Second), []config.Peer{peer}, nil)
	if len(add) != 1 || len(remove) != 0 {
		t.Fatalf("at +6s add=%v remove=%v, want immediate re-add", add, remove)
	}
}
