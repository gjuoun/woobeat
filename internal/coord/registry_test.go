package coord

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
)

func hashOf(s string) []byte {
	sum := sha256.Sum256([]byte(s))
	return sum[:]
}

func credHash(token string) []byte {
	sum := sha256.Sum256([]byte(token))
	return sum[:]
}

func testConfig(t *testing.T, pool, server string) RegistryConfig {
	t.Helper()
	return RegistryConfig{
		Pool:            netip.MustParsePrefix(pool),
		ServerAddr:      netip.MustParseAddr(server),
		ServerPublicKey: "server-pub-key",
		ServerEndpoint:  "vpn.example:51820",
		DNSSuffix:       "woobeat",
		StatePath:       filepath.Join(t.TempDir(), "coord", "state.json"),
	}
}

func newTestRegistry(t *testing.T, cfg RegistryConfig) *Registry {
	t.Helper()
	r, err := NewRegistry(cfg)
	if err != nil {
		t.Fatalf("NewRegistry: %v", err)
	}
	return r
}

func TestRegisterFirstAndIdempotent(t *testing.T) {
	cfg := testConfig(t, "10.0.0.0/24", "10.0.0.1")
	r := newTestRegistry(t, cfg)
	h1, h2 := hashOf("boot-1"), hashOf("boot-2")
	if err := r.AddBootstrapHashes([][]byte{h1, h2}); err != nil {
		t.Fatalf("AddBootstrapHashes: %v", err)
	}
	if r.Version() != 0 {
		t.Fatalf("AddBootstrapHashes bumped version to %d", r.Version())
	}

	first, err := r.Register("Alice", "pub-a", h1)
	if err != nil {
		t.Fatalf("Register first: %v", err)
	}
	if !first.Created || first.Name != "alice" || first.AllowedIP != "10.0.0.2" {
		t.Fatalf("unexpected first registration: %+v", first)
	}
	if first.NodeToken == "" {
		t.Fatal("expected non-empty node token")
	}
	if first.Snapshot.Version != 1 || r.Version() != 1 {
		t.Fatalf("version after first register = %d/%d, want 1", first.Snapshot.Version, r.Version())
	}

	// Same public key re-registered: idempotent, no token, no version bump,
	// and another bootstrap hash is not consumed.
	again, err := r.Register("OtherName", "pub-a", h2)
	if err != nil {
		t.Fatalf("Register idempotent: %v", err)
	}
	if again.Created || again.NodeToken != "" || again.Name != "alice" || again.AllowedIP != "10.0.0.2" {
		t.Fatalf("unexpected idempotent response: %+v", again)
	}
	if r.Version() != 1 {
		t.Fatalf("idempotent register bumped version to %d", r.Version())
	}

	// h2 must still be available for a new key.
	second, err := r.Register("Bob", "pub-b", h2)
	if err != nil {
		t.Fatalf("Register second with unconsumed hash: %v", err)
	}
	if !second.Created || second.AllowedIP != "10.0.0.3" || r.Version() != 2 {
		t.Fatalf("unexpected second registration: %+v version=%d", second, r.Version())
	}

	// h1 was consumed by the first registration.
	if _, err := r.Register("Mallory", "pub-m", h1); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("reused bootstrap hash error = %v, want ErrUnauthorized", err)
	}
	if r.Version() != 2 {
		t.Fatalf("unauthorized register bumped version to %d", r.Version())
	}
}

func TestBootstrapTokenOnceAndAuth(t *testing.T) {
	cfg := testConfig(t, "10.0.0.0/24", "10.0.0.1")
	r := newTestRegistry(t, cfg)
	if err := r.AddBootstrapHashes([][]byte{hashOf("boot-a")}); err != nil {
		t.Fatalf("AddBootstrapHashes: %v", err)
	}

	resp, err := r.Register("alice", "pub-a", hashOf("boot-a"))
	if err != nil {
		t.Fatalf("Register: %v", err)
	}
	node, ok := r.Authenticate(credHash(resp.NodeToken))
	if !ok || node.Name != "alice" || node.PublicKey != "pub-a" || node.AllowedIP != "10.0.0.2" {
		t.Fatalf("Authenticate = %+v, %v", node, ok)
	}
	if _, ok := r.Authenticate(hashOf("wrong")); ok {
		t.Fatal("Authenticate accepted wrong credential")
	}
	if _, ok := r.Authenticate(nil); ok {
		t.Fatal("Authenticate accepted empty credential")
	}

	// Same bootstrap token cannot be reused by a new public key.
	if _, err := r.Register("bob", "pub-b", hashOf("boot-a")); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("new key with used token error = %v, want ErrUnauthorized", err)
	}
	// Unknown token is unauthorized too.
	if _, err := r.Register("bob", "pub-b", hashOf("nope")); !errors.Is(err, ErrUnauthorized) {
		t.Fatal("expected ErrUnauthorized for unknown token")
	}
	// Empty token is unauthorized.
	if _, err := r.Register("bob", "pub-b", nil); !errors.Is(err, ErrUnauthorized) {
		t.Fatal("expected ErrUnauthorized for empty token")
	}
	if r.Version() != 1 {
		t.Fatalf("failed registrations bumped version to %d", r.Version())
	}
}

func TestNameConflictSuffix(t *testing.T) {
	cfg := testConfig(t, "10.0.0.0/24", "10.0.0.1")
	r := newTestRegistry(t, cfg)
	if err := r.AddBootstrapHashes([][]byte{hashOf("b1"), hashOf("b2"), hashOf("b3")}); err != nil {
		t.Fatalf("AddBootstrapHashes: %v", err)
	}

	a, err := r.Register("alice", "pub-1", hashOf("b1"))
	if err != nil {
		t.Fatalf("Register 1: %v", err)
	}
	b, err := r.Register("ALICE", "pub-2", hashOf("b2"))
	if err != nil {
		t.Fatalf("Register 2: %v", err)
	}
	c, err := r.Register("alice", "pub-3", hashOf("b3"))
	if err != nil {
		t.Fatalf("Register 3: %v", err)
	}
	if a.Name != "alice" || b.Name != "alice-1" || c.Name != "alice-2" {
		t.Fatalf("names = %q, %q, %q; want alice, alice-1, alice-2", a.Name, b.Name, c.Name)
	}
}

func TestPoolExhausted(t *testing.T) {
	// /29: network .0, broadcast .7, server .1 -> usable .2-.6 (5 addresses).
	cfg := testConfig(t, "10.9.0.0/29", "10.9.0.1")
	r := newTestRegistry(t, cfg)
	hashes := make([][]byte, 6)
	for i := range hashes {
		hashes[i] = hashOf("token-" + string(rune('a'+i)))
	}
	if err := r.AddBootstrapHashes(hashes); err != nil {
		t.Fatalf("AddBootstrapHashes: %v", err)
	}
	for i := 0; i < 5; i++ {
		resp, err := r.Register("node"+string(rune('a'+i)), "pub-"+string(rune('a'+i)), hashes[i])
		if err != nil {
			t.Fatalf("Register %d: %v", i, err)
		}
		want := []string{"10.9.0.2", "10.9.0.3", "10.9.0.4", "10.9.0.5", "10.9.0.6"}[i]
		if resp.AllowedIP != want {
			t.Fatalf("registration %d IP = %s, want %s", i, resp.AllowedIP, want)
		}
	}
	if _, err := r.Register("overflow", "pub-overflow", hashes[5]); !errors.Is(err, ErrPoolExhausted) {
		t.Fatalf("overflow error = %v, want ErrPoolExhausted", err)
	}
	if r.Version() != 5 {
		t.Fatalf("version after exhaustion = %d, want 5", r.Version())
	}
	// The failed registration must not consume its bootstrap hash.
	if err := r.Remove("nodea"); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	if _, err := r.Register("overflow", "pub-overflow", hashes[5]); !errors.Is(err, ErrPoolExhausted) {
		t.Fatalf("after remove error = %v, want ErrPoolExhausted (IPs are not reused)", err)
	}
}

func TestSkipServerAddress(t *testing.T) {
	cfg := testConfig(t, "10.8.0.0/29", "10.8.0.3")
	r := newTestRegistry(t, cfg)
	if err := r.AddBootstrapHashes([][]byte{hashOf("b1"), hashOf("b2"), hashOf("b3")}); err != nil {
		t.Fatalf("AddBootstrapHashes: %v", err)
	}

	var got []string
	for i, name := range []string{"a", "b", "c"} {
		resp, err := r.Register(name, "pub-"+name, hashOf("b"+string(rune('1'+i))))
		if err != nil {
			t.Fatalf("Register %s: %v", name, err)
		}
		got = append(got, resp.AllowedIP)
	}
	want := []string{"10.8.0.1", "10.8.0.2", "10.8.0.4"}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("allocated = %v, want %v", got, want)
		}
	}
}

func TestRemoveDoesNotReuseIP(t *testing.T) {
	cfg := testConfig(t, "10.0.0.0/24", "10.0.0.1")
	r := newTestRegistry(t, cfg)
	if err := r.AddBootstrapHashes([][]byte{hashOf("b1"), hashOf("b2"), hashOf("b3")}); err != nil {
		t.Fatalf("AddBootstrapHashes: %v", err)
	}

	a, err := r.Register("alice", "pub-a", hashOf("b1"))
	if err != nil {
		t.Fatalf("Register alice: %v", err)
	}
	b, err := r.Register("bob", "pub-b", hashOf("b2"))
	if err != nil {
		t.Fatalf("Register bob: %v", err)
	}
	if a.AllowedIP != "10.0.0.2" || b.AllowedIP != "10.0.0.3" {
		t.Fatalf("unexpected initial IPs: %s %s", a.AllowedIP, b.AllowedIP)
	}
	if err := r.Remove("alice"); err != nil {
		t.Fatalf("Remove alice: %v", err)
	}
	if r.Version() != 3 {
		t.Fatalf("version after remove = %d, want 3", r.Version())
	}
	if _, ok := r.Authenticate(credHash(a.NodeToken)); ok {
		t.Fatal("removed node credential still authenticates")
	}
	if err := r.Remove("alice"); err == nil {
		t.Fatal("removing missing node should fail")
	}
	snap := r.Snapshot()
	if len(snap.Peers) != 1 || snap.Peers[0].Name != "bob" {
		t.Fatalf("peers after remove = %+v", snap.Peers)
	}
	if _, ok := snap.DNS["alice"]; ok {
		t.Fatal("removed node still present in DNS")
	}

	c, err := r.Register("carol", "pub-c", hashOf("b3"))
	if err != nil {
		t.Fatalf("Register carol: %v", err)
	}
	if c.AllowedIP != "10.0.0.4" {
		t.Fatalf("carol IP = %s, want 10.0.0.4 (deleted IP not reused)", c.AllowedIP)
	}
}

func TestPersistenceReload(t *testing.T) {
	cfg := testConfig(t, "10.0.0.0/24", "10.0.0.1")
	r := newTestRegistry(t, cfg)
	if err := r.AddBootstrapHashes([][]byte{hashOf("b1"), hashOf("b2")}); err != nil {
		t.Fatalf("AddBootstrapHashes: %v", err)
	}
	a, err := r.Register("alice", "pub-a", hashOf("b1"))
	if err != nil {
		t.Fatalf("Register: %v", err)
	}
	before := r.Snapshot()
	if before.Version != 1 {
		t.Fatalf("version = %d, want 1", before.Version)
	}

	info, err := os.Stat(cfg.StatePath)
	if err != nil {
		t.Fatalf("stat state: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("state mode = %o, want 600", perm)
	}

	r2, err := NewRegistry(cfg)
	if err != nil {
		t.Fatalf("reload NewRegistry: %v", err)
	}
	if r2.Version() != before.Version {
		t.Fatalf("reloaded version = %d, want %d", r2.Version(), before.Version)
	}
	after := r2.Snapshot()
	if after.Version != before.Version || len(after.Peers) != 1 || after.Peers[0].Name != before.Peers[0].Name || after.Peers[0].PublicKey != before.Peers[0].PublicKey || after.Peers[0].AllowedIP != before.Peers[0].AllowedIP || after.DNS["alice"] != "10.0.0.2" {
		t.Fatalf("reloaded snapshot = %+v, want %+v", after, before)
	}
	if node, ok := r2.Authenticate(credHash(a.NodeToken)); !ok || node.Name != "alice" {
		t.Fatalf("reloaded Authenticate = %+v, %v", node, ok)
	}

	// Same key stays idempotent across reload.
	again, err := r2.Register("whatever", "pub-a", nil)
	if err != nil || again.Created || again.AllowedIP != a.AllowedIP {
		t.Fatalf("reloaded idempotent register = %+v, %v", again, err)
	}
	// Remaining bootstrap hash still works and allocation continues after .2.
	b, err := r2.Register("bob", "pub-b", hashOf("b2"))
	if err != nil {
		t.Fatalf("reloaded Register bob: %v", err)
	}
	if b.AllowedIP != "10.0.0.3" || r2.Version() != 2 {
		t.Fatalf("bob = %+v version=%d", b, r2.Version())
	}
}

func TestCorruptState(t *testing.T) {
	cfg := testConfig(t, "10.0.0.0/24", "10.0.0.1")
	if err := os.MkdirAll(filepath.Dir(cfg.StatePath), 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	cases := []string{
		"{broken",
		"{}",
		`{"version":1,"next_ip":"10.0.0.2","nodes":[{"name":"a","public_key":"k","allowed_ip":"10.0.0.1"}],"bootstrap_hashes":[],"cred_hashes":[]}`,
	}
	for _, content := range cases {
		if err := os.WriteFile(cfg.StatePath, []byte(content), 0o600); err != nil {
			t.Fatalf("write corrupt state: %v", err)
		}
		_, err := NewRegistry(cfg)
		if !errors.Is(err, ErrCorruptState) {
			t.Fatalf("corrupt state %q error = %v, want ErrCorruptState", content, err)
		}
		if !strings.Contains(err.Error(), cfg.StatePath) {
			t.Fatalf("error %q does not mention state path %q", err, cfg.StatePath)
		}
	}
}

func TestImportNodeUniqueness(t *testing.T) {
	cfg := testConfig(t, "10.0.0.0/24", "10.0.0.1")
	r := newTestRegistry(t, cfg)
	if err := r.ImportNode("alice", "pub-a", netip.MustParseAddr("10.0.0.2")); err != nil {
		t.Fatalf("ImportNode: %v", err)
	}
	if r.Version() != 1 {
		t.Fatalf("version = %d, want 1", r.Version())
	}

	// Duplicate name.
	if err := r.ImportNode("alice", "pub-x", netip.MustParseAddr("10.0.0.10")); err == nil {
		t.Fatal("duplicate name accepted")
	}
	// Duplicate public key.
	if err := r.ImportNode("other", "pub-a", netip.MustParseAddr("10.0.0.10")); err == nil {
		t.Fatal("duplicate public key accepted")
	}
	// Duplicate address.
	if err := r.ImportNode("other", "pub-x", netip.MustParseAddr("10.0.0.2")); err == nil {
		t.Fatal("duplicate address accepted")
	}
	// Reserved/outside addresses.
	for _, addr := range []string{"10.0.0.0", "10.0.0.1", "10.0.0.255", "10.0.1.2"} {
		if err := r.ImportNode("other", "pub-x", netip.MustParseAddr(addr)); err == nil {
			t.Fatalf("reserved address %s accepted", addr)
		}
	}
	// Invalid name.
	if err := r.ImportNode("-bad", "pub-x", netip.MustParseAddr("10.0.0.10")); !errors.Is(err, ErrInvalidName) {
		t.Fatalf("invalid name error = %v", err)
	}
	if r.Version() != 1 {
		t.Fatalf("failed imports bumped version to %d", r.Version())
	}

	// Import advances nextIP past the imported address.
	if err := r.ImportNode("bob", "pub-b", netip.MustParseAddr("10.0.0.10")); err != nil {
		t.Fatalf("ImportNode bob: %v", err)
	}
	if err := r.AddBootstrapHashes([][]byte{hashOf("b1")}); err != nil {
		t.Fatalf("AddBootstrapHashes: %v", err)
	}
	carol, err := r.Register("carol", "pub-c", hashOf("b1"))
	if err != nil {
		t.Fatalf("Register after import: %v", err)
	}
	if carol.AllowedIP != "10.0.0.11" {
		t.Fatalf("carol IP = %s, want 10.0.0.11", carol.AllowedIP)
	}
	if r.Version() != 3 {
		t.Fatalf("version = %d, want 3", r.Version())
	}
}

func TestSnapshotDNSAndSorting(t *testing.T) {
	cfg := testConfig(t, "10.0.0.0/24", "10.0.0.1")
	r := newTestRegistry(t, cfg)
	// Import addresses out of order to verify peer sorting by IP.
	if err := r.ImportNode("zed", "pub-z", netip.MustParseAddr("10.0.0.20")); err != nil {
		t.Fatalf("import zed: %v", err)
	}
	if err := r.ImportNode("alice", "pub-a", netip.MustParseAddr("10.0.0.2")); err != nil {
		t.Fatalf("import alice: %v", err)
	}
	if err := r.ImportNode("bob", "pub-b", netip.MustParseAddr("10.0.0.10")); err != nil {
		t.Fatalf("import bob: %v", err)
	}
	snap := r.Snapshot()
	if snap.Server.PublicKey != cfg.ServerPublicKey ||
		snap.Server.Endpoint != cfg.ServerEndpoint ||
		snap.Server.TunnelAddr != "10.0.0.1" ||
		snap.Server.Pool != "10.0.0.0/24" ||
		snap.Server.DNSSuffix != cfg.DNSSuffix {
		t.Fatalf("server info = %+v", snap.Server)
	}
	wantOrder := []string{"alice", "bob", "zed"}
	if len(snap.Peers) != len(wantOrder) {
		t.Fatalf("peers = %+v", snap.Peers)
	}
	for i, name := range wantOrder {
		if snap.Peers[i].Name != name {
			t.Fatalf("peer order = %+v, want %v", snap.Peers, wantOrder)
		}
	}
	wantDNS := map[string]string{
		"alice": "10.0.0.2",
		"bob":   "10.0.0.10",
		"zed":   "10.0.0.20",
	}
	if len(snap.DNS) != len(wantDNS) {
		t.Fatalf("DNS = %v, want %v", snap.DNS, wantDNS)
	}
	for k, v := range wantDNS {
		if snap.DNS[k] != v {
			t.Fatalf("DNS[%q] = %q, want %q", k, snap.DNS[k], v)
		}
	}
}

func TestNewRegistryValidation(t *testing.T) {
	base := func() RegistryConfig {
		return RegistryConfig{
			Pool:       netip.MustParsePrefix("10.0.0.0/24"),
			ServerAddr: netip.MustParseAddr("10.0.0.1"),
			StatePath:  filepath.Join(t.TempDir(), "state.json"),
		}
	}
	cases := []struct {
		name   string
		update func(*RegistryConfig)
	}{
		{"mixed family server", func(c *RegistryConfig) {
			c.Pool = netip.MustParsePrefix("fd00::/64")
			c.ServerAddr = netip.MustParseAddr("10.0.0.1")
		}},
		{"unmasked pool", func(c *RegistryConfig) { c.Pool = netip.MustParsePrefix("10.0.0.1/24") }},
		{"server outside pool", func(c *RegistryConfig) { c.ServerAddr = netip.MustParseAddr("10.0.1.1") }},
		{"server network", func(c *RegistryConfig) { c.ServerAddr = netip.MustParseAddr("10.0.0.0") }},
		{"server broadcast", func(c *RegistryConfig) { c.ServerAddr = netip.MustParseAddr("10.0.0.255") }},
		{"empty state path", func(c *RegistryConfig) { c.StatePath = "" }},
	}
	for _, tc := range cases {
		cfg := base()
		tc.update(&cfg)
		if _, err := NewRegistry(cfg); err == nil {
			t.Errorf("%s: expected error", tc.name)
		}
	}
}

func TestRegistryIPv6PoolAllocateSnapshotReload(t *testing.T) {
	cfg := testConfig(t, "fd00:191::/120", "fd00:191::1")
	r := newTestRegistry(t, cfg)
	h1, h2 := hashOf("boot-1"), hashOf("boot-2")
	if err := r.AddBootstrapHashes([][]byte{h1, h2}); err != nil {
		t.Fatalf("AddBootstrapHashes: %v", err)
	}
	resp, err := r.Register("alice", "pub-a", h1)
	if err != nil {
		t.Fatalf("Register alice: %v", err)
	}
	if resp.AllowedIP != "fd00:191::2" {
		t.Fatalf("alice AllowedIP = %q, want fd00:191::2", resp.AllowedIP)
	}
	resp, err = r.Register("bob", "pub-b", h2)
	if err != nil {
		t.Fatalf("Register bob: %v", err)
	}
	if resp.AllowedIP != "fd00:191::3" {
		t.Fatalf("bob AllowedIP = %q, want fd00:191::3", resp.AllowedIP)
	}
	if err := r.ImportNode("mallory", "pub-m", netip.MustParseAddr("fd00:191::")); err == nil {
		t.Fatal("ImportNode at pool network address: expected error")
	}
	if err := r.ImportNode("mallory2", "pub-m2", netip.MustParseAddr("fd00:191::1")); err == nil {
		t.Fatal("ImportNode at server address: expected error")
	}
	snap := r.Snapshot()
	if len(snap.Peers) != 2 || snap.Peers[0].AllowedIP != "fd00:191::2" || snap.Peers[1].AllowedIP != "fd00:191::3" {
		t.Fatalf("snapshot peers = %+v", snap.Peers)
	}
	if snap.Server.Pool != "fd00:191::/120" {
		t.Fatalf("snapshot pool = %q", snap.Server.Pool)
	}
	r2 := newTestRegistry(t, cfg)
	snap2 := r2.Snapshot()
	if len(snap2.Peers) != 2 || snap2.Version != snap.Version {
		t.Fatalf("reloaded snapshot peers=%+v version=%d, want 2 peers version %d", snap2.Peers, snap2.Version, snap.Version)
	}
}

func TestRegistryIPv6PoolExhausted(t *testing.T) {
	cfg := testConfig(t, "fd00:191::/126", "fd00:191::1")
	r := newTestRegistry(t, cfg)
	h1, h2, h3 := hashOf("boot-1"), hashOf("boot-2"), hashOf("boot-3")
	if err := r.AddBootstrapHashes([][]byte{h1, h2, h3}); err != nil {
		t.Fatalf("AddBootstrapHashes: %v", err)
	}
	if _, err := r.Register("alice", "pub-a", h1); err != nil {
		t.Fatalf("Register alice: %v", err)
	}
	if _, err := r.Register("bob", "pub-b", h2); err != nil {
		t.Fatalf("Register bob: %v", err)
	}
	if _, err := r.Register("carol", "pub-c", h3); !errors.Is(err, ErrPoolExhausted) {
		t.Fatalf("Register carol err = %v, want ErrPoolExhausted", err)
	}
}

func TestStateDirCreated0700(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "nested", "coord")
	cfg := RegistryConfig{
		Pool:       netip.MustParsePrefix("10.0.0.0/24"),
		ServerAddr: netip.MustParseAddr("10.0.0.1"),
		StatePath:  filepath.Join(dir, "state.json"),
	}
	_ = newTestRegistry(t, cfg)
	info, err := os.Stat(dir)
	if err != nil {
		t.Fatalf("stat state dir: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o700 {
		t.Fatalf("state dir mode = %o, want 700", perm)
	}
}

func TestAddBootstrapHashesDeduplicates(t *testing.T) {
	cfg := testConfig(t, "10.0.0.0/24", "10.0.0.1")
	r := newTestRegistry(t, cfg)
	h1, h2 := hashOf("h1"), hashOf("h2")
	if err := r.AddBootstrapHashes([][]byte{h1, h1, h2, nil}); err != nil {
		t.Fatalf("AddBootstrapHashes: %v", err)
	}
	if err := r.AddBootstrapHashes([][]byte{h1}); err != nil {
		t.Fatalf("AddBootstrapHashes duplicate: %v", err)
	}
	if r.Version() != 0 {
		t.Fatalf("version = %d, want 0", r.Version())
	}
	if _, err := r.Register("a", "pub-a", h1); err != nil {
		t.Fatalf("register h1: %v", err)
	}
	if _, err := r.Register("b", "pub-b", h1); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("second use of deduped h1 error = %v", err)
	}
	if _, err := r.Register("b", "pub-b", h2); err != nil {
		t.Fatalf("register h2: %v", err)
	}
}

func TestConcurrentRegister(t *testing.T) {
	cfg := testConfig(t, "10.0.0.0/24", "10.0.0.1")
	r := newTestRegistry(t, cfg)
	const n = 8
	hashes := make([][]byte, n)
	for i := range hashes {
		hashes[i] = hashOf("token-" + string(rune('a'+i)))
	}
	if err := r.AddBootstrapHashes(hashes); err != nil {
		t.Fatalf("AddBootstrapHashes: %v", err)
	}

	var wg sync.WaitGroup
	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			name := "node" + string(rune('a'+i))
			pub := "pub-" + string(rune('a'+i))
			if _, err := r.Register(name, pub, hashes[i]); err != nil {
				errs <- err
				return
			}
			_ = r.Snapshot()
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent register: %v", err)
	}
	snap := r.Snapshot()
	if snap.Version != n || len(snap.Peers) != n || len(snap.DNS) != n {
		t.Fatalf("version=%d peers=%d dns=%d, want %d", snap.Version, len(snap.Peers), len(snap.DNS), n)
	}
	seen := map[string]bool{}
	for _, p := range snap.Peers {
		if seen[p.AllowedIP] {
			t.Fatalf("duplicate IP allocated: %s", p.AllowedIP)
		}
		seen[p.AllowedIP] = true
	}
}

func TestSetNodeEndpointsValidationAndVersion(t *testing.T) {
	cfg := testConfig(t, "10.0.0.0/24", "10.0.0.1")
	r := newTestRegistry(t, cfg)
	if err := r.AddBootstrapHashes([][]byte{hashOf("b1"), hashOf("b2")}); err != nil {
		t.Fatalf("AddBootstrapHashes: %v", err)
	}
	if _, err := r.Register("alice", "pub-a", hashOf("b1")); err != nil {
		t.Fatalf("Register alice: %v", err)
	}
	if _, err := r.Register("bob", "pub-b", hashOf("b2")); err != nil {
		t.Fatalf("Register bob: %v", err)
	}
	before := r.Version()

	changed, err := r.SetNodeEndpoints("Alice", []string{
		"192.168.1.20:51820",
		"10.1.2.3:51820",
		"192.168.1.20:51820",
	})
	if err != nil || !changed {
		t.Fatalf("SetNodeEndpoints = %v, %v; want changed", changed, err)
	}
	if r.Version() != before+1 {
		t.Fatalf("version = %d, want %d", r.Version(), before+1)
	}

	// Same set (duplicates and reordering) must not bump the version.
	changed, err = r.SetNodeEndpoints("alice", []string{
		"10.1.2.3:51820",
		"192.168.1.20:51820",
	})
	if err != nil || changed {
		t.Fatalf("repeat SetNodeEndpoints = %v, %v; want unchanged", changed, err)
	}
	if r.Version() != before+1 {
		t.Fatalf("version after repeat = %d, want %d", r.Version(), before+1)
	}

	// Clearing endpoints is a change; clearing again is not.
	changed, err = r.SetNodeEndpoints("alice", nil)
	if err != nil || !changed {
		t.Fatalf("clear SetNodeEndpoints = %v, %v; want changed", changed, err)
	}
	clearVersion := r.Version()
	changed, err = r.SetNodeEndpoints("alice", []string{})
	if err != nil || changed || r.Version() != clearVersion {
		t.Fatalf("repeat clear = %v, %v version=%d; want unchanged", changed, err, r.Version())
	}

	// Link-local is allowed.
	if changed, err := r.SetNodeEndpoints("alice", []string{"169.254.10.1:51820"}); err != nil || !changed {
		t.Fatalf("link-local SetNodeEndpoints = %v, %v; want accepted", changed, err)
	}
	ver := r.Version()

	tooMany := make([]string, 17)
	for i := range tooMany {
		tooMany[i] = "10.2.0." + strconv.Itoa(i+1) + ":51820"
	}
	bad := []struct {
		name string
		eps  []string
	}{
		{"loopback", []string{"127.0.0.1:51820"}},
		{"unspecified", []string{"0.0.0.0:51820"}},
		{"multicast", []string{"224.0.0.1:51820"}},
		{"broadcast", []string{"255.255.255.255:51820"}},
		{"no port", []string{"192.168.1.2"}},
		{"port zero", []string{"192.168.1.2:0"}},
		{"empty", []string{""}},
		{"garbage", []string{"not-an-address"}},
		{"too many", tooMany},
	}
	for _, tt := range bad {
		if changed, err := r.SetNodeEndpoints("alice", tt.eps); err == nil || changed {
			t.Errorf("%s: SetNodeEndpoints = %v, %v; want error", tt.name, changed, err)
		}
		if r.Version() != ver {
			t.Fatalf("%s bumped version to %d, want %d", tt.name, r.Version(), ver)
		}
	}
	if changed, err := r.SetNodeEndpoints("missing", []string{"192.168.1.2:51820"}); err == nil || changed {
		t.Fatalf("missing node SetNodeEndpoints = %v, %v; want error", changed, err)
	}
}

func TestNodeEndpointsExposeAndPersistence(t *testing.T) {
	cfg := testConfig(t, "10.0.0.0/24", "10.0.0.1")
	r := newTestRegistry(t, cfg)
	if err := r.AddBootstrapHashes([][]byte{hashOf("b1")}); err != nil {
		t.Fatalf("AddBootstrapHashes: %v", err)
	}
	if _, err := r.Register("alice", "pub-a", hashOf("b1")); err != nil {
		t.Fatalf("Register: %v", err)
	}
	if changed, err := r.SetNodeEndpoints("alice", []string{
		"192.168.1.20:51820",
		"10.1.2.3:51820",
	}); err != nil || !changed {
		t.Fatalf("SetNodeEndpoints = %v, %v", changed, err)
	}

	// Default ExposeEndpoints=false: stored but omitted from snapshot.
	hidden := r.Snapshot()
	if len(hidden.Peers) != 1 || len(hidden.Peers[0].Endpoints) != 0 {
		t.Fatalf("hidden snapshot endpoints = %+v, want omitted", hidden.Peers)
	}
	// Stored state still carries the endpoints.
	data, err := os.ReadFile(cfg.StatePath)
	if err != nil {
		t.Fatalf("read state: %v", err)
	}
	if !strings.Contains(string(data), "192.168.1.20:51820") {
		t.Fatalf("state file missing stored endpoints: %s", data)
	}

	// Reload without expose: still hidden; reload with expose: visible sorted.
	r2, err := NewRegistry(cfg)
	if err != nil {
		t.Fatalf("reload hidden: %v", err)
	}
	if eps := r2.Snapshot().Peers[0].Endpoints; len(eps) != 0 {
		t.Fatalf("reloaded hidden endpoints = %v, want none", eps)
	}
	cfg.ExposeEndpoints = true
	r3, err := NewRegistry(cfg)
	if err != nil {
		t.Fatalf("reload exposed: %v", err)
	}
	eps := r3.Snapshot().Peers[0].Endpoints
	want := []string{"10.1.2.3:51820", "192.168.1.20:51820"}
	if len(eps) != len(want) || eps[0] != want[0] || eps[1] != want[1] {
		t.Fatalf("exposed endpoints = %v, want %v", eps, want)
	}
}

// TestPersistenceConfigChangeAdvancesVersion pins that a restart with a
// changed snapshot-affecting coordinator config (e.g. direct-peers flipped)
// advances the snapshot version so conditional pollers do not keep a stale
// ETag/snapshot.
func TestPersistenceConfigChangeAdvancesVersion(t *testing.T) {
	cfg := testConfig(t, "10.0.0.0/24", "10.0.0.1")
	cfg.ExposeEndpoints = true
	r := newTestRegistry(t, cfg)
	if err := r.AddBootstrapHashes([][]byte{hashOf("b1")}); err != nil {
		t.Fatalf("AddBootstrapHashes: %v", err)
	}
	if _, err := r.Register("alice", "pub-a", hashOf("b1")); err != nil {
		t.Fatalf("Register: %v", err)
	}
	if r.Version() != 1 || r.ETag() != "\"v1\"" {
		t.Fatalf("initial version/etag = %d/%s, want 1/\"v1\"", r.Version(), r.ETag())
	}

	// Same config reload: version unchanged.
	rSame, err := NewRegistry(cfg)
	if err != nil {
		t.Fatalf("reload same cfg: %v", err)
	}
	if rSame.Version() != 1 || rSame.Snapshot().DirectPeers {
		t.Fatalf("same-cfg reload version/direct = %d/%v, want 1/false", rSame.Version(), rSame.Snapshot().DirectPeers)
	}

	// Flip direct-peers: snapshot content changes, so version and ETag advance.
	cfg.DirectPeers = true
	rFlip, err := NewRegistry(cfg)
	if err != nil {
		t.Fatalf("reload flipped cfg: %v", err)
	}
	if rFlip.Version() != 2 || rFlip.ETag() != "\"v2\"" {
		t.Fatalf("flipped reload version/etag = %d/%s, want 2/\"v2\"", rFlip.Version(), rFlip.ETag())
	}
	if !rFlip.Snapshot().DirectPeers {
		t.Fatal("flipped snapshot direct_peers = false, want true")
	}
	// Persisted state remembers the new config: a second reload stays at v2.
	rFlip2, err := NewRegistry(cfg)
	if err != nil {
		t.Fatalf("second reload flipped cfg: %v", err)
	}
	if rFlip2.Version() != 2 {
		t.Fatalf("second flipped reload version = %d, want 2 (idempotent)", rFlip2.Version())
	}
}

func TestSetNodeObservedEndpointsValidationAndPersistence(t *testing.T) {
	cfg := testConfig(t, "10.0.0.0/24", "10.0.0.1")
	r := newTestRegistry(t, cfg)
	if err := r.AddBootstrapHashes([][]byte{hashOf("b1"), hashOf("b2")}); err != nil {
		t.Fatalf("AddBootstrapHashes: %v", err)
	}
	if _, err := r.Register("alice", "pub-a", hashOf("b1")); err != nil {
		t.Fatalf("Register alice: %v", err)
	}
	if _, err := r.Register("bob", "pub-b", hashOf("b2")); err != nil {
		t.Fatalf("Register bob: %v", err)
	}
	before := r.Version()

	changed, err := r.SetNodeObservedEndpoints("Alice", []string{
		"198.51.100.20:51820",
		"203.0.113.7:51820",
		"198.51.100.20:51820",
	})
	if err != nil || !changed {
		t.Fatalf("SetNodeObservedEndpoints = %v, %v; want changed", changed, err)
	}
	if r.Version() != before+1 {
		t.Fatalf("version = %d, want %d", r.Version(), before+1)
	}

	// Same normalized set must not bump the version or rewrite state.
	stateBefore, err := os.ReadFile(cfg.StatePath)
	if err != nil {
		t.Fatalf("read state: %v", err)
	}
	changed, err = r.SetNodeObservedEndpoints("alice", []string{
		"203.0.113.7:51820",
		"198.51.100.20:51820",
	})
	if err != nil || changed {
		t.Fatalf("repeat SetNodeObservedEndpoints = %v, %v; want unchanged", changed, err)
	}
	if r.Version() != before+1 {
		t.Fatalf("version after repeat = %d, want %d", r.Version(), before+1)
	}
	stateAfter, err := os.ReadFile(cfg.StatePath)
	if err != nil {
		t.Fatalf("read state after repeat: %v", err)
	}
	if string(stateBefore) != string(stateAfter) {
		t.Fatal("unchanged observed endpoints rewrote state file")
	}

	// Persisted state carries observed endpoints sorted, separately from reported.
	var persisted registryState
	if err := json.Unmarshal(stateAfter, &persisted); err != nil {
		t.Fatalf("decode state: %v", err)
	}
	if len(persisted.Nodes) != 2 {
		t.Fatalf("persisted nodes = %+v, want 2", persisted.Nodes)
	}
	alice := persisted.Nodes[0]
	if alice.Name != "alice" {
		alice = persisted.Nodes[1]
	}
	want := []string{"198.51.100.20:51820", "203.0.113.7:51820"}
	if len(alice.ObservedEndpoints) != len(want) || alice.ObservedEndpoints[0] != want[0] || alice.ObservedEndpoints[1] != want[1] {
		t.Fatalf("persisted observed endpoints = %v, want %v", alice.ObservedEndpoints, want)
	}
	if len(alice.Endpoints) != 0 {
		t.Fatalf("persisted reported endpoints = %v, want none", alice.Endpoints)
	}

	// Reload keeps observations hidden from snapshot while switches are off.
	r2, err := NewRegistry(cfg)
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	if got := r2.Snapshot().Peers[0].Endpoints; len(got) != 0 {
		t.Fatalf("reloaded hidden snapshot endpoints = %v, want none", got)
	}

	// Clearing observations is a change; clearing again is not.
	changed, err = r2.SetNodeObservedEndpoints("alice", nil)
	if err != nil || !changed {
		t.Fatalf("clear SetNodeObservedEndpoints = %v, %v; want changed", changed, err)
	}
	clearVersion := r2.Version()
	changed, err = r2.SetNodeObservedEndpoints("alice", []string{})
	if err != nil || changed || r2.Version() != clearVersion {
		t.Fatalf("repeat clear = %v, %v version=%d; want unchanged", changed, err, r2.Version())
	}

	// Same validation rules as reported endpoints.
	ver := r2.Version()
	bad := []struct {
		name string
		eps  []string
	}{
		{"loopback", []string{"127.0.0.1:51820"}},
		{"unspecified", []string{"0.0.0.0:51820"}},
		{"multicast", []string{"224.0.0.1:51820"}},
		{"broadcast", []string{"255.255.255.255:51820"}},
		{"no port", []string{"203.0.113.7"}},
		{"port zero", []string{"203.0.113.7:0"}},
		{"empty", []string{""}},
		{"garbage", []string{"not-an-address"}},
	}
	for _, tt := range bad {
		if changed, err := r2.SetNodeObservedEndpoints("alice", tt.eps); err == nil || changed {
			t.Errorf("%s: SetNodeObservedEndpoints = %v, %v; want error", tt.name, changed, err)
		}
		if r2.Version() != ver {
			t.Fatalf("%s bumped version to %d, want %d", tt.name, r2.Version(), ver)
		}
	}
	if changed, err := r2.SetNodeObservedEndpoints("missing", []string{"203.0.113.7:51820"}); err == nil || changed {
		t.Fatalf("missing node SetNodeObservedEndpoints = %v, %v; want error", changed, err)
	}
	if changed, err := r2.SetNodeObservedEndpoints("alice", []string{"203.0.113.7:51820"}); err != nil || !changed {
		t.Fatalf("valid SetNodeObservedEndpoints = %v, %v; want changed", changed, err)
	}
	reloaded, err := NewRegistry(cfg)
	if err != nil {
		t.Fatalf("reload after valid observed: %v", err)
	}
	if got := reloaded.Nodes(); len(got) != 2 || got[0].Name != "alice" || len(got[0].Endpoints) != 0 {
		t.Fatalf("admin nodes = %+v, want alice with no reported endpoints", got)
	}
}

func TestSnapshotObservedEndpointGating(t *testing.T) {
	reported := []string{"192.168.1.20:51820"}
	observed := []string{"203.0.113.9:51820"}
	tests := []struct {
		name     string
		expose   bool
		direct   bool
		want     []string
		wantNone bool
	}{
		{"both off", false, false, nil, true},
		{"direct only", false, true, nil, true},
		{"expose only", true, false, reported, false},
		{"expose and direct", true, true, []string{"192.168.1.20:51820", "203.0.113.9:51820"}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := testConfig(t, "10.0.0.0/24", "10.0.0.1")
			cfg.ExposeEndpoints = tt.expose
			cfg.DirectPeers = tt.direct
			r := newTestRegistry(t, cfg)
			if err := r.AddBootstrapHashes([][]byte{hashOf("b1")}); err != nil {
				t.Fatalf("AddBootstrapHashes: %v", err)
			}
			if _, err := r.Register("alice", "pub-a", hashOf("b1")); err != nil {
				t.Fatalf("Register: %v", err)
			}
			if changed, err := r.SetNodeEndpoints("alice", reported); err != nil || !changed {
				t.Fatalf("SetNodeEndpoints = %v, %v", changed, err)
			}
			if changed, err := r.SetNodeObservedEndpoints("alice", observed); err != nil || !changed {
				t.Fatalf("SetNodeObservedEndpoints = %v, %v", changed, err)
			}
			snap := r.Snapshot()
			if len(snap.Peers) != 1 {
				t.Fatalf("peers = %+v, want 1", snap.Peers)
			}
			got := snap.Peers[0].Endpoints
			switch {
			case tt.wantNone:
				if len(got) != 0 {
					t.Fatalf("snapshot endpoints = %v, want none", got)
				}
			case len(got) != len(tt.want):
				t.Fatalf("snapshot endpoints = %v, want %v", got, tt.want)
			default:
				for i := range got {
					if got[i] != tt.want[i] {
						t.Fatalf("snapshot endpoints = %v, want %v", got, tt.want)
					}
				}
			}
			// Admin view never includes observed endpoints.
			nodes := r.Nodes()
			if len(nodes) != 1 || len(nodes[0].Endpoints) != 1 || nodes[0].Endpoints[0] != reported[0] {
				t.Fatalf("admin nodes = %+v, want reported only %v", nodes, reported)
			}
		})
	}
}

func TestLoadOldStateWithoutObservedEndpoints(t *testing.T) {
	cfg := testConfig(t, "10.0.0.0/24", "10.0.0.1")
	cfg.ExposeEndpoints = true
	cfg.DirectPeers = true
	if err := os.MkdirAll(filepath.Dir(cfg.StatePath), 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	// Pre-WP2 state: node records have endpoints but no observed_endpoints.
	old := `{"version":1,"next_ip":"10.0.0.3","nodes":[{"name":"alice","public_key":"pub-a","allowed_ip":"10.0.0.2","endpoints":["192.168.1.20:51820"]}],"bootstrap_hashes":[],"cred_hashes":[]}`
	if err := os.WriteFile(cfg.StatePath, []byte(old), 0o600); err != nil {
		t.Fatalf("write old state: %v", err)
	}
	r, err := NewRegistry(cfg)
	if err != nil {
		t.Fatalf("NewRegistry old state: %v", err)
	}
	snap := r.Snapshot()
	if len(snap.Peers) != 1 || len(snap.Peers[0].Endpoints) != 1 || snap.Peers[0].Endpoints[0] != "192.168.1.20:51820" {
		t.Fatalf("old state snapshot endpoints = %+v, want reported only", snap.Peers)
	}
	if changed, err := r.SetNodeObservedEndpoints("alice", []string{"203.0.113.9:51820"}); err != nil || !changed {
		t.Fatalf("SetNodeObservedEndpoints after old load = %v, %v", changed, err)
	}
	snap = r.Snapshot()
	want := []string{"192.168.1.20:51820", "203.0.113.9:51820"}
	if len(snap.Peers[0].Endpoints) != len(want) || snap.Peers[0].Endpoints[0] != want[0] || snap.Peers[0].Endpoints[1] != want[1] {
		t.Fatalf("snapshot after observation = %v, want %v", snap.Peers[0].Endpoints, want)
	}
}

func TestLoadOldStateWithoutEndpoints(t *testing.T) {
	cfg := testConfig(t, "10.0.0.0/24", "10.0.0.1")
	cfg.ExposeEndpoints = true
	if err := os.MkdirAll(filepath.Dir(cfg.StatePath), 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	// Old Wave3 state: node records have no endpoints field at all.
	old := `{"version":1,"next_ip":"10.0.0.3","nodes":[{"name":"alice","public_key":"pub-a","allowed_ip":"10.0.0.2"}],"bootstrap_hashes":[],"cred_hashes":[]}`
	if err := os.WriteFile(cfg.StatePath, []byte(old), 0o600); err != nil {
		t.Fatalf("write old state: %v", err)
	}
	r, err := NewRegistry(cfg)
	if err != nil {
		t.Fatalf("NewRegistry old state: %v", err)
	}
	snap := r.Snapshot()
	if len(snap.Peers) != 1 || snap.Peers[0].Name != "alice" || len(snap.Peers[0].Endpoints) != 0 {
		t.Fatalf("snapshot = %+v, want alice with no endpoints", snap.Peers)
	}
	if changed, err := r.SetNodeEndpoints("alice", []string{"192.168.1.20:51820"}); err != nil || !changed {
		t.Fatalf("SetNodeEndpoints after old load = %v, %v", changed, err)
	}
	if got := r.Snapshot().Peers[0].Endpoints; len(got) != 1 || got[0] != "192.168.1.20:51820" {
		t.Fatalf("endpoints after update = %v", got)
	}
}

func TestAuthenticateIndexMaintainedAcrossMutations(t *testing.T) {
	cfg := testConfig(t, "10.0.0.0/24", "10.0.0.1")
	r := newTestRegistry(t, cfg)
	if err := r.AddBootstrapHashes([][]byte{hashOf("b1"), hashOf("b2")}); err != nil {
		t.Fatalf("AddBootstrapHashes: %v", err)
	}
	a, err := r.Register("alice", "pub-a", hashOf("b1"))
	if err != nil {
		t.Fatalf("Register alice: %v", err)
	}
	b, err := r.Register("bob", "pub-b", hashOf("b2"))
	if err != nil {
		t.Fatalf("Register bob: %v", err)
	}
	if node, ok := r.Authenticate(credHash(a.NodeToken)); !ok || node.Name != "alice" {
		t.Fatalf("Authenticate alice = %+v, %v", node, ok)
	}
	if node, ok := r.Authenticate(credHash(b.NodeToken)); !ok || node.Name != "bob" {
		t.Fatalf("Authenticate bob = %+v, %v", node, ok)
	}
	if err := r.ImportNode("carol", "pub-c", netip.MustParseAddr("10.0.0.4")); err != nil {
		t.Fatalf("ImportNode carol: %v", err)
	}
	if err := r.Remove("alice"); err != nil {
		t.Fatalf("Remove alice: %v", err)
	}
	if _, ok := r.Authenticate(credHash(a.NodeToken)); ok {
		t.Fatal("removed credential still authenticates")
	}
	if node, ok := r.Authenticate(credHash(b.NodeToken)); !ok || node.Name != "bob" {
		t.Fatalf("Authenticate bob after remove = %+v, %v", node, ok)
	}
	r2, err := NewRegistry(cfg)
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	if node, ok := r2.Authenticate(credHash(b.NodeToken)); !ok || node.Name != "bob" || node.AllowedIP != b.AllowedIP {
		t.Fatalf("reloaded Authenticate bob = %+v, %v", node, ok)
	}
	if _, ok := r2.Authenticate(credHash(a.NodeToken)); ok {
		t.Fatal("removed credential authenticates after reload")
	}
}

func TestSetObservedEndpointsBatch(t *testing.T) {
	cfg := testConfig(t, "10.0.0.0/24", "10.0.0.1")
	cfg.ExposeEndpoints = true
	cfg.DirectPeers = true
	r := newTestRegistry(t, cfg)
	if err := r.AddBootstrapHashes([][]byte{hashOf("b1"), hashOf("b2"), hashOf("b3")}); err != nil {
		t.Fatalf("AddBootstrapHashes: %v", err)
	}
	for i, name := range []string{"alice", "bob", "carol"} {
		if _, err := r.Register(name, "pub-"+name, hashOf("b"+strconv.Itoa(i+1))); err != nil {
			t.Fatalf("Register %s: %v", name, err)
		}
	}

	before := r.Version()
	changed, errs, err := r.SetObservedEndpointsBatch(map[string][]string{
		"alice": {"203.0.113.7:51820", "198.51.100.20:51820"},
		"bob":   {"127.0.0.1:51820"}, // invalid: loopback
		"ghost": {"203.0.113.9:51820"},
		"carol": {},
	})
	if err != nil {
		t.Fatalf("SetObservedEndpointsBatch: %v", err)
	}
	if !changed {
		t.Fatal("batch reported changed=false, want true for alice")
	}
	if r.Version() != before+1 {
		t.Fatalf("version after batch = %d, want %d (one bump for whole batch)", r.Version(), before+1)
	}
	if len(errs) != 2 || errs["bob"] == nil || errs["ghost"] == nil {
		t.Fatalf("batch errors = %v, want errors for bob and ghost", errs)
	}
	// Valid alice update still applied; invalid bob and unknown ghost did not.
	snap := r.Snapshot()
	byName := map[string]Node{}
	for _, n := range snap.Peers {
		byName[n.Name] = n
	}
	wantAlice := []string{"198.51.100.20:51820", "203.0.113.7:51820"}
	if got := byName["alice"].ObservedEndpoints; len(got) != len(wantAlice) || got[0] != wantAlice[0] || got[1] != wantAlice[1] {
		t.Fatalf("alice observed endpoints = %v, want %v", got, wantAlice)
	}
	if got := byName["bob"].ObservedEndpoints; len(got) != 0 {
		t.Fatalf("bob observed endpoints = %v, want none", got)
	}
	// Persisted state contains the batch change and is reloadable.
	r2, err := NewRegistry(cfg)
	if err != nil {
		t.Fatalf("reload after batch: %v", err)
	}
	snap2 := r2.Snapshot()
	found := false
	for _, n := range snap2.Peers {
		if n.Name == "alice" {
			found = true
			if len(n.ObservedEndpoints) != 2 || n.ObservedEndpoints[0] != wantAlice[0] || n.ObservedEndpoints[1] != wantAlice[1] {
				t.Fatalf("reloaded alice observed = %v, want %v", n.ObservedEndpoints, wantAlice)
			}
		}
	}
	if !found {
		t.Fatal("reloaded snapshot missing alice")
	}

	// Applying the same batch again (including clearing carol) is a no-op:
	// no version bump and no state rewrite.
	stateBefore, err := os.ReadFile(cfg.StatePath)
	if err != nil {
		t.Fatalf("read state: %v", err)
	}
	verBefore := r2.Version()
	changed, errs, err = r2.SetObservedEndpointsBatch(map[string][]string{
		"alice": wantAlice,
		"carol": {},
	})
	if err != nil || changed || len(errs) != 0 {
		t.Fatalf("repeat batch = changed %v errs %v err %v; want no-op", changed, errs, err)
	}
	if r2.Version() != verBefore {
		t.Fatalf("repeat batch bumped version to %d, want %d", r2.Version(), verBefore)
	}
	stateAfter, err := os.ReadFile(cfg.StatePath)
	if err != nil {
		t.Fatalf("read state after repeat: %v", err)
	}
	if string(stateBefore) != string(stateAfter) {
		t.Fatal("no-op batch rewrote state file")
	}

	// Clearing alice in a batch is a change; an all-invalid batch is not.
	changed, errs, err = r2.SetObservedEndpointsBatch(map[string][]string{"alice": {}})
	if err != nil || !changed || len(errs) != 0 {
		t.Fatalf("clear batch = changed %v errs %v err %v; want changed", changed, errs, err)
	}
	ver := r2.Version()
	changed, errs, err = r2.SetObservedEndpointsBatch(map[string][]string{"alice": {"not-an-address"}})
	if err != nil || changed || len(errs) != 1 || r2.Version() != ver {
		t.Fatalf("invalid batch = changed %v errs %v err %v version %d; want no change", changed, errs, err, r2.Version())
	}
}

func TestPersistStateCompactAndCrashRecoveryEquivalent(t *testing.T) {
	cfg := testConfig(t, "10.0.0.0/24", "10.0.0.1")
	r := newTestRegistry(t, cfg)
	if err := r.AddBootstrapHashes([][]byte{hashOf("b1")}); err != nil {
		t.Fatalf("AddBootstrapHashes: %v", err)
	}
	if _, err := r.Register("alice", "pub-a", hashOf("b1")); err != nil {
		t.Fatalf("Register: %v", err)
	}
	if changed, err := r.SetNodeEndpoints("alice", []string{"192.168.1.20:51820"}); err != nil || !changed {
		t.Fatalf("SetNodeEndpoints = %v, %v", changed, err)
	}
	data, err := os.ReadFile(cfg.StatePath)
	if err != nil {
		t.Fatalf("read state: %v", err)
	}
	if !json.Valid(data) {
		t.Fatalf("state is not valid JSON: %s", data)
	}
	if strings.Count(string(data), "\n") != 1 || !strings.HasSuffix(string(data), "\n") {
		t.Fatalf("state is not compact trailing-newline JSON: %q", data)
	}
	info, err := os.Stat(cfg.StatePath)
	if err != nil {
		t.Fatalf("stat state: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("state mode = %o, want 600", perm)
	}
	tmp, err := filepath.Glob(filepath.Join(filepath.Dir(cfg.StatePath), ".coord-state-*.tmp"))
	if err != nil {
		t.Fatalf("glob temp states: %v", err)
	}
	if len(tmp) != 0 {
		t.Fatalf("leftover temp state files: %v", tmp)
	}
	// A fresh registry can recover the committed state after a simulated crash.
	r2, err := NewRegistry(cfg)
	if err != nil {
		t.Fatalf("recovery load: %v", err)
	}
	if r2.Version() != r.Version() {
		t.Fatalf("recovered version = %d, want %d", r2.Version(), r.Version())
	}
	s1, s2 := r.Snapshot(), r2.Snapshot()
	if !slices.EqualFunc(s1.Peers, s2.Peers, func(a, b Node) bool {
		return a.Name == b.Name && a.PublicKey == b.PublicKey && a.AllowedIP == b.AllowedIP && strings.Join(a.Endpoints, ",") == strings.Join(b.Endpoints, ",")
	}) {
		t.Fatalf("recovered peers = %+v, want %+v", s2.Peers, s1.Peers)
	}
}

func TestPersistFailureLeavesStateUnchangedAndCleansTemp(t *testing.T) {
	cfg := testConfig(t, "10.0.0.0/24", "10.0.0.1")
	r := newTestRegistry(t, cfg)
	if err := r.AddBootstrapHashes([][]byte{hashOf("b1")}); err != nil {
		t.Fatalf("AddBootstrapHashes: %v", err)
	}
	if _, err := r.Register("alice", "pub-a", hashOf("b1")); err != nil {
		t.Fatalf("Register: %v", err)
	}
	oldData, err := os.ReadFile(cfg.StatePath)
	if err != nil {
		t.Fatalf("read old state: %v", err)
	}
	oldVersion := r.Version()
	oldSnapshot := r.Snapshot()

	// Make the rename target a directory so persist fails after the temp file
	// is written and synced.
	if err := os.Remove(cfg.StatePath); err != nil {
		t.Fatalf("remove state: %v", err)
	}
	if err := os.Mkdir(cfg.StatePath, 0o700); err != nil {
		t.Fatalf("mkdir state path: %v", err)
	}
	if changed, err := r.SetNodeEndpoints("alice", []string{"192.168.1.20:51820"}); err == nil || changed {
		t.Fatalf("SetNodeEndpoints with failing persist = %v, %v; want error", changed, err)
	}
	if r.Version() != oldVersion {
		t.Fatalf("failed persist changed version to %d, want %d", r.Version(), oldVersion)
	}
	if got := r.Snapshot(); !reflect.DeepEqual(got, oldSnapshot) {
		t.Fatalf("failed persist changed snapshot = %+v, want %+v", got, oldSnapshot)
	}
	tmp, err := filepath.Glob(filepath.Join(filepath.Dir(cfg.StatePath), ".coord-state-*.tmp"))
	if err != nil {
		t.Fatalf("glob temp states: %v", err)
	}
	if len(tmp) != 0 {
		t.Fatalf("failed persist left temp files: %v", tmp)
	}
	// Restore the previous state file; it must still load as the old version.
	if err := os.Remove(cfg.StatePath); err != nil {
		t.Fatalf("remove state dir: %v", err)
	}
	if err := os.WriteFile(cfg.StatePath, oldData, 0o600); err != nil {
		t.Fatalf("restore old state: %v", err)
	}
	r2, err := NewRegistry(cfg)
	if err != nil {
		t.Fatalf("reload restored old state: %v", err)
	}
	if r2.Version() != oldVersion {
		t.Fatalf("restored state version = %d, want %d", r2.Version(), oldVersion)
	}
}

func TestSnapshotEndpointDefensiveClone(t *testing.T) {
	cfg := testConfig(t, "10.0.0.0/24", "10.0.0.1")
	cfg.ExposeEndpoints = true
	cfg.DirectPeers = true
	r := newTestRegistry(t, cfg)
	if err := r.AddBootstrapHashes([][]byte{hashOf("b1")}); err != nil {
		t.Fatalf("AddBootstrapHashes: %v", err)
	}
	if _, err := r.Register("alice", "pub-a", hashOf("b1")); err != nil {
		t.Fatalf("Register: %v", err)
	}
	if changed, err := r.SetNodeEndpoints("alice", []string{"192.168.1.20:51820"}); err != nil || !changed {
		t.Fatalf("SetNodeEndpoints = %v, %v", changed, err)
	}
	if changed, err := r.SetNodeObservedEndpoints("alice", []string{"203.0.113.9:51820"}); err != nil || !changed {
		t.Fatalf("SetNodeObservedEndpoints = %v, %v", changed, err)
	}
	_, bodyBefore, err := r.SnapshotJSON()
	if err != nil {
		t.Fatalf("SnapshotJSON: %v", err)
	}
	first := r.Snapshot()
	if len(first.Peers) != 1 || len(first.Peers[0].Endpoints) != 2 || len(first.Peers[0].ObservedEndpoints) != 1 {
		t.Fatalf("snapshot endpoints = %+v", first.Peers)
	}
	first.Peers[0].Endpoints[0] = "mutated"
	first.Peers[0].ObservedEndpoints[0] = "mutated"
	second := r.Snapshot()
	if second.Peers[0].Endpoints[0] == "mutated" || second.Peers[0].ObservedEndpoints[0] == "mutated" {
		t.Fatalf("caller mutation poisoned cached snapshot: %+v", second.Peers[0])
	}
	_, bodyAfter, err := r.SnapshotJSON()
	if err != nil {
		t.Fatalf("SnapshotJSON after mutation: %v", err)
	}
	if string(bodyBefore) != string(bodyAfter) {
		t.Fatalf("caller mutation changed snapshot JSON")
	}
}

func TestRegistryConcurrentReadsAndEndpointWrites(t *testing.T) {
	cfg := testConfig(t, "10.0.0.0/24", "10.0.0.1")
	cfg.ExposeEndpoints = true
	r := newTestRegistry(t, cfg)
	if err := r.AddBootstrapHashes([][]byte{hashOf("b1"), hashOf("b2")}); err != nil {
		t.Fatalf("AddBootstrapHashes: %v", err)
	}
	if _, err := r.Register("alice", "pub-a", hashOf("b1")); err != nil {
		t.Fatalf("Register alice: %v", err)
	}
	b, err := r.Register("bob", "pub-b", hashOf("b2"))
	if err != nil {
		t.Fatalf("Register bob: %v", err)
	}
	cred := credHash(b.NodeToken)

	var wg sync.WaitGroup
	// Writer updates endpoints while readers exercise all read paths.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 10; i++ {
			if _, err := r.SetNodeEndpoints("alice", []string{"192.168.1." + strconv.Itoa(20+i) + ":51820"}); err != nil {
				t.Errorf("SetNodeEndpoints: %v", err)
				return
			}
		}
	}()
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				if node, ok := r.Authenticate(cred); !ok || node.Name != "bob" {
					t.Errorf("Authenticate = %+v, %v", node, ok)
					return
				}
				_ = r.Snapshot()
				if _, _, err := r.SnapshotJSON(); err != nil {
					t.Errorf("SnapshotJSON: %v", err)
					return
				}
				if got, ok, err := r.snapshotAuthenticated(cred, ""); err != nil || !ok || len(got.body) == 0 {
					t.Errorf("snapshotAuthenticated = %+v, %v, %v", got, ok, err)
					return
				}
				_ = r.ETag()
				_ = r.Version()
				_ = r.Nodes()
			}
		}()
	}
	wg.Wait()
}
