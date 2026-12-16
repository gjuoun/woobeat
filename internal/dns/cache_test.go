package dns

import (
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"woobeat/internal/rules"
)

// fakeClock is a mutex-guarded manually advanced clock for cache tests.
type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

// sendCacheTestQuery talks to the server over UDP with an explicit qtype/id
// and returns the answer IPs, RCode and the reply's DNS ID.
func sendCacheTestQuery(t *testing.T, serverAddr, domain string, qtype dnsmessage.Type, id uint16) ([]netip.Addr, dnsmessage.RCode, uint16) {
	t.Helper()
	conn, err := net.DialTimeout("udp4", serverAddr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial dns %s: %v", serverAddr, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	q := buildTestQuery(t, id, domain+".", qtype)
	if _, err := conn.Write(q); err != nil {
		t.Fatalf("write query: %v", err)
	}
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("read reply: %v", err)
	}
	var p dnsmessage.Parser
	hdr, err := p.Start(buf[:n])
	if err != nil {
		t.Fatalf("parse reply hdr: %v", err)
	}
	ips, _, err := ExtractAnswerIPs(buf[:n])
	if err != nil {
		t.Fatalf("ExtractAnswerIPs: %v", err)
	}
	return ips, hdr.RCode, hdr.ID
}

func TestDNSCacheHitExpiryAndObserver(t *testing.T) {
	tunUp := startFakeUpstream(t, map[string]netip.Addr{
		"api.tunnel.example": netip.MustParseAddr("10.191.0.10"),
	}, 60)
	dirUp := startFakeUpstream(t, map[string]netip.Addr{}, 60)

	cfg, eng := testEngine(t, tunUp.Addr(), dirUp.Addr())

	var observerCalls atomic.Int64
	obs := IPObserverFunc(func(domain string, dec rules.Decision, ips []netip.Addr, ttl time.Duration) {
		observerCalls.Add(1)
	})

	srv, err := NewServer(Options{Config: cfg.DNS, Engine: eng, Observer: obs})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer srv.Close()

	clock := &fakeClock{now: time.Unix(1700000000, 0)}
	srv.nowFn = clock.Now

	ips, rcode, _ := sendCacheTestQuery(t, srv.ListenAddr(), "api.tunnel.example", dnsmessage.TypeA, 0x1111)
	if rcode != dnsmessage.RCodeSuccess || len(ips) != 1 || ips[0].String() != "10.191.0.10" {
		t.Fatalf("first query = (%v, %v)", ips, rcode)
	}
	if got := len(tunUp.Queries()); got != 1 {
		t.Fatalf("upstream count after first query = %d, want 1", got)
	}

	// Same name+qtype, different ID: cache hit, upstream untouched, reply
	// carries the new query ID, observer not re-invoked.
	ips, rcode, respID := sendCacheTestQuery(t, srv.ListenAddr(), "api.tunnel.example", dnsmessage.TypeA, 0x2222)
	if rcode != dnsmessage.RCodeSuccess || len(ips) != 1 || ips[0].String() != "10.191.0.10" {
		t.Fatalf("cached query = (%v, %v)", ips, rcode)
	}
	if respID != 0x2222 {
		t.Errorf("cached reply ID = 0x%x, want 0x2222 (patched to current query)", respID)
	}
	if got := len(tunUp.Queries()); got != 1 {
		t.Errorf("upstream count after cached query = %d, want 1", got)
	}
	if st := srv.Stats(); st.CacheHits != 1 {
		t.Errorf("CacheHits = %d, want 1", st.CacheHits)
	}
	if got := observerCalls.Load(); got != 1 {
		t.Errorf("observerCalls = %d, want 1 (hit must not re-trigger observer)", got)
	}

	// Case-insensitive qname hits the same entry.
	ips, rcode, _ = sendCacheTestQuery(t, srv.ListenAddr(), "API.Tunnel.EXAMPLE", dnsmessage.TypeA, 0x3333)
	if rcode != dnsmessage.RCodeSuccess || len(ips) != 1 {
		t.Fatalf("uppercase cached query = (%v, %v)", ips, rcode)
	}
	if got := len(tunUp.Queries()); got != 1 {
		t.Errorf("upstream count after uppercase query = %d, want 1", got)
	}
	if st := srv.Stats(); st.CacheHits != 2 {
		t.Errorf("CacheHits after uppercase = %d, want 2", st.CacheHits)
	}

	// Advance the fake clock past the 60s TTL: must go back upstream.
	clock.Advance(61 * time.Second)
	ips, rcode, _ = sendCacheTestQuery(t, srv.ListenAddr(), "api.tunnel.example", dnsmessage.TypeA, 0x4444)
	if rcode != dnsmessage.RCodeSuccess || len(ips) != 1 {
		t.Fatalf("post-expiry query = (%v, %v)", ips, rcode)
	}
	if got := len(tunUp.Queries()); got != 2 {
		t.Errorf("upstream count after expiry = %d, want 2", got)
	}
	if st := srv.Stats(); st.CacheHits != 2 {
		t.Errorf("CacheHits after expiry = %d, want 2", st.CacheHits)
	}
	if got := observerCalls.Load(); got != 2 {
		t.Errorf("observerCalls after expiry = %d, want 2", got)
	}

	// Refreshed entry hits again.
	_, _, _ = sendCacheTestQuery(t, srv.ListenAddr(), "api.tunnel.example", dnsmessage.TypeA, 0x5555)
	if got := len(tunUp.Queries()); got != 2 {
		t.Errorf("upstream count after refresh-hit = %d, want 2", got)
	}
	if st := srv.Stats(); st.CacheHits != 3 {
		t.Errorf("CacheHits after refresh-hit = %d, want 3", st.CacheHits)
	}
}

func TestDNSCacheDifferentQTypeMiss(t *testing.T) {
	tunUp := startFakeUpstream(t, map[string]netip.Addr{
		"api.tunnel.example": netip.MustParseAddr("10.191.0.10"),
	}, 60)
	dirUp := startFakeUpstream(t, map[string]netip.Addr{}, 60)

	cfg, eng := testEngine(t, tunUp.Addr(), dirUp.Addr())
	srv, err := NewServer(Options{Config: cfg.DNS, Engine: eng})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer srv.Close()
	clock := &fakeClock{now: time.Unix(1700000000, 0)}
	srv.nowFn = clock.Now

	_, _, _ = sendCacheTestQuery(t, srv.ListenAddr(), "api.tunnel.example", dnsmessage.TypeA, 0x1111)
	if got := len(tunUp.Queries()); got != 1 {
		t.Fatalf("upstream after A = %d, want 1", got)
	}

	// Same name, different qtype: not a cache hit.
	_, _, _ = sendCacheTestQuery(t, srv.ListenAddr(), "api.tunnel.example", dnsmessage.TypeAAAA, 0x2222)
	if got := len(tunUp.Queries()); got != 2 {
		t.Errorf("upstream after AAAA = %d, want 2 (different qtype must miss)", got)
	}
	if st := srv.Stats(); st.CacheHits != 0 {
		t.Errorf("CacheHits = %d, want 0", st.CacheHits)
	}

	// Repeat AAAA: now cached under its own key.
	_, _, _ = sendCacheTestQuery(t, srv.ListenAddr(), "api.tunnel.example", dnsmessage.TypeAAAA, 0x3333)
	if got := len(tunUp.Queries()); got != 2 {
		t.Errorf("upstream after repeat AAAA = %d, want 2", got)
	}
	if st := srv.Stats(); st.CacheHits != 1 {
		t.Errorf("CacheHits after repeat AAAA = %d, want 1", st.CacheHits)
	}
}

func TestDNSCacheNoAnswerNotCached(t *testing.T) {
	tunUp := startFakeUpstream(t, map[string]netip.Addr{}, 60)
	dirUp := startFakeUpstream(t, map[string]netip.Addr{}, 60)

	cfg, eng := testEngine(t, tunUp.Addr(), dirUp.Addr())
	srv, err := NewServer(Options{Config: cfg.DNS, Engine: eng})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer srv.Close()

	// Unknown name: upstream answers NOERROR with no records (minTTL 0).
	for i := 0; i < 2; i++ {
		ips, rcode, _ := sendCacheTestQuery(t, srv.ListenAddr(), "missing.example", dnsmessage.TypeA, uint16(0x1000+i))
		if rcode != dnsmessage.RCodeSuccess || len(ips) != 0 {
			t.Fatalf("query %d = (%v, %v), want empty NOERROR", i, ips, rcode)
		}
	}
	total := len(tunUp.Queries()) + len(dirUp.Queries())
	if total != 2 {
		t.Errorf("upstream total = %d, want 2 (no-answer replies must not be cached)", total)
	}
	if st := srv.Stats(); st.CacheHits != 0 {
		t.Errorf("CacheHits = %d, want 0", st.CacheHits)
	}
}

func TestDNSCacheZeroTTLNotCached(t *testing.T) {
	tunUp := startFakeUpstream(t, map[string]netip.Addr{
		"api.tunnel.example": netip.MustParseAddr("10.191.0.10"),
	}, 0)
	dirUp := startFakeUpstream(t, map[string]netip.Addr{}, 60)

	cfg, eng := testEngine(t, tunUp.Addr(), dirUp.Addr())
	srv, err := NewServer(Options{Config: cfg.DNS, Engine: eng})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer srv.Close()

	for i := 0; i < 2; i++ {
		ips, rcode, _ := sendCacheTestQuery(t, srv.ListenAddr(), "api.tunnel.example", dnsmessage.TypeA, uint16(0x2000+i))
		if rcode != dnsmessage.RCodeSuccess || len(ips) != 1 {
			t.Fatalf("query %d = (%v, %v)", i, ips, rcode)
		}
	}
	if got := len(tunUp.Queries()); got != 2 {
		t.Errorf("upstream count = %d, want 2 (TTL 0 must not be cached)", got)
	}
	if st := srv.Stats(); st.CacheHits != 0 {
		t.Errorf("CacheHits = %d, want 0", st.CacheHits)
	}
}

func TestDNSCacheServFailNotCachedUnit(t *testing.T) {
	tunUp := startFakeUpstream(t, map[string]netip.Addr{}, 60)
	dirUp := startFakeUpstream(t, map[string]netip.Addr{}, 60)
	cfg, eng := testEngine(t, tunUp.Addr(), dirUp.Addr())
	srv, err := NewServer(Options{Config: cfg.DNS, Engine: eng})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer srv.Close()

	q := buildTestQuery(t, 0x9999, "api.tunnel.example.", dnsmessage.TypeA)
	sf, err := BuildServFail(q)
	if err != nil {
		t.Fatalf("BuildServFail: %v", err)
	}
	srv.maybeCacheReply("api.tunnel.example", dnsmessage.TypeA, sf)
	if _, ok := srv.cacheLookup("api.tunnel.example", dnsmessage.TypeA, 0x9999); ok {
		t.Errorf("SERVFAIL reply was cached, want never cached")
	}

}

func TestDNSCacheOverflowClearsTable(t *testing.T) {
	tunUp := startFakeUpstream(t, map[string]netip.Addr{}, 60)
	dirUp := startFakeUpstream(t, map[string]netip.Addr{}, 60)
	cfg, eng := testEngine(t, tunUp.Addr(), dirUp.Addr())
	srv, err := NewServer(Options{Config: cfg.DNS, Engine: eng})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer srv.Close()

	reply := buildTestResponse(t, 0x0001, "x.example.", []netip.Addr{netip.MustParseAddr("10.0.0.1")}, 60)
	for i := 0; i < maxCacheEntries; i++ {
		srv.cacheStoreReply(fmt.Sprintf("h%d.example", i), dnsmessage.TypeA, reply, 60)
	}
	srv.cacheMu.Lock()
	n := len(srv.cache)
	srv.cacheMu.Unlock()
	if n != maxCacheEntries {
		t.Fatalf("cache size = %d, want %d", n, maxCacheEntries)
	}
	// One new entry beyond capacity clears the whole table.
	srv.cacheStoreReply("new.example", dnsmessage.TypeA, reply, 60)
	if _, ok := srv.cacheLookup("h0.example", dnsmessage.TypeA, 0x0002); ok {
		t.Errorf("h0.example still present after overflow clear")
	}
	if _, ok := srv.cacheLookup("new.example", dnsmessage.TypeA, 0x0002); !ok {
		t.Errorf("new.example missing after overflow clear")
	}
}
