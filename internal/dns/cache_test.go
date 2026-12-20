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
	obs := IPObserverFunc(func(domain string, ruleIdx int, dec rules.Decision, ips []netip.Addr, ttl time.Duration) {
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

	_, _, _ = sendCacheTestQuery(t, srv.ListenAddr(), "api.tunnel.example", dnsmessage.TypeAAAA, 0x2222)
	if got := len(tunUp.Queries()); got != 2 {
		t.Errorf("upstream after AAAA = %d, want 2 (different qtype must miss)", got)
	}
	if st := srv.Stats(); st.CacheHits != 0 {
		t.Errorf("CacheHits = %d, want 0", st.CacheHits)
	}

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

func TestDNSCacheOverflowEvictsLRU(t *testing.T) {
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
	if _, ok := srv.cacheLookup("h0.example", dnsmessage.TypeA, 0x0002); !ok {
		t.Fatal("h0.example missing before overflow")
	}
	srv.cacheStoreReply("new.example", dnsmessage.TypeA, reply, 60)
	if _, ok := srv.cacheLookup("h0.example", dnsmessage.TypeA, 0x0002); !ok {
		t.Errorf("h0.example evicted despite being recently used")
	}
	if _, ok := srv.cacheLookup("h1.example", dnsmessage.TypeA, 0x0002); ok {
		t.Errorf("h1.example still present after LRU eviction")
	}
	if _, ok := srv.cacheLookup("new.example", dnsmessage.TypeA, 0x0002); !ok {
		t.Errorf("new.example missing after overflow eviction")
	}
	srv.cacheMu.Lock()
	n = len(srv.cache)
	srv.cacheMu.Unlock()
	if n != maxCacheEntries {
		t.Errorf("cache size after overflow = %d, want %d", n, maxCacheEntries)
	}
}

func TestDNSCacheEvictsExpiredFirst(t *testing.T) {
	clock := &fakeClock{now: time.Unix(1700000000, 0)}
	srv := &Server{nowFn: clock.Now}
	reply := buildTestResponse(t, 0x0001, "x.example.", []netip.Addr{netip.MustParseAddr("10.0.0.1")}, 60)
	half := maxCacheEntries / 2
	for i := 0; i < half; i++ {
		srv.cacheStoreReply(fmt.Sprintf("old%d.example", i), dnsmessage.TypeA, reply, 1)
	}
	clock.Advance(2 * time.Second)
	for i := 0; i < half; i++ {
		srv.cacheStoreReply(fmt.Sprintf("fresh%d.example", i), dnsmessage.TypeA, reply, 60)
	}
	srv.cacheStoreReply("new.example", dnsmessage.TypeA, reply, 60)
	srv.cacheMu.Lock()
	n := len(srv.cache)
	srv.cacheMu.Unlock()
	if n != maxCacheEntries {
		t.Errorf("cache size after overflow = %d, want %d", n, maxCacheEntries)
	}
	if _, ok := srv.cacheLookup("old0.example", dnsmessage.TypeA, 0x0002); ok {
		t.Errorf("expired old0.example still present")
	}
	if _, ok := srv.cacheLookup("fresh0.example", dnsmessage.TypeA, 0x0002); !ok {
		t.Errorf("fresh0.example missing after expired-first eviction")
	}
	if _, ok := srv.cacheLookup("new.example", dnsmessage.TypeA, 0x0002); !ok {
		t.Errorf("new.example missing after expired-first eviction")
	}
}

type dualFamilyRecord struct {
	a    netip.Addr
	aaaa netip.Addr
}

type dualFamilyQuery struct {
	name  string
	qtype dnsmessage.Type
}

type dualFamilyUpstream struct {
	pc      net.PacketConn
	records map[string]dualFamilyRecord
	ttl     uint32

	mu      sync.Mutex
	queries []dualFamilyQuery
}

func startDualFamilyUpstream(t *testing.T, records map[string]dualFamilyRecord, ttl uint32) *dualFamilyUpstream {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen dual-family upstream: %v", err)
	}
	u := &dualFamilyUpstream{pc: pc, records: records, ttl: ttl}
	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			qname, qtype, _, err := ParseQuery(buf[:n])
			if err != nil {
				continue
			}
			u.mu.Lock()
			u.queries = append(u.queries, dualFamilyQuery{name: qname, qtype: qtype})
			rec := u.records[qname]
			u.mu.Unlock()
			var ips []netip.Addr
			switch qtype {
			case dnsmessage.TypeA:
				if rec.a.IsValid() {
					ips = []netip.Addr{rec.a}
				}
			case dnsmessage.TypeAAAA:
				if rec.aaaa.IsValid() {
					ips = []netip.Addr{rec.aaaa}
				}
			}
			reply := packQueryReplyIPs(t, buf[:n], ips, u.ttl, false)
			_, _ = pc.WriteTo(reply, addr)
		}
	}()
	t.Cleanup(func() { _ = pc.Close() })
	return u
}

func (u *dualFamilyUpstream) Addr() string { return u.pc.LocalAddr().String() }

func (u *dualFamilyUpstream) Queries() []dualFamilyQuery {
	u.mu.Lock()
	defer u.mu.Unlock()
	out := make([]dualFamilyQuery, len(u.queries))
	copy(out, u.queries)
	return out
}

func TestDNSCacheQTypeIsolation(t *testing.T) {
	up := startDualFamilyUpstream(t, map[string]dualFamilyRecord{
		"api.tunnel.example": {
			a:    netip.MustParseAddr("10.191.0.10"),
			aaaa: netip.MustParseAddr("fd00::10"),
		},
	}, 60)
	cfg, eng := testEngine(t, up.Addr(), up.Addr())
	srv, err := NewServer(Options{Config: cfg.DNS, Engine: eng})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer srv.Close()
	clock := &fakeClock{now: time.Unix(1700000000, 0)}
	srv.nowFn = clock.Now

	ips, rcode, respID := sendCacheTestQuery(t, srv.ListenAddr(), "api.tunnel.example", dnsmessage.TypeA, 0x1111)
	if rcode != dnsmessage.RCodeSuccess || len(ips) != 1 || ips[0].String() != "10.191.0.10" || respID != 0x1111 {
		t.Fatalf("A query = (%v, %v, 0x%x), want 10.191.0.10 NOERROR", ips, rcode, respID)
	}
	if got := len(up.Queries()); got != 1 {
		t.Fatalf("upstream after A = %d, want 1", got)
	}

	ips, rcode, respID = sendCacheTestQuery(t, srv.ListenAddr(), "api.tunnel.example", dnsmessage.TypeAAAA, 0x2222)
	if rcode != dnsmessage.RCodeSuccess || len(ips) != 1 || ips[0].String() != "fd00::10" || respID != 0x2222 {
		t.Fatalf("AAAA query = (%v, %v, 0x%x), want fd00::10 NOERROR", ips, rcode, respID)
	}
	qs := up.Queries()
	if len(qs) != 2 || qs[0].qtype != dnsmessage.TypeA || qs[1].qtype != dnsmessage.TypeAAAA {
		t.Fatalf("upstream queries = %+v, want A then AAAA", qs)
	}
	if st := srv.Stats(); st.CacheHits != 0 {
		t.Errorf("CacheHits after A+AAAA misses = %d, want 0", st.CacheHits)
	}

	ips, rcode, respID = sendCacheTestQuery(t, srv.ListenAddr(), "api.tunnel.example", dnsmessage.TypeA, 0x3333)
	if rcode != dnsmessage.RCodeSuccess || len(ips) != 1 || ips[0].String() != "10.191.0.10" || respID != 0x3333 {
		t.Fatalf("cached A query = (%v, %v, 0x%x), want 10.191.0.10 NOERROR", ips, rcode, respID)
	}

	ips, rcode, respID = sendCacheTestQuery(t, srv.ListenAddr(), "api.tunnel.example", dnsmessage.TypeAAAA, 0x4444)
	if rcode != dnsmessage.RCodeSuccess || len(ips) != 1 || ips[0].String() != "fd00::10" || respID != 0x4444 {
		t.Fatalf("cached AAAA query = (%v, %v, 0x%x), want fd00::10 NOERROR", ips, rcode, respID)
	}
	if got := len(up.Queries()); got != 2 {
		t.Errorf("upstream after both cache hits = %d, want 2", got)
	}
	if st := srv.Stats(); st.CacheHits != 2 {
		t.Errorf("CacheHits = %d, want 2", st.CacheHits)
	}
}

func TestDNSCacheEvictionOrder(t *testing.T) {
	clock := &fakeClock{now: time.Unix(1700000000, 0)}
	srv := &Server{nowFn: clock.Now}
	reply := []byte("0123456789abcdef")
	keyFor := func(i int) cacheKey {
		return cacheKey{qname: fmt.Sprintf("k-%d.example", i), qtype: dnsmessage.TypeA}
	}
	for i := 0; i < maxCacheEntries; i++ {
		srv.cacheStoreKey(keyFor(i), reply, 3600)
	}
	if _, ok := srv.cacheLookup(keyFor(0).qname, keyFor(0).qtype, 1); !ok {
		t.Fatalf("oldest entry lookup miss")
	}
	srv.cacheStoreKey(keyFor(maxCacheEntries), reply, 3600)
	if _, ok := srv.cache[keyFor(0)]; !ok {
		t.Fatalf("touched entry evicted")
	}
	if _, ok := srv.cache[keyFor(1)]; ok {
		t.Fatalf("untouched least-recently-used entry retained")
	}
	if _, ok := srv.cache[keyFor(maxCacheEntries)]; !ok {
		t.Fatalf("new entry missing")
	}
	if _, ok := srv.cacheLookup(keyFor(2).qname, keyFor(2).qtype, 1); !ok {
		t.Fatalf("entry 2 lookup miss")
	}
	srv.cacheStoreKey(keyFor(maxCacheEntries+1), reply, 3600)
	if _, ok := srv.cache[keyFor(2)]; !ok {
		t.Fatalf("entry touched by hit evicted")
	}
	if _, ok := srv.cache[keyFor(3)]; ok {
		t.Fatalf("entry 3 retained after hit refreshed entry 2")
	}
	updated := []byte("updated-payload!")
	srv.cacheStoreKey(keyFor(4), updated, 3600)
	srv.cacheStoreKey(keyFor(maxCacheEntries+2), reply, 3600)
	if got := string(srv.cache[keyFor(4)].reply); got != string(updated) {
		t.Fatalf("overwritten entry reply = %q", got)
	}
	if _, ok := srv.cache[keyFor(5)]; ok {
		t.Fatalf("entry 5 retained after overwrite refreshed entry 4")
	}
	if n := len(srv.cache); n != maxCacheEntries {
		t.Fatalf("cache size = %d, want %d", n, maxCacheEntries)
	}
}

func TestDNSCacheEvictionExpiry(t *testing.T) {
	clock := &fakeClock{now: time.Unix(1700000000, 0)}
	srv := &Server{nowFn: clock.Now}
	reply := []byte("0123456789abcdef")
	keyFor := func(prefix string, i int) cacheKey {
		return cacheKey{qname: fmt.Sprintf("%s-%d.example", prefix, i), qtype: dnsmessage.TypeA}
	}
	for i := 0; i < maxCacheEntries; i++ {
		srv.cacheStoreKey(keyFor("exp", i), reply, 10)
	}
	clock.Advance(11 * time.Second)
	if _, ok := srv.cacheLookup(keyFor("exp", 0).qname, keyFor("exp", 0).qtype, 1); ok {
		t.Fatalf("expired entry served")
	}
	if _, ok := srv.cache[keyFor("exp", 0)]; ok {
		t.Fatalf("expired entry not deleted on lookup")
	}
	if n := len(srv.cache); n != maxCacheEntries-1 {
		t.Fatalf("cache size after expired lookup = %d, want %d", n, maxCacheEntries-1)
	}
	srv.cacheStoreKey(keyFor("new", 0), reply, 3600)
	if n := len(srv.cache); n != maxCacheEntries {
		t.Fatalf("cache size after store = %d, want %d", n, maxCacheEntries)
	}
	expiredBack := keyFor("exp", 1)
	srv.cacheStoreKey(keyFor("new", 1), reply, 3600)
	if _, ok := srv.cache[expiredBack]; ok {
		t.Fatalf("expired back entry not cleaned on overflow")
	}
	if n := len(srv.cache); n != maxCacheEntries {
		t.Fatalf("cache size after overflow = %d, want %d", n, maxCacheEntries)
	}
	if _, ok := srv.cacheLookup(keyFor("new", 0).qname, keyFor("new", 0).qtype, 1); !ok {
		t.Fatalf("fresh entry lookup miss")
	}
	if _, ok := srv.cacheLookup(keyFor("exp", maxCacheEntries-1).qname, keyFor("exp", maxCacheEntries-1).qtype, 1); ok {
		t.Fatalf("expired entry served")
	}
	if srv.cacheLRU == nil || srv.cacheLRU.Len() != len(srv.cache) {
		t.Fatalf("lru length mismatch")
	}
}

func TestDNSCacheEnvOffMiss(t *testing.T) {
	t.Setenv("WOOBEAT_DNS_CACHE", "0")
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
	for i := 0; i < 2; i++ {
		ips, rcode, _ := sendCacheTestQuery(t, srv.ListenAddr(), "api.tunnel.example", dnsmessage.TypeA, uint16(0x6000+i))
		if rcode != dnsmessage.RCodeSuccess || len(ips) != 1 || ips[0].String() != "10.191.0.10" {
			t.Fatalf("query %d = (%v, %v)", i, ips, rcode)
		}
	}
	if got := len(tunUp.Queries()); got != 2 {
		t.Errorf("upstream count = %d, want 2", got)
	}
	st := srv.Stats()
	if st.CacheHits != 0 {
		t.Errorf("CacheHits = %d, want 0", st.CacheHits)
	}
	if st.CacheEnabled {
		t.Errorf("CacheEnabled = true, want false")
	}
	srv.cacheMu.RLock()
	n := len(srv.cache)
	srv.cacheMu.RUnlock()
	if n != 0 {
		t.Errorf("cache entries = %d, want 0", n)
	}
}

func TestDNSCacheEnvFalseOff(t *testing.T) {
	t.Setenv("WOOBEAT_DNS_CACHE", "false")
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
	for i := 0; i < 2; i++ {
		ips, rcode, _ := sendCacheTestQuery(t, srv.ListenAddr(), "api.tunnel.example", dnsmessage.TypeA, uint16(0x6100+i))
		if rcode != dnsmessage.RCodeSuccess || len(ips) != 1 {
			t.Fatalf("query %d = (%v, %v)", i, ips, rcode)
		}
	}
	if got := len(tunUp.Queries()); got != 2 {
		t.Errorf("upstream count = %d, want 2", got)
	}
	st := srv.Stats()
	if st.CacheEnabled {
		t.Errorf("CacheEnabled = true, want false")
	}
	if st.CacheHits != 0 {
		t.Errorf("CacheHits = %d, want 0", st.CacheHits)
	}
}

func TestDNSCacheEnvOnValues(t *testing.T) {
	for i, value := range []string{"", "1", "true", "banana"} {
		t.Run(fmt.Sprintf("v%d", i), func(t *testing.T) {
			t.Setenv("WOOBEAT_DNS_CACHE", value)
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
			for j := 0; j < 2; j++ {
				ips, rcode, _ := sendCacheTestQuery(t, srv.ListenAddr(), "api.tunnel.example", dnsmessage.TypeA, uint16(0x6200+j))
				if rcode != dnsmessage.RCodeSuccess || len(ips) != 1 {
					t.Fatalf("query %d = (%v, %v)", j, ips, rcode)
				}
			}
			if got := len(tunUp.Queries()); got != 1 {
				t.Errorf("upstream count = %d, want 1", got)
			}
			st := srv.Stats()
			if !st.CacheEnabled {
				t.Errorf("CacheEnabled = false, want true")
			}
			if st.CacheHits != 1 {
				t.Errorf("CacheHits = %d, want 1", st.CacheHits)
			}
			srv.cacheMu.RLock()
			n := len(srv.cache)
			srv.cacheMu.RUnlock()
			if n != 1 {
				t.Errorf("cache entries = %d, want 1", n)
			}
		})
	}
}

func TestDNSCacheEnvReadOnce(t *testing.T) {
	t.Setenv("WOOBEAT_DNS_CACHE", "0")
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
	t.Setenv("WOOBEAT_DNS_CACHE", "1")
	for i := 0; i < 2; i++ {
		ips, rcode, _ := sendCacheTestQuery(t, srv.ListenAddr(), "api.tunnel.example", dnsmessage.TypeA, uint16(0x6300+i))
		if rcode != dnsmessage.RCodeSuccess || len(ips) != 1 {
			t.Fatalf("query %d = (%v, %v)", i, ips, rcode)
		}
	}
	if got := len(tunUp.Queries()); got != 2 {
		t.Errorf("upstream count = %d, want 2", got)
	}
	st := srv.Stats()
	if st.CacheEnabled {
		t.Errorf("CacheEnabled = true, want false")
	}
	if st.CacheHits != 0 {
		t.Errorf("CacheHits = %d, want 0", st.CacheHits)
	}
}
