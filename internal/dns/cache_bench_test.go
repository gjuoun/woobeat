package dns

import (
	"fmt"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func prefillFullCache(s *Server, reply []byte) {
	for i := 0; i < maxCacheEntries; i++ {
		key := cacheKey{qname: fmt.Sprintf("full-%d.example.com", i), qtype: dnsmessage.TypeA}
		s.cacheStoreKey(key, reply, 3600)
	}
}

func BenchmarkCacheStoreFullEvictCurrent(b *testing.B) {
	clock := &fakeClock{now: time.Unix(1700000000, 0)}
	s := &Server{cache: make(map[cacheKey]*cacheEntry), nowFn: clock.Now}
	reply := make([]byte, 64)
	prefillFullCache(s, reply)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		key := cacheKey{qname: fmt.Sprintf("cur-%d.example.com", i), qtype: dnsmessage.TypeA}
		s.cacheStoreKey(key, reply, 3600)
	}
}

func BenchmarkCacheStoreFullClear(b *testing.B) {
	clock := &fakeClock{now: time.Unix(1700000000, 0)}
	s := &Server{cache: make(map[cacheKey]*cacheEntry), nowFn: clock.Now}
	reply := make([]byte, 64)
	prefillFullCache(s, reply)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		key := cacheKey{qname: fmt.Sprintf("clr-%d.example.com", i), qtype: dnsmessage.TypeA}
		stored := make([]byte, len(reply))
		copy(stored, reply)
		entry := &cacheEntry{reply: stored, expiresAt: clock.Now().Add(3600 * time.Second)}
		entry.lastUsed.Store(s.cacheSeq.Add(1))
		s.cacheMu.Lock()
		if s.cache == nil {
			s.cache = make(map[cacheKey]*cacheEntry)
		}
		if _, exists := s.cache[key]; exists {
			s.cache[key] = entry
			s.cacheMu.Unlock()
			continue
		}
		if len(s.cache) >= maxCacheEntries {
			s.cache = make(map[cacheKey]*cacheEntry)
		}
		s.cache[key] = entry
		s.cacheMu.Unlock()
	}
}
