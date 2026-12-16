package dns

import (
	"encoding/binary"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// maxCacheEntries caps the forwarder cache. When a new entry would exceed
// it the whole table is cleared instead of implementing eviction (LRU etc.):
// simple and crude, but bounded and acceptable at this scale.
const maxCacheEntries = 4096

type cacheKey struct {
	qname string // lowercase, no trailing dot (ParseQuery already normalises)
	qtype dnsmessage.Type
}

type cacheEntry struct {
	reply     []byte
	expiresAt time.Time
}

func (s *Server) serverNow() time.Time {
	if s.nowFn != nil {
		return s.nowFn()
	}
	return time.Now()
}

func makeCacheKey(qname string, qtype dnsmessage.Type) cacheKey {
	return cacheKey{qname: strings.ToLower(strings.TrimSuffix(qname, ".")), qtype: qtype}
}

// cacheLookup returns a copy of the cached reply for key when present and
// unexpired (patching the DNS ID to the current query's ID, since the stored
// reply carries the first query's ID). Expired entries are dropped lazily.
func (s *Server) cacheLookup(qname string, qtype dnsmessage.Type, id uint16) ([]byte, bool) {
	key := makeCacheKey(qname, qtype)
	s.cacheMu.Lock()
	defer s.cacheMu.Unlock()
	entry, ok := s.cache[key]
	if !ok {
		return nil, false
	}
	if !s.serverNow().Before(entry.expiresAt) {
		delete(s.cache, key)
		return nil, false
	}
	reply := make([]byte, len(entry.reply))
	copy(reply, entry.reply)
	if len(reply) >= 2 {
		binary.BigEndian.PutUint16(reply[:2], id)
	}
	return reply, true
}

// cacheStoreReply stores reply under key for ttlSec (the answer's minimum
// TTL, unclamped: cache semantics need real expiry). A zero TTL stores
// nothing. The reply is copied so later mutation of the forwarded buffer
// cannot corrupt the cache.
func (s *Server) cacheStoreReply(qname string, qtype dnsmessage.Type, reply []byte, ttlSec uint32) {
	if ttlSec == 0 || len(reply) == 0 {
		return
	}
	key := makeCacheKey(qname, qtype)
	stored := make([]byte, len(reply))
	copy(stored, reply)
	expiresAt := s.serverNow().Add(time.Duration(ttlSec) * time.Second)

	s.cacheMu.Lock()
	defer s.cacheMu.Unlock()
	if s.cache == nil {
		s.cache = make(map[cacheKey]cacheEntry)
	}
	if _, exists := s.cache[key]; !exists && len(s.cache) >= maxCacheEntries {
		// Whole-table clear on overflow; see maxCacheEntries comment.
		s.cache = make(map[cacheKey]cacheEntry)
	}
	s.cache[key] = cacheEntry{reply: stored, expiresAt: expiresAt}
}

// maybeCacheReply caches a successful forwarded reply when it carries
// answers. The TTL is the minimum answer TTL from ExtractAnswerIPs with no
// clampTTL floor; a zero minimum (no answers, NODATA/NXDOMAIN, or TTL 0)
// means "do not cache". SERVFAIL replies are never cached.
func (s *Server) maybeCacheReply(qname string, qtype dnsmessage.Type, reply []byte) {
	var p dnsmessage.Parser
	hdr, err := p.Start(reply)
	if err != nil || hdr.RCode != dnsmessage.RCodeSuccess {
		return
	}
	ips, minTTL, err := ExtractAnswerIPs(reply)
	if err != nil || len(ips) == 0 || minTTL == 0 {
		return
	}
	s.cacheStoreReply(qname, qtype, reply, minTTL)
}
