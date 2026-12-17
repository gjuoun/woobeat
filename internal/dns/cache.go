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
	return s.cacheLookupInto(qname, qtype, id, nil)
}

// cacheLookupInto is cacheLookup with an optional reusable destination buffer.
// Hits take the read lock so concurrent cache hits do not serialize on each
// other; the cached reply slice itself is immutable, and the ID patch is
// applied to the caller-owned copy (dst). Expired entries are dropped lazily
// under the write lock after re-checking, so a concurrent refresh wins.
func (s *Server) cacheLookupInto(qname string, qtype dnsmessage.Type, id uint16, dst []byte) ([]byte, bool) {
	key := makeCacheKey(qname, qtype)
	s.cacheMu.RLock()
	entry, ok := s.cache[key]
	if !ok {
		s.cacheMu.RUnlock()
		return nil, false
	}
	if !s.serverNow().Before(entry.expiresAt) {
		s.cacheMu.RUnlock()
		s.cacheMu.Lock()
		if cur, ok := s.cache[key]; ok && !s.serverNow().Before(cur.expiresAt) {
			delete(s.cache, key)
		}
		s.cacheMu.Unlock()
		return nil, false
	}
	var reply []byte
	if dst != nil && cap(dst) >= len(entry.reply) {
		reply = dst[:len(entry.reply)]
	} else {
		reply = make([]byte, len(entry.reply))
	}
	copy(reply, entry.reply)
	if len(reply) >= 2 {
		binary.BigEndian.PutUint16(reply[:2], id)
	}
	s.cacheMu.RUnlock()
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
