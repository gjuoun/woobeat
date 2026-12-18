package dns

import (
	"encoding/binary"
	"net/netip"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// maxCacheEntries caps the forwarder cache. On overflow, expired entries are
// purged first and otherwise the least-recently-used entry is evicted instead
// of clearing the whole table (which caused a miss storm after a capacity hit).
const maxCacheEntries = 4096

type cacheKey struct {
	qname string // lowercase, no trailing dot (ParseQuery already normalises)
	qtype dnsmessage.Type
}

type cacheEntry struct {
	reply     []byte
	expiresAt time.Time
	// lastUsed is a monotonic recency stamp updated atomically on cache hits
	// so hit lookups can stay under the read lock. It is only read under the
	// write lock during eviction.
	lastUsed atomic.Uint64
}

func (s *Server) serverNow() time.Time {
	if s.nowFn != nil {
		return s.nowFn()
	}
	return time.Now()
}

// normalizeCacheQName lowercases qname and strips a trailing dot. Names coming
// from ParseQuery are already normalised, so the common path returns the input
// string unchanged without allocating.
func normalizeCacheQName(qname string) string {
	n := len(qname)
	if n > 0 && qname[n-1] == '.' {
		qname = qname[:n-1]
		n--
	}
	for i := 0; i < n; i++ {
		c := qname[i]
		if (c >= 'A' && c <= 'Z') || c >= 0x80 {
			return strings.ToLower(qname)
		}
	}
	return qname
}

func makeCacheKey(qname string, qtype dnsmessage.Type) cacheKey {
	return cacheKey{qname: normalizeCacheQName(qname), qtype: qtype}
}

// cacheLookup returns a copy of the cached reply for key when present and
// unexpired (patching the DNS ID to the current query's ID, since the stored
// reply carries the first query's ID). Expired entries are dropped lazily.
func (s *Server) cacheLookup(qname string, qtype dnsmessage.Type, id uint16) ([]byte, bool) {
	return s.cacheLookupKey(makeCacheKey(qname, qtype), id, nil)
}

// cacheLookupNormalized is cacheLookup for a qname already normalised by
// ParseQuery (lowercase, no trailing dot), skipping key normalisation.
func (s *Server) cacheLookupNormalized(qname string, qtype dnsmessage.Type, id uint16, dst []byte) ([]byte, bool) {
	return s.cacheLookupKey(cacheKey{qname: qname, qtype: qtype}, id, dst)
}

func (s *Server) cacheLookupKey(key cacheKey, id uint16, dst []byte) ([]byte, bool) {
	s.cacheMu.RLock()
	entry, ok := s.cache[key]
	if !ok {
		s.cacheMu.RUnlock()
		return nil, false
	}
	now := s.serverNow()
	if !now.Before(entry.expiresAt) {
		s.cacheMu.RUnlock()
		s.cacheMu.Lock()
		if cur, ok := s.cache[key]; ok && !s.serverNow().Before(cur.expiresAt) {
			delete(s.cache, key)
		}
		s.cacheMu.Unlock()
		return nil, false
	}
	entry.lastUsed.Store(s.cacheSeq.Add(1))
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
	s.cacheStoreKey(makeCacheKey(qname, qtype), reply, ttlSec)
}

// cacheStoreReplyNormalized is cacheStoreReply for a ParseQuery-normalised
// qname.
func (s *Server) cacheStoreReplyNormalized(qname string, qtype dnsmessage.Type, reply []byte, ttlSec uint32) {
	s.cacheStoreKey(cacheKey{qname: qname, qtype: qtype}, reply, ttlSec)
}

func (s *Server) cacheStoreKey(key cacheKey, reply []byte, ttlSec uint32) {
	if ttlSec == 0 || len(reply) == 0 {
		return
	}
	stored := make([]byte, len(reply))
	copy(stored, reply)
	now := s.serverNow()
	expiresAt := now.Add(time.Duration(ttlSec) * time.Second)
	entry := &cacheEntry{reply: stored, expiresAt: expiresAt}
	entry.lastUsed.Store(s.cacheSeq.Add(1))

	s.cacheMu.Lock()
	defer s.cacheMu.Unlock()
	if s.cache == nil {
		s.cache = make(map[cacheKey]*cacheEntry)
	}
	if _, exists := s.cache[key]; exists {
		s.cache[key] = entry
		return
	}
	if len(s.cache) >= maxCacheEntries {
		s.evictCacheLocked(now)
	}
	s.cache[key] = entry
}

// evictCacheLocked makes room for one new entry under the write lock. Expired
// entries are removed first; if the table is still full the least-recently-used
// entry is evicted. Only one victim is removed so an overflow costs one scan
// and preserves warm entries instead of clearing the whole table.
func (s *Server) evictCacheLocked(now time.Time) {
	for k, e := range s.cache {
		if !now.Before(e.expiresAt) {
			delete(s.cache, k)
		}
	}
	if len(s.cache) < maxCacheEntries {
		return
	}
	var (
		victim cacheKey
		minSeq uint64
		found  bool
	)
	for k, e := range s.cache {
		seq := e.lastUsed.Load()
		if !found || seq < minSeq {
			found = true
			minSeq = seq
			victim = k
		}
	}
	if found {
		delete(s.cache, victim)
	}
}

// maybeCacheReply caches a successful forwarded reply when it carries
// answers. The TTL is the minimum answer TTL from ExtractAnswerIPs with no
// clampTTL floor; a zero minimum (no answers, NODATA/NXDOMAIN, or TTL 0)
// means "do not cache". SERVFAIL replies are never cached.
func (s *Server) maybeCacheReply(qname string, qtype dnsmessage.Type, reply []byte) {
	rcode, ips, minTTL, err := extractAnswerIPs(reply)
	if err != nil || rcode != dnsmessage.RCodeSuccess || len(ips) == 0 || minTTL == 0 {
		return
	}
	s.cacheStoreReply(qname, qtype, reply, minTTL)
}

func (s *Server) maybeCacheParsedReply(qname string, qtype dnsmessage.Type, reply []byte, rcode dnsmessage.RCode, ips []netip.Addr, minTTL uint32, err error) {
	if err != nil || rcode != dnsmessage.RCodeSuccess || len(ips) == 0 || minTTL == 0 {
		return
	}
	s.cacheStoreReplyNormalized(qname, qtype, reply, minTTL)
}
