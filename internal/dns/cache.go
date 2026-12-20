package dns

import (
	"container/list"
	"encoding/binary"
	"net/netip"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

type cacheList = list.List

const maxCacheEntries = 4096

type cacheKey struct {
	qname string
	qtype dnsmessage.Type
}

type cacheEntry struct {
	key       cacheKey
	reply     []byte
	expiresAt time.Time
	lastUsed  atomic.Uint64
	elem      *list.Element
}

func (s *Server) serverNow() time.Time {
	if s.nowFn != nil {
		return s.nowFn()
	}
	return time.Now()
}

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

func (s *Server) cacheLookup(qname string, qtype dnsmessage.Type, id uint16) ([]byte, bool) {
	return s.cacheLookupKey(makeCacheKey(qname, qtype), id, nil)
}

func (s *Server) cacheLookupNormalized(qname string, qtype dnsmessage.Type, id uint16, dst []byte) ([]byte, bool) {
	return s.cacheLookupKey(cacheKey{qname: qname, qtype: qtype}, id, dst)
}

func (s *Server) cacheLookupKey(key cacheKey, id uint16, dst []byte) ([]byte, bool) {
	if s.cacheDisabled {
		return nil, false
	}
	s.cacheMu.RLock()
	entry, ok := s.cache[key]
	if !ok {
		s.cacheMu.RUnlock()
		return nil, false
	}
	if !s.serverNow().Before(entry.expiresAt) {
		s.cacheMu.RUnlock()
		s.cacheDropExpired(key)
		return nil, false
	}
	entry.lastUsed.Store(s.cacheSeq.Add(1))
	reply := copyCacheReply(entry, id, dst)
	s.cacheMu.RUnlock()
	s.cacheTouch(entry)
	return reply, true
}

func (s *Server) cacheDropExpired(key cacheKey) {
	s.cacheMu.Lock()
	defer s.cacheMu.Unlock()
	cur, ok := s.cache[key]
	if !ok || s.serverNow().Before(cur.expiresAt) {
		return
	}
	delete(s.cache, key)
	if cur.elem != nil && s.cacheLRU != nil {
		s.cacheLRU.Remove(cur.elem)
	}
}

func copyCacheReply(entry *cacheEntry, id uint16, dst []byte) []byte {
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
	return reply
}

func (s *Server) cacheTouch(entry *cacheEntry) {
	s.cacheMu.Lock()
	defer s.cacheMu.Unlock()
	if s.cacheLRU == nil || entry.elem == nil || s.cacheLRU.Front() == entry.elem {
		return
	}
	s.cacheLRU.MoveToFront(entry.elem)
}

func (s *Server) cacheStoreReply(qname string, qtype dnsmessage.Type, reply []byte, ttlSec uint32) {
	s.cacheStoreKey(makeCacheKey(qname, qtype), reply, ttlSec)
}

func (s *Server) cacheStoreReplyNormalized(qname string, qtype dnsmessage.Type, reply []byte, ttlSec uint32) {
	s.cacheStoreKey(cacheKey{qname: qname, qtype: qtype}, reply, ttlSec)
}

func (s *Server) cacheStoreKey(key cacheKey, reply []byte, ttlSec uint32) {
	if s.cacheDisabled || ttlSec == 0 || len(reply) == 0 {
		return
	}
	stored := make([]byte, len(reply))
	copy(stored, reply)
	now := s.serverNow()
	expiresAt := now.Add(time.Duration(ttlSec) * time.Second)
	entry := &cacheEntry{key: key, reply: stored, expiresAt: expiresAt}
	entry.lastUsed.Store(s.cacheSeq.Add(1))

	s.cacheMu.Lock()
	defer s.cacheMu.Unlock()
	s.cacheInsertLocked(entry)
}

func (s *Server) cacheInsertLocked(entry *cacheEntry) {
	if s.cache == nil {
		s.cache = make(map[cacheKey]*cacheEntry)
	}
	if s.cacheLRU == nil {
		s.cacheLRU = list.New()
	}
	if existing, exists := s.cache[entry.key]; exists {
		if existing.elem != nil {
			s.cacheLRU.Remove(existing.elem)
		}
		s.cache[entry.key] = entry
		entry.elem = s.cacheLRU.PushFront(entry)
		return
	}
	for len(s.cache) >= maxCacheEntries {
		back := s.cacheLRU.Back()
		if back == nil {
			break
		}
		s.cacheLRU.Remove(back)
		if evicted, ok := back.Value.(*cacheEntry); ok {
			delete(s.cache, evicted.key)
		}
	}
	s.cache[entry.key] = entry
	entry.elem = s.cacheLRU.PushFront(entry)
}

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
