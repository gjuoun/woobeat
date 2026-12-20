package dns

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"woobeat/internal/config"
	"woobeat/internal/rules"
)

// IPObserver is invoked synchronously BEFORE a DNS reply is returned to the
// client, so dynamic firewall sets or host routes are installed before the
// client's first SYN/UDP packet leaves the host. ruleIdx is the index of the
// first matching domain rule, or -1 when no domain rule matched (decision
// then comes from the default fallback in decideRoute).
type IPObserver interface {
	OnResolve(domain string, ruleIdx int, decision rules.Decision, ips []netip.Addr, ttl time.Duration)
}

// IPObserverFunc adapts a function to IPObserver.
type IPObserverFunc func(domain string, ruleIdx int, decision rules.Decision, ips []netip.Addr, ttl time.Duration)

// OnResolve invokes f.
func (f IPObserverFunc) OnResolve(domain string, ruleIdx int, decision rules.Decision, ips []netip.Addr, ttl time.Duration) {
	if f != nil {
		f(domain, ruleIdx, decision, ips, ttl)
	}
}

// Options configures a split-DNS Server.
type Options struct {
	Config          *config.DNSConfig
	Engine          *rules.Engine
	Observer        IPObserver
	DirectMark      int
	TunnelMark      int
	UpstreamTimeout time.Duration
	// LocalRecords maps short names (or FQDNs) under LocalSuffix to addresses
	// answered locally without forwarding or invoking the observer.
	LocalRecords map[string]netip.Addr
	// LocalSuffix enables local authoritative answers when non-empty.
	LocalSuffix string
}

// Stats holds privacy-minimal atomic counters (no domain names are logged).
type Stats struct {
	TunnelQueries uint64
	DirectQueries uint64
	CacheHits     uint64
	Errors        uint64
}

const (
	// udpWorkerCount bounds concurrent upstream-forwarding handlers for UDP
	// queries, replacing one goroutine per query. Local/cache replies take the
	// synchronous fast path and never enter this pool.
	udpWorkerCount = 64
	udpQueueSize   = 256
	udpMaxPacket   = 4096
)

// queryScratch holds caller-owned reusable buffers for one query handler.
// A nil scratch keeps the original allocate-per-call behavior for direct test
// and TCP callers. Buffers must not be shared across concurrent queries.
type queryScratch struct {
	reply    []byte
	upstream []byte
}

func (q *queryScratch) replyBuf() []byte {
	if q == nil {
		return nil
	}
	return q.reply[:0]
}

func (q *queryScratch) setReply(reply []byte) []byte {
	if q != nil && reply != nil && cap(reply) > cap(q.reply) {
		q.reply = reply[:0]
	}
	return reply
}

func (q *queryScratch) upstreamReadBuf() []byte {
	if q == nil {
		return make([]byte, udpMaxPacket)
	}
	if cap(q.upstream) < udpMaxPacket {
		q.upstream = make([]byte, udpMaxPacket)
	}
	return q.upstream[:udpMaxPacket]
}

type udpJob struct {
	buf  *[udpMaxPacket]byte
	n    int
	peer netip.AddrPort
	pq   parsedQuery
}

// Server is a local UDP+TCP split-DNS forwarder.
type Server struct {
	cfg        *config.DNSConfig
	engine     *rules.Engine
	observer   IPObserver
	directMark int
	tunnelMark int
	timeout    time.Duration

	localMu      sync.RWMutex
	localSuffix  string
	localRecords map[string]netip.Addr

	cache    map[cacheKey]*cacheEntry
	cacheMu  sync.RWMutex
	cacheSeq atomic.Uint64
	nowFn    func() time.Time

	udpConn *net.UDPConn
	tcpLn   net.Listener

	udpJobs    chan udpJob
	udpReqPool sync.Pool
	stopCh     chan struct{}

	plainPool plainConnPool

	dotMu    sync.Mutex
	dotConns map[upstreamKey]*dotUpstreamPool

	dohMu         sync.Mutex
	dohTransports map[upstreamKey]*dohUpstream

	tunnelQueries atomic.Uint64
	directQueries atomic.Uint64
	cacheHits     atomic.Uint64
	errCount      atomic.Uint64

	closeOnce sync.Once
	wg        sync.WaitGroup
}

// NewServer binds UDP and TCP listeners on opts.Config.Listen and starts serving.
func NewServer(opts Options) (*Server, error) {
	if opts.Config == nil {
		return nil, errors.New("dns: nil config")
	}
	if opts.Engine == nil {
		return nil, errors.New("dns: nil rules engine")
	}
	timeout := opts.UpstreamTimeout
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	listenAddr := opts.Config.Listen.Addr()
	udpPC, err := net.ListenPacket("udp", listenAddr)
	if err != nil {
		return nil, fmt.Errorf("dns listen udp %s: %w", listenAddr, err)
	}
	udpConn, ok := udpPC.(*net.UDPConn)
	if !ok {
		_ = udpPC.Close()
		return nil, fmt.Errorf("dns listen udp %s: unsupported connection type %T", listenAddr, udpPC)
	}
	// Bind TCP on the exact port UDP bound (important when port 0 is used in tests).
	tcpAddr := udpConn.LocalAddr().String()
	tcpLn, err := net.Listen("tcp", tcpAddr)
	if err != nil {
		_ = udpConn.Close()
		return nil, fmt.Errorf("dns listen tcp %s: %w", tcpAddr, err)
	}
	localSuffix := ""
	if strings.Trim(strings.TrimSpace(opts.LocalSuffix), ".") != "" {
		localSuffix = normalizeSuffix(opts.LocalSuffix)
	}
	var localRecords map[string]netip.Addr
	if localSuffix != "" {
		localRecords = normalizeRecords(localSuffix, opts.LocalRecords)
	}
	s := &Server{
		cfg:          opts.Config,
		engine:       opts.Engine,
		observer:     opts.Observer,
		directMark:   opts.DirectMark,
		tunnelMark:   opts.TunnelMark,
		timeout:      timeout,
		localSuffix:  localSuffix,
		localRecords: localRecords,
		cache:        make(map[cacheKey]*cacheEntry),
		nowFn:        time.Now,
		udpConn:      udpConn,
		tcpLn:        tcpLn,
		udpJobs:      make(chan udpJob, udpQueueSize),
		stopCh:       make(chan struct{}),
	}
	s.udpReqPool.New = func() any { return new([udpMaxPacket]byte) }
	s.wg.Add(2 + udpWorkerCount)
	go s.serveUDP()
	go s.serveTCP()
	for i := 0; i < udpWorkerCount; i++ {
		go s.udpWorker()
	}
	return s, nil
}

// ListenAddr returns the bound UDP/TCP listen address (host:port).
func (s *Server) ListenAddr() string {
	return s.udpConn.LocalAddr().String()
}

// UpdateLocalRecords replaces the local authoritative zone atomically. An
// empty suffix disables local authoritative answers, matching NewServer.
func (s *Server) UpdateLocalRecords(records map[string]netip.Addr, suffix string) error {
	newSuffix := ""
	if strings.Trim(strings.TrimSpace(suffix), ".") != "" {
		newSuffix = normalizeSuffix(suffix)
	}
	var newRecords map[string]netip.Addr
	if newSuffix != "" {
		newRecords = normalizeRecords(newSuffix, records)
	}
	s.localMu.Lock()
	s.localSuffix = newSuffix
	s.localRecords = newRecords
	s.localMu.Unlock()
	return nil
}

// Stats returns a snapshot of the server's atomic counters.
func (s *Server) Stats() Stats {
	return Stats{
		TunnelQueries: s.tunnelQueries.Load(),
		DirectQueries: s.directQueries.Load(),
		CacheHits:     s.cacheHits.Load(),
		Errors:        s.errCount.Load(),
	}
}

// Close stops both listeners and waits for active handlers to finish.
func (s *Server) Close() error {
	var err error
	s.closeOnce.Do(func() {
		close(s.stopCh)
		err1 := s.udpConn.Close()
		err2 := s.tcpLn.Close()
		s.wg.Wait()
		s.closeDotConns()
		s.closeDoHTransports()
		s.plainPool.closeAll()
		if err1 != nil {
			err = err1
		} else {
			err = err2
		}
	})
	return err
}

func (s *Server) serveUDP() {
	defer s.wg.Done()
	readBuf := make([]byte, udpMaxPacket)
	var scratch queryScratch
	scratch.reply = make([]byte, 0, udpMaxPacket)
	scratch.upstream = make([]byte, 0, udpMaxPacket)
	for {
		n, peer, err := s.udpConn.ReadFromUDPAddrPort(readBuf)
		if err != nil {
			return
		}
		// Fast path: malformed queries, local authoritative zone answers, and
		// cache hits are fully resolved inline on the read loop with no
		// goroutine handoff and no per-query buffer allocation. Semantics match
		// handleQuery's pre-forward stages exactly (local zone priority, cache
		// hit bypasses observer, error counters). Queries that need upstream
		// I/O are copied to the bounded worker pool instead of spawning an
		// unbounded goroutine per datagram.
		reply, pq, handled := s.tryFastQueryParsed(readBuf[:n], &scratch)
		if handled {
			if len(reply) > 0 {
				_, _ = s.udpConn.WriteToUDPAddrPort(reply, peer)
			}
			continue
		}
		s.dispatchUDP(readBuf[:n], peer, pq)
	}
}

// tryFastQuery handles every UDP query that requires no upstream I/O. It
// returns (reply, true) when fully handled and (nil, false) when the query
// must be forwarded by a worker (which re-runs handleQueryBuf from the top,
// preserving all ordering rules).
func (s *Server) tryFastQuery(req []byte, sc *queryScratch) ([]byte, bool) {
	reply, _, handled := s.tryFastQueryParsed(req, sc)
	return reply, handled
}

// tryFastQueryParsed is tryFastQuery carrying the parsed query through to the
// worker on a miss so the full path does not parse the same packet twice.
func (s *Server) tryFastQueryParsed(req []byte, sc *queryScratch) ([]byte, parsedQuery, bool) {
	qname, qtype, qid, err := ParseQuery(req)
	if err != nil {
		s.errCount.Add(1)
		return sc.setReply(s.servFailInto(req, sc.replyBuf())), parsedQuery{}, true
	}
	pq := parsedQuery{qname: qname, qtype: qtype, qid: qid}
	s.localMu.RLock()
	localSuffix := s.localSuffix
	localRecords := s.localRecords
	s.localMu.RUnlock()
	if localSuffix != "" {
		if _, ok := zoneShortName(qname, localSuffix); ok {
			s.tunnelQueries.Add(1)
			return sc.setReply(s.localZoneReplyInto(req, qname, localSuffix, localRecords, sc.replyBuf())), pq, true
		}
	}
	if reply, ok := s.cacheLookupNormalized(qname, qtype, qid, sc.replyBuf()); ok {
		s.cacheHits.Add(1)
		return sc.setReply(reply), pq, true
	}
	return nil, pq, false
}

func (s *Server) dispatchUDP(req []byte, peer netip.AddrPort, pq parsedQuery) {
	buf, ok := s.udpReqPool.Get().(*[udpMaxPacket]byte)
	if !ok {
		buf = new([udpMaxPacket]byte)
	}
	n := copy(buf[:], req)
	job := udpJob{buf: buf, n: n, peer: peer, pq: pq}
	select {
	case s.udpJobs <- job:
	case <-s.stopCh:
		s.udpReqPool.Put(buf)
	}
}

func (s *Server) udpWorker() {
	defer s.wg.Done()
	scratch := queryScratch{
		reply:    make([]byte, 0, udpMaxPacket),
		upstream: make([]byte, 0, udpMaxPacket),
	}
	for {
		select {
		case <-s.stopCh:
			return
		case job := <-s.udpJobs:
			req := job.buf[:job.n]
			reply := s.handleParsedQueryBuf(req, "udp", &scratch, job.pq)
			s.udpReqPool.Put(job.buf)
			if len(reply) > 0 {
				_, _ = s.udpConn.WriteToUDPAddrPort(reply, job.peer)
			}
		}
	}
}

func (s *Server) serveTCP() {
	defer s.wg.Done()
	for {
		conn, err := s.tcpLn.Accept()
		if err != nil {
			return
		}
		s.wg.Add(1)
		go func(c net.Conn) {
			defer s.wg.Done()
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(s.timeout * 2))
			var lenBuf [2]byte
			if _, err := io.ReadFull(c, lenBuf[:]); err != nil {
				return
			}
			n := int(binary.BigEndian.Uint16(lenBuf[:]))
			if n <= 0 || n > 65535 {
				return
			}
			req := make([]byte, n)
			if _, err := io.ReadFull(c, req); err != nil {
				return
			}
			reply := s.handleQuery(req, "tcp")
			if len(reply) == 0 || len(reply) > 65535 {
				return
			}
			binary.BigEndian.PutUint16(lenBuf[:], uint16(len(reply))) //nolint:gosec // G115: len(reply) checked <= 65535 above
			_, _ = c.Write(lenBuf[:])
			_, _ = c.Write(reply)
		}(conn)
	}
}

// decideRoute resolves qname to a decision, upstream set, mark, and the
// index of the first matching domain rule (-1 when unmatched, in which case
// the decision falls back exactly as before). MatchDomainRule returns the
// same decision MatchDomain would, plus the rule index the observer needs,
// so the DNS path matches each query exactly once.
func (s *Server) decideRoute(qname string) (rules.Decision, []config.Endpoint, int, int) {
	ruleIdx, dec, matched := s.engine.MatchDomainRule(qname)
	if !matched {
		ruleIdx = -1
		switch {
		case s.engine.DefaultTunnel() && len(s.cfg.TunnelUpstream) > 0:
			dec = rules.Route
		case len(s.cfg.DirectUpstream) > 0:
			dec = rules.Direct
		default:
			dec = rules.Route
		}
	}
	if dec == rules.Route {
		return rules.Route, s.cfg.TunnelUpstream, s.tunnelMark, ruleIdx
	}
	return rules.Direct, s.cfg.DirectUpstream, s.directMark, ruleIdx
}

func (s *Server) handleQuery(req []byte, network string) []byte {
	return s.handleQueryBuf(req, network, nil)
}

// handleQueryBuf runs the full split-DNS query path. When sc is non-nil its
// reusable buffers back built and cached replies; callers must consume the
// returned slice before reusing sc. Protocol ordering is unchanged: local
// authoritative zone first, then cache (observer bypass), then forward, then
// synchronous observer notification BEFORE the reply is returned, then cache
// store.
func (s *Server) handleQueryBuf(req []byte, network string, sc *queryScratch) []byte {
	qname, qtype, qid, err := ParseQuery(req)
	if err != nil {
		s.errCount.Add(1)
		return sc.setReply(s.servFailInto(req, sc.replyBuf()))
	}
	return s.handleParsedQueryBuf(req, network, sc, parsedQuery{qname: qname, qtype: qtype, qid: qid})
}

// handleParsedQueryBuf is handleQueryBuf with the query already parsed. UDP
// workers receive the parsed form from the read-loop fast path so a miss is
// parsed once instead of twice; TCP and direct callers parse in handleQueryBuf.
func (s *Server) handleParsedQueryBuf(req []byte, network string, sc *queryScratch, pq parsedQuery) []byte {
	qname, qtype, qid := pq.qname, pq.qtype, pq.qid
	s.localMu.RLock()
	localSuffix := s.localSuffix
	localRecords := s.localRecords
	s.localMu.RUnlock()
	if localSuffix != "" {
		if _, ok := zoneShortName(qname, localSuffix); ok {
			s.tunnelQueries.Add(1)
			return sc.setReply(s.localZoneReplyInto(req, qname, localSuffix, localRecords, sc.replyBuf()))
		}
	}
	// Cache lookup: local authoritative replies above bypass the cache
	// entirely (never looked up, never stored). A hit does not re-invoke
	// the observer: the first (miss) query already did so before its reply
	// was returned, so firewall sets/routes are already installed.
	if reply, ok := s.cacheLookupNormalized(qname, qtype, qid, sc.replyBuf()); ok {
		s.cacheHits.Add(1)
		return sc.setReply(reply)
	}
	dec, upstreams, mark, ruleIdx := s.decideRoute(qname)
	if dec == rules.Route {
		s.tunnelQueries.Add(1)
	} else {
		s.directQueries.Add(1)
	}
	if len(upstreams) == 0 {
		s.errCount.Add(1)
		return sc.setReply(s.servFailInto(req, sc.replyBuf()))
	}

	var (
		reply   []byte
		lastErr error
	)
	for _, up := range upstreams {
		reply, lastErr = s.forwardInto(req, network, up, mark, sc)
		if lastErr == nil {
			if network == "udp" && up.Scheme != config.SchemeTLS && isTruncated(reply) {
				if tcpReply, err := s.forwardInto(req, "tcp", up, mark, sc); err == nil {
					reply = tcpReply
				}
			}
			break
		}
	}
	if lastErr != nil {
		s.errCount.Add(1)
		return sc.setReply(s.servFailInto(req, sc.replyBuf()))
	}

	// Parse answers once and share the result between the synchronous observer
	// and the cache store. The observer still runs BEFORE the reply is returned
	// to the client so nftables sets / host routes exist before the first data
	// packet is sent; the cache store still happens after the observer.
	rcode, ips, minTTL, extractErr := extractAnswerIPs(reply)
	if s.observer != nil && extractErr == nil && len(ips) > 0 {
		ttl := clampTTL(minTTL)
		s.observer.OnResolve(qname, ruleIdx, dec, ips, ttl)
	}
	// Store successful replies carrying answers (min answer TTL, unclamped;
	// SERVFAIL and no-answer replies are skipped). Stored after the observer so
	// its pre-reply guarantee is unchanged.
	s.maybeCacheParsedReply(qname, qtype, reply, rcode, ips, minTTL, extractErr)
	return reply
}

func (s *Server) localZoneReplyInto(req []byte, qname, suffix string, records map[string]netip.Addr, dst []byte) []byte {
	short, _ := zoneShortName(qname, suffix)
	addr, found := records[qname]
	if !found && short != "" {
		addr, found = records[short]
	}
	if !found {
		reply, err := buildNXDomainInto(req, dst)
		if err != nil {
			s.errCount.Add(1)
			return s.servFailInto(req, dst)
		}
		return reply
	}
	// BuildAnswer returns an empty NOERROR when the record family does not
	// match the query QTYPE (NODATA).
	reply, err := buildAnswerInto(req, addr, 60, dst)
	if err != nil {
		s.errCount.Add(1)
		return s.servFailInto(req, dst)
	}
	return reply
}

func (s *Server) servFailInto(req, dst []byte) []byte {
	sf, err := buildServFailInto(req, dst)
	if err != nil {
		s.errCount.Add(1)
	}
	return sf
}

func clampTTL(sec uint32) time.Duration {
	if sec == 0 {
		return 60 * time.Second
	}
	if sec < 5 {
		return 5 * time.Second
	}
	if sec > 86400 {
		return 86400 * time.Second
	}
	return time.Duration(sec) * time.Second
}
