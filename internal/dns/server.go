package dns

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"woobeat/internal/config"
	"woobeat/internal/rules"
)

type IPObserver interface {
	OnResolve(domain string, ruleIdx int, decision rules.Decision, ips []netip.Addr, ttl time.Duration)
}

type IPObserverFunc func(domain string, ruleIdx int, decision rules.Decision, ips []netip.Addr, ttl time.Duration)

func (f IPObserverFunc) OnResolve(domain string, ruleIdx int, decision rules.Decision, ips []netip.Addr, ttl time.Duration) {
	if f != nil {
		f(domain, ruleIdx, decision, ips, ttl)
	}
}

type Options struct {
	Config          *config.DNSConfig
	Engine          *rules.Engine
	Observer        IPObserver
	DirectMark      int
	TunnelMark      int
	UpstreamTimeout time.Duration
	LocalRecords    map[string]netip.Addr
	LocalSuffix     string
}

type Stats struct {
	TunnelQueries         uint64
	DirectQueries         uint64
	CacheHits             uint64
	CacheEnabled          bool
	Errors                uint64
	PoolGetHit            uint64
	PoolGetMiss           uint64
	PoolReuseRetry        uint64
	PoolReuseRetryTimeout uint64
	PoolPut               uint64
	PoolPutOverflow       uint64
}

const (
	udpWorkerCount = 64
	udpQueueSize   = 256
	udpMaxPacket   = 4096
	envDNSCache    = "WOOBEAT_DNS_CACHE"
)

func dnsCacheOff(value string) bool {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "0", "false":
		return true
	}
	return false
}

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

	cache         map[cacheKey]*cacheEntry
	cacheLRU      *cacheList
	cacheMu       sync.RWMutex
	cacheSeq      atomic.Uint64
	nowFn         func() time.Time
	cacheDisabled bool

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

	statsFile string
}

type statsFileSnapshot struct {
	TunnelQueries         uint64 `json:"tunnelQueries"`
	DirectQueries         uint64 `json:"directQueries"`
	CacheHits             uint64 `json:"cacheHits"`
	CacheEnabled          bool   `json:"cacheEnabled"`
	Errors                uint64 `json:"errors"`
	PoolGetHit            uint64 `json:"poolGetHit"`
	PoolGetMiss           uint64 `json:"poolGetMiss"`
	PoolReuseRetry        uint64 `json:"poolReuseRetry"`
	PoolReuseRetryTimeout uint64 `json:"poolReuseRetryTimeout"`
	PoolPut               uint64 `json:"poolPut"`
	PoolPutOverflow       uint64 `json:"poolPutOverflow"`
}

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
		cfg:           opts.Config,
		engine:        opts.Engine,
		observer:      opts.Observer,
		directMark:    opts.DirectMark,
		tunnelMark:    opts.TunnelMark,
		timeout:       timeout,
		localSuffix:   localSuffix,
		localRecords:  localRecords,
		cache:         make(map[cacheKey]*cacheEntry),
		nowFn:         time.Now,
		cacheDisabled: dnsCacheOff(os.Getenv(envDNSCache)),
		udpConn:       udpConn,
		tcpLn:         tcpLn,
		udpJobs:       make(chan udpJob, udpQueueSize),
		stopCh:        make(chan struct{}),
		statsFile:     os.Getenv("WOOBEAT_DNS_STATS_FILE"),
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

func (s *Server) ListenAddr() string {
	return s.udpConn.LocalAddr().String()
}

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

func (s *Server) Stats() Stats {
	return Stats{
		TunnelQueries:         s.tunnelQueries.Load(),
		DirectQueries:         s.directQueries.Load(),
		CacheHits:             s.cacheHits.Load(),
		CacheEnabled:          !s.cacheDisabled,
		Errors:                s.errCount.Load(),
		PoolGetHit:            s.plainPool.getHit.Load(),
		PoolGetMiss:           s.plainPool.getMiss.Load(),
		PoolReuseRetry:        s.plainPool.reuseRetry.Load(),
		PoolReuseRetryTimeout: s.plainPool.reuseTimeout.Load(),
		PoolPut:               s.plainPool.putCount.Load(),
		PoolPutOverflow:       s.plainPool.putOverflow.Load(),
	}
}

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
		s.writeStatsFile()
		if err1 != nil {
			err = err1
		} else {
			err = err2
		}
	})
	return err
}

func (s *Server) writeStatsFile() {
	if s.statsFile == "" {
		return
	}
	data, err := json.Marshal(statsFileSnapshot(s.Stats()))
	if err != nil {
		return
	}
	tmp := s.statsFile + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return
	}
	if err := os.Rename(tmp, s.statsFile); err != nil {
		return
	}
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

func (s *Server) tryFastQuery(req []byte, sc *queryScratch) ([]byte, bool) {
	reply, _, handled := s.tryFastQueryParsed(req, sc)
	return reply, handled
}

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
			binary.BigEndian.PutUint16(lenBuf[:], uint16(len(reply)))
			_, _ = c.Write(lenBuf[:])
			_, _ = c.Write(reply)
		}(conn)
	}
}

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

func (s *Server) handleQueryBuf(req []byte, network string, sc *queryScratch) []byte {
	qname, qtype, qid, err := ParseQuery(req)
	if err != nil {
		s.errCount.Add(1)
		return sc.setReply(s.servFailInto(req, sc.replyBuf()))
	}
	return s.handleParsedQueryBuf(req, network, sc, parsedQuery{qname: qname, qtype: qtype, qid: qid})
}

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

	rcode, ips, minTTL, extractErr := extractAnswerIPs(reply)
	if s.observer != nil && extractErr == nil && len(ips) > 0 {
		ttl := clampTTL(minTTL)
		s.observer.OnResolve(qname, ruleIdx, dec, ips, ttl)
	}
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
