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
// client's first SYN/UDP packet leaves the host.
type IPObserver interface {
	OnResolve(domain string, decision rules.Decision, ips []netip.Addr, ttl time.Duration)
}

// IPObserverFunc adapts a function to IPObserver.
type IPObserverFunc func(domain string, decision rules.Decision, ips []netip.Addr, ttl time.Duration)

// OnResolve invokes f.
func (f IPObserverFunc) OnResolve(domain string, decision rules.Decision, ips []netip.Addr, ttl time.Duration) {
	if f != nil {
		f(domain, decision, ips, ttl)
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

	cache   map[cacheKey]cacheEntry
	cacheMu sync.Mutex
	nowFn   func() time.Time

	udpConn net.PacketConn
	tcpLn   net.Listener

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
	udpConn, err := net.ListenPacket("udp", listenAddr)
	if err != nil {
		return nil, fmt.Errorf("dns listen udp %s: %w", listenAddr, err)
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
		cache:        make(map[cacheKey]cacheEntry),
		nowFn:        time.Now,
		udpConn:      udpConn,
		tcpLn:        tcpLn,
	}
	s.wg.Add(2)
	go s.serveUDP()
	go s.serveTCP()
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
		err1 := s.udpConn.Close()
		err2 := s.tcpLn.Close()
		s.wg.Wait()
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
	buf := make([]byte, 4096)
	for {
		n, peer, err := s.udpConn.ReadFrom(buf)
		if err != nil {
			return
		}
		req := make([]byte, n)
		copy(req, buf[:n])
		s.wg.Add(1)
		go func(q []byte, dst net.Addr) {
			defer s.wg.Done()
			reply := s.handleQuery(q, "udp")
			if len(reply) > 0 {
				_, _ = s.udpConn.WriteTo(reply, dst)
			}
		}(req, peer)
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

func (s *Server) decideRoute(qname string) (rules.Decision, []config.Endpoint, int) {
	dec, matched := s.engine.MatchDomain(qname)
	if !matched {
		if s.engine.DefaultTunnel() && len(s.cfg.TunnelUpstream) > 0 {
			dec = rules.Route
		} else if len(s.cfg.DirectUpstream) > 0 {
			dec = rules.Direct
		} else {
			dec = rules.Route
		}
	}
	if dec == rules.Route {
		return rules.Route, s.cfg.TunnelUpstream, s.tunnelMark
	}
	return rules.Direct, s.cfg.DirectUpstream, s.directMark
}

func (s *Server) handleQuery(req []byte, network string) []byte {
	qname, qtype, qid, err := ParseQuery(req)
	if err != nil {
		s.errCount.Add(1)
		sf, _ := BuildServFail(req)
		return sf
	}
	s.localMu.RLock()
	localSuffix := s.localSuffix
	localRecords := s.localRecords
	s.localMu.RUnlock()
	if localSuffix != "" {
		if _, ok := zoneShortName(qname, localSuffix); ok {
			s.tunnelQueries.Add(1)
			return s.localZoneReply(req, qname, localSuffix, localRecords)
		}
	}
	// Cache lookup: local authoritative replies above bypass the cache
	// entirely (never looked up, never stored). A hit does not re-invoke
	// the observer: the first (miss) query already did so before its reply
	// was returned, so firewall sets/routes are already installed.
	if reply, ok := s.cacheLookup(qname, qtype, qid); ok {
		s.cacheHits.Add(1)
		return reply
	}
	dec, upstreams, mark := s.decideRoute(qname)
	if dec == rules.Route {
		s.tunnelQueries.Add(1)
	} else {
		s.directQueries.Add(1)
	}
	if len(upstreams) == 0 {
		s.errCount.Add(1)
		sf, _ := BuildServFail(req)
		return sf
	}

	var (
		reply   []byte
		lastErr error
	)
	for _, up := range upstreams {
		reply, lastErr = s.forward(req, network, up, mark)
		if lastErr == nil {
			if network == "udp" && up.Scheme != config.SchemeTLS && isTruncated(reply) {
				if tcpReply, err := s.forward(req, "tcp", up, mark); err == nil {
					reply = tcpReply
				}
			}
			break
		}
	}
	if lastErr != nil {
		s.errCount.Add(1)
		sf, _ := BuildServFail(req)
		return sf
	}

	// Synchronously notify observer BEFORE returning the DNS reply to the client
	// so nftables sets / host routes exist before the first data packet is sent.
	if s.observer != nil {
		if ips, minTTL, err := ExtractAnswerIPs(reply); err == nil && len(ips) > 0 {
			ttl := clampTTL(minTTL)
			s.observer.OnResolve(qname, dec, ips, ttl)
		}
	}
	// Store successful replies carrying answers (min answer TTL, unclamped;
	// SERVFAIL and no-answer replies are skipped inside maybeCacheReply).
	// Stored after the observer so its pre-reply guarantee is unchanged.
	s.maybeCacheReply(qname, qtype, reply)
	return reply
}

func (s *Server) localZoneReply(req []byte, qname, suffix string, records map[string]netip.Addr) []byte {
	short, _ := zoneShortName(qname, suffix)
	addr, found := records[qname]
	if !found && short != "" {
		addr, found = records[short]
	}
	if !found {
		reply, err := BuildNXDomain(req)
		if err != nil {
			s.errCount.Add(1)
			sf, _ := BuildServFail(req)
			return sf
		}
		return reply
	}
	// BuildAnswer returns an empty NOERROR when the record family does not
	// match the query QTYPE (NODATA).
	reply, err := BuildAnswer(req, addr, 60)
	if err != nil {
		s.errCount.Add(1)
		sf, _ := BuildServFail(req)
		return sf
	}
	return reply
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
