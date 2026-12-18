package dns

import (
	"context"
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
)

// AuthoritativeOptions configures the tunnel authoritative DNS server.
type AuthoritativeOptions struct {
	// Listen is host:port to bind (port 0 allowed in tests).
	Listen string
	// Suffix is the authoritative zone, normalized lowercase, no trailing dot.
	Suffix string
	// Records maps short names (or FQDNs) to tunnel addresses.
	Records map[string]netip.Addr
	// Upstreams receive non-authoritative queries.
	Upstreams []config.Endpoint
	// AllowedSources, when non-empty, restricts who may query (tunnel peers).
	AllowedSources []netip.Prefix
	Timeout        time.Duration
}

// AuthoritativeStats counts authoritative server outcomes.
type AuthoritativeStats struct {
	Hits      uint64
	Forwarded uint64
	NXDomain  uint64
	Rejected  uint64
	Errors    uint64
}

// AuthoritativeServer is a UDP+TCP DNS server that answers names under its
// authoritative suffix from a static record table and forwards everything
// else to configured upstreams.
type AuthoritativeServer struct {
	opts    AuthoritativeOptions
	suffix  string
	timeout time.Duration

	mu             sync.RWMutex
	records        map[string]netip.Addr
	allowedSources []netip.Prefix

	udpConn *net.UDPConn
	tcpLn   net.Listener

	udpJobs    chan authUDPJob
	udpReqPool sync.Pool
	stopCh     chan struct{}

	hits      atomic.Uint64
	forwarded atomic.Uint64
	nxdomain  atomic.Uint64
	rejected  atomic.Uint64
	errCount  atomic.Uint64

	closeOnce sync.Once
	wg        sync.WaitGroup
}

// normalizeSuffix lowercases the zone name, strips trailing dots and falls
// back to "woobeat" when empty.
func normalizeSuffix(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.TrimRight(s, ".")
	if s == "" {
		return "woobeat"
	}
	return s
}

// normalizeRecords lowercases keys and registers each record under both its
// short name and its FQDN form within suffix.
func normalizeRecords(suffix string, in map[string]netip.Addr) map[string]netip.Addr {
	out := make(map[string]netip.Addr, len(in)*2)
	for k, addr := range in {
		name := strings.ToLower(strings.TrimSpace(k))
		name = strings.TrimRight(name, ".")
		if name == "" {
			continue
		}
		out[name] = addr
		if name == suffix {
			continue
		}
		if strings.HasSuffix(name, "."+suffix) {
			short := strings.TrimSuffix(name, "."+suffix)
			if short != "" {
				out[short] = addr
			}
		} else {
			out[name+"."+suffix] = addr
		}
	}
	return out
}

// zoneShortName reports whether qname lies in the suffix zone and returns the
// short name relative to it (empty for the zone apex).
func zoneShortName(qname, suffix string) (string, bool) {
	if qname == suffix {
		return "", true
	}
	if strings.HasSuffix(qname, "."+suffix) {
		return strings.TrimSuffix(qname, "."+suffix), true
	}
	return "", false
}

// listenAuthoritativePair binds TCP and UDP listeners on the same port. When
// addr requests an ephemeral port (port 0), TCP is bound first and its chosen
// port is reused for UDP; if UDP cannot bind that port, the pair is retried
// with a fresh TCP port. This keeps both listeners on one port and avoids
// failing on transient cross-protocol port collisions.
func listenAuthoritativePair(addr string) (net.Listener, *net.UDPConn, error) {
	_, port, splitErr := net.SplitHostPort(addr)
	attempts := 1
	if splitErr == nil && port == "0" {
		attempts = 16
	}
	var lastErr error
	for i := 0; i < attempts; i++ {
		tcpLn, err := net.Listen("tcp", addr)
		if err != nil {
			return nil, nil, fmt.Errorf("dns authoritative listen tcp %s: %w", addr, err)
		}
		tcpAddr := tcpLn.Addr().String()
		udpPC, err := net.ListenPacket("udp", tcpAddr)
		if err == nil {
			udpConn, ok := udpPC.(*net.UDPConn)
			if !ok {
				_ = udpPC.Close()
				_ = tcpLn.Close()
				return nil, nil, fmt.Errorf("dns authoritative listen udp %s: unsupported connection type %T", tcpAddr, udpPC)
			}
			return tcpLn, udpConn, nil
		}
		_ = tcpLn.Close()
		lastErr = fmt.Errorf("dns authoritative listen udp %s: %w", tcpAddr, err)
	}
	return nil, nil, lastErr
}

// NewAuthoritativeServer binds TCP and UDP listeners on the same port of opts.Listen and starts serving.
func NewAuthoritativeServer(opts AuthoritativeOptions) (*AuthoritativeServer, error) {
	if strings.TrimSpace(opts.Listen) == "" {
		return nil, errors.New("dns: authoritative server: empty listen address")
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	suffix := normalizeSuffix(opts.Suffix)
	tcpLn, udpConn, err := listenAuthoritativePair(opts.Listen)
	if err != nil {
		return nil, err
	}
	var allowed []netip.Prefix
	if len(opts.AllowedSources) > 0 {
		allowed = append([]netip.Prefix(nil), opts.AllowedSources...)
	}
	s := &AuthoritativeServer{
		opts:           opts,
		suffix:         suffix,
		records:        normalizeRecords(suffix, opts.Records),
		allowedSources: allowed,
		timeout:        timeout,
		udpConn:        udpConn,
		tcpLn:          tcpLn,
		udpJobs:        make(chan authUDPJob, udpQueueSize),
		stopCh:         make(chan struct{}),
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

// Update replaces the entire authoritative record table and allowed-source
// set atomically. Both inputs are copied so callers may reuse or mutate them
// after Update returns.
func (s *AuthoritativeServer) Update(records map[string]netip.Addr, allowed []netip.Prefix) {
	norm := normalizeRecords(s.suffix, records)
	var sources []netip.Prefix
	if len(allowed) > 0 {
		sources = append([]netip.Prefix(nil), allowed...)
	}
	s.mu.Lock()
	s.records = norm
	s.allowedSources = sources
	s.mu.Unlock()
}

// ListenAddr returns the bound UDP/TCP listen address (host:port).
func (s *AuthoritativeServer) ListenAddr() string {
	return s.udpConn.LocalAddr().String()
}

// Stats returns a snapshot of the server's atomic counters.
func (s *AuthoritativeServer) Stats() AuthoritativeStats {
	return AuthoritativeStats{
		Hits:      s.hits.Load(),
		Forwarded: s.forwarded.Load(),
		NXDomain:  s.nxdomain.Load(),
		Rejected:  s.rejected.Load(),
		Errors:    s.errCount.Load(),
	}
}

// Close stops both listeners and waits for active handlers to finish.
func (s *AuthoritativeServer) Close() error {
	var err error
	s.closeOnce.Do(func() {
		close(s.stopCh)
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

type authUDPJob struct {
	buf  *[udpMaxPacket]byte
	n    int
	peer netip.AddrPort
	src  netip.Addr
}

func (s *AuthoritativeServer) serveUDP() {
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
		src := peer.Addr().Unmap()
		// Fast path: rejection, malformed query, local zone answer, or
		// upstream-less SERVFAIL complete inline with no goroutine. Only
		// queries that actually forward upstream enter the bounded pool.
		reply, handled := s.tryFastQuery(readBuf[:n], src, &scratch)
		if handled {
			if len(reply) > 0 {
				_, _ = s.udpConn.WriteToUDPAddrPort(reply, peer)
			}
			continue
		}
		buf := s.udpReqPool.Get().(*[udpMaxPacket]byte)
		cn := copy(buf[:], readBuf[:n])
		job := authUDPJob{buf: buf, n: cn, peer: peer, src: src}
		select {
		case s.udpJobs <- job:
		case <-s.stopCh:
			s.udpReqPool.Put(buf)
		}
	}
}

func (s *AuthoritativeServer) tryFastQuery(req []byte, src netip.Addr, sc *queryScratch) ([]byte, bool) {
	s.mu.RLock()
	allowed := s.allowedSources
	records := s.records
	s.mu.RUnlock()
	if len(allowed) > 0 && !sourceAllowed(src, allowed) {
		s.rejected.Add(1)
		return nil, true
	}
	qname, _, _, err := ParseQuery(req)
	if err != nil {
		s.errCount.Add(1)
		return sc.setReply(s.servFailInto(req, sc.replyBuf())), true
	}
	if _, ok := zoneShortName(qname, s.suffix); ok {
		return sc.setReply(s.answerLocalZone(req, qname, records, sc.replyBuf())), true
	}
	if len(s.opts.Upstreams) == 0 {
		s.errCount.Add(1)
		return sc.setReply(s.servFailInto(req, sc.replyBuf())), true
	}
	return nil, false
}

func (s *AuthoritativeServer) udpWorker() {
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
			reply := s.handleQueryBuf(req, job.src, &scratch)
			s.udpReqPool.Put(job.buf)
			if len(reply) > 0 {
				_, _ = s.udpConn.WriteToUDPAddrPort(reply, job.peer)
			}
		}
	}
}

func (s *AuthoritativeServer) serveTCP() {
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
			src, _ := netAddrIP(c.RemoteAddr())
			reply := s.handleQuery(req, src)
			if len(reply) == 0 || len(reply) > 65535 {
				return
			}
			binary.BigEndian.PutUint16(lenBuf[:], uint16(len(reply))) //nolint:gosec // G115: len(reply) checked <= 65535 above
			_, _ = c.Write(lenBuf[:])
			_, _ = c.Write(reply)
		}(conn)
	}
}

func netAddrIP(a net.Addr) (netip.Addr, bool) {
	switch v := a.(type) {
	case *net.UDPAddr:
		ip, ok := netip.AddrFromSlice(v.IP)
		return ip.Unmap(), ok
	case *net.TCPAddr:
		ip, ok := netip.AddrFromSlice(v.IP)
		return ip.Unmap(), ok
	}
	ap, err := netip.ParseAddrPort(a.String())
	if err != nil {
		return netip.Addr{}, false
	}
	return ap.Addr().Unmap(), true
}

func sourceAllowed(src netip.Addr, prefixes []netip.Prefix) bool {
	if !src.IsValid() {
		return false
	}
	src = src.Unmap()
	for _, p := range prefixes {
		if p.Contains(src) {
			return true
		}
	}
	return false
}

func (s *AuthoritativeServer) servFailInto(req, dst []byte) []byte {
	sf, _ := buildServFailInto(req, dst)
	return sf
}

func (s *AuthoritativeServer) answerLocalZone(req []byte, qname string, records map[string]netip.Addr, dst []byte) []byte {
	short, _ := zoneShortName(qname, s.suffix)
	addr, found := records[qname]
	if !found && short != "" {
		addr, found = records[short]
	}
	if !found {
		s.nxdomain.Add(1)
		reply, err := buildNXDomainInto(req, dst)
		if err != nil {
			s.errCount.Add(1)
			return s.servFailInto(req, dst)
		}
		return reply
	}
	s.hits.Add(1)
	// BuildAnswer returns an empty NOERROR when the record family does not
	// match the query QTYPE (NODATA).
	reply, err := buildAnswerInto(req, addr, 60, dst)
	if err != nil {
		s.errCount.Add(1)
		return s.servFailInto(req, dst)
	}
	return reply
}

func (s *AuthoritativeServer) handleQuery(req []byte, src netip.Addr) []byte {
	return s.handleQueryBuf(req, src, nil)
}

func (s *AuthoritativeServer) handleQueryBuf(req []byte, src netip.Addr, sc *queryScratch) []byte {
	s.mu.RLock()
	allowed := s.allowedSources
	records := s.records
	s.mu.RUnlock()
	if len(allowed) > 0 && !sourceAllowed(src, allowed) {
		s.rejected.Add(1)
		return nil
	}
	qname, _, _, err := ParseQuery(req)
	if err != nil {
		s.errCount.Add(1)
		return sc.setReply(s.servFailInto(req, sc.replyBuf()))
	}
	if _, ok := zoneShortName(qname, s.suffix); ok {
		return sc.setReply(s.answerLocalZone(req, qname, records, sc.replyBuf()))
	}
	if len(s.opts.Upstreams) == 0 {
		s.errCount.Add(1)
		return sc.setReply(s.servFailInto(req, sc.replyBuf()))
	}
	s.forwarded.Add(1)
	for _, up := range s.opts.Upstreams {
		reply, err := s.forwardUpstream(req, "udp", up.Addr(), sc)
		if err != nil {
			continue
		}
		if isTruncated(reply) {
			if tcpReply, err := s.forwardUpstream(req, "tcp", up.Addr(), sc); err == nil {
				reply = tcpReply
			}
		}
		return reply
	}
	s.errCount.Add(1)
	return sc.setReply(s.servFailInto(req, sc.replyBuf()))
}

func (s *AuthoritativeServer) forwardUpstream(req []byte, network, upstream string, sc *queryScratch) ([]byte, error) {
	dialer := net.Dialer{Timeout: s.timeout}
	ctx, cancel := context.WithTimeout(context.Background(), s.timeout)
	defer cancel()
	conn, err := dialer.DialContext(ctx, network, upstream)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(s.timeout))
	if network == "tcp" {
		var lenBuf [2]byte
		binary.BigEndian.PutUint16(lenBuf[:], uint16(len(req))) //nolint:gosec // G115: len(req) came from a 2-byte TCP length prefix (<= 65535)
		if _, err := conn.Write(lenBuf[:]); err != nil {
			return nil, err
		}
		if _, err := conn.Write(req); err != nil {
			return nil, err
		}
		if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
			return nil, err
		}
		n := int(binary.BigEndian.Uint16(lenBuf[:]))
		if n <= 0 || n > 65535 {
			return nil, fmt.Errorf("invalid tcp dns reply length %d", n)
		}
		resp := make([]byte, n)
		if _, err := io.ReadFull(conn, resp); err != nil {
			return nil, err
		}
		return resp, nil
	}
	if _, err := conn.Write(req); err != nil {
		return nil, err
	}
	buf := sc.upstreamReadBuf()
	n, err := conn.Read(buf)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}

// AuthoritativeRecords derives short-name records from server peers:
// peer name -> first allowed-IP address.
func AuthoritativeRecords(conf *config.Config) map[string]netip.Addr {
	if conf == nil {
		return map[string]netip.Addr{}
	}
	return AuthoritativeRecordsFromPeers(conf.Peers)
}

// AuthoritativeRecordsFromPeers derives short-name records from peers:
// peer name -> first allowed-IP address.
func AuthoritativeRecordsFromPeers(peers []config.Peer) map[string]netip.Addr {
	out := map[string]netip.Addr{}
	for _, p := range peers {
		name := strings.ToLower(strings.TrimSpace(p.Name))
		prefixes := p.AllowedIPs.Prefixes()
		if name == "" || len(prefixes) == 0 {
			continue
		}
		out[name] = prefixes[0].Addr().Unmap()
	}
	return out
}

// normalizePeerPrefix converts IPv4-in-IPv6 prefixes to plain IPv4 prefixes,
// mirroring the server-side normalization used for nftables and DNS sources.
func normalizePeerPrefix(p netip.Prefix) netip.Prefix {
	addr := p.Addr()
	if addr.Is4In6() && p.Bits() >= 96 {
		return netip.PrefixFrom(addr.Unmap(), p.Bits()-96)
	}
	return p
}

// SourcesFromPeers returns the masked allowed-source prefixes for all peers,
// suitable for AuthoritativeOptions.AllowedSources and Update.
func SourcesFromPeers(peers []config.Peer) []netip.Prefix {
	var out []netip.Prefix
	for _, p := range peers {
		for _, prefix := range p.AllowedIPs.Prefixes() {
			out = append(out, normalizePeerPrefix(prefix).Masked())
		}
	}
	return out
}
