package dns

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"woobeat/internal/config"
)

const dotALPN = "dns-identification"

const (
	// maxIdlePlainConns bounds idle pooled plain UDP/TCP sockets kept per
	// upstream+mark. Active concurrent queries may exceed this; surplus sockets
	// are closed on release.
	maxIdlePlainConns = 16
	// maxDoTConnsPerUpstream bounds resident TLS connections per DoT upstream.
	// Multiple connections let concurrent queries proceed in parallel while
	// each connection still carries one length-prefixed exchange at a time.
	maxDoTConnsPerUpstream = 4
)

// dotTLSConfig builds the TLS client config used by encrypted DNS upstreams.
// It is a package variable so tests can inject a self-signed root; production
// verifies normally (IP-literal hosts validate against IP SANs).
var dotTLSConfig = func(host string) *tls.Config {
	return &tls.Config{
		ServerName: host,
		MinVersion: tls.VersionTLS12,
	}
}

func (s *Server) forward(req []byte, network string, upstream config.Endpoint, mark int) ([]byte, error) {
	return s.forwardInto(req, network, upstream, mark, nil)
}

func (s *Server) forwardInto(req []byte, network string, upstream config.Endpoint, mark int, sc *queryScratch) ([]byte, error) {
	switch upstream.Scheme {
	case "":
		return s.forwardPlain(req, network, upstream, mark, sc)
	case config.SchemeTLS:
		return s.forwardDoT(req, upstream, mark)
	case config.SchemeHTTPS:
		return s.forwardDoH(req, upstream, mark)
	default:
		return nil, fmt.Errorf("dns: unsupported upstream scheme %q", upstream.Scheme)
	}
}

type connPoolKey struct {
	network string
	addr    string
	mark    int
}

// plainConnPool reuses plain UDP/TCP upstream connections per network, address,
// and firewall mark. Each connection is checked out by one query at a time; a
// failed connection is discarded, never returned to the idle list.
type plainConnPool struct {
	mu   sync.Mutex
	idle map[connPoolKey][]net.Conn
}

func (p *plainConnPool) get(key connPoolKey) net.Conn {
	p.mu.Lock()
	defer p.mu.Unlock()
	list := p.idle[key]
	n := len(list)
	if n == 0 {
		return nil
	}
	c := list[n-1]
	list[n-1] = nil
	p.idle[key] = list[:n-1]
	return c
}

func (p *plainConnPool) put(key connPoolKey, c net.Conn) {
	p.mu.Lock()
	if p.idle == nil {
		p.idle = make(map[connPoolKey][]net.Conn)
	}
	list := p.idle[key]
	if len(list) >= maxIdlePlainConns {
		p.mu.Unlock()
		_ = c.Close()
		return
	}
	p.idle[key] = append(list, c)
	p.mu.Unlock()
}

func (p *plainConnPool) closeAll() {
	p.mu.Lock()
	idle := p.idle
	p.idle = nil
	p.mu.Unlock()
	for _, list := range idle {
		for _, c := range list {
			_ = c.Close()
		}
	}
}

func dialPlain(timeout time.Duration, network, addr string, mark int) (net.Conn, error) {
	dialer := net.Dialer{
		Timeout: timeout,
		Control: dialerControl(mark),
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	return dialer.DialContext(ctx, network, addr)
}

func exchangePlain(conn net.Conn, req []byte, network string, timeout time.Duration, sc *queryScratch) ([]byte, error) {
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if network == "tcp" {
		return exchangeTCPDNS(conn, req)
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

// forwardPlainPooled performs one plain upstream exchange, reusing an idle
// connection when available. Semantics match the old dial-per-query path: a
// fresh connection failure is returned immediately; a reused connection that
// was closed by the upstream while idle is redialed once (except on timeout,
// where retrying would double the caller's latency budget).
func forwardPlainPooled(pool *plainConnPool, timeout time.Duration, req []byte, network, addr string, mark int, sc *queryScratch) ([]byte, error) {
	key := connPoolKey{network: network, addr: addr, mark: mark}
	conn := pool.get(key)
	reused := conn != nil
	if conn == nil {
		var err error
		conn, err = dialPlain(timeout, network, addr, mark)
		if err != nil {
			return nil, err
		}
	}
	reply, err := exchangePlain(conn, req, network, timeout, sc)
	if err == nil {
		pool.put(key, conn)
		return reply, nil
	}
	_ = conn.Close()
	if !reused {
		return nil, err
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return nil, err
	}
	conn, err = dialPlain(timeout, network, addr, mark)
	if err != nil {
		return nil, err
	}
	reply, err = exchangePlain(conn, req, network, timeout, sc)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	pool.put(key, conn)
	return reply, nil
}

func (s *Server) forwardPlain(req []byte, network string, upstream config.Endpoint, mark int, sc *queryScratch) ([]byte, error) {
	return forwardPlainPooled(&s.plainPool, s.timeout, req, network, upstream.Addr(), mark, sc)
}

// upstreamKey identifies a DoT/DoH upstream cache entry. path is only used by
// DoH; DoT leaves it empty.
type upstreamKey struct {
	addr string
	host string
	path string
	mark int
}

// dotUpstreamPool keeps up to maxDoTConnsPerUpstream resident TLS connections
// for one DoT upstream. DNS-over-TCP frames are strictly length-prefixed, so
// each individual connection carries one in-flight exchange at a time (a
// checked-out connection is never shared); a small pool lets concurrent
// queries use separate connections instead of serializing behind one mutex.
type dotUpstreamPool struct {
	mu     sync.Mutex
	idle   []*tls.Conn
	total  int
	closed bool
	notify chan struct{}
}

func newDotUpstreamPool() *dotUpstreamPool {
	return &dotUpstreamPool{notify: make(chan struct{})}
}

func (p *dotUpstreamPool) signalLocked() {
	if p.notify != nil {
		close(p.notify)
	}
	p.notify = make(chan struct{})
}

func waitForPoolSignal(ch <-chan struct{}, deadline time.Time) error {
	wait := time.Until(deadline)
	if wait <= 0 {
		return context.DeadlineExceeded
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-ch:
		return nil
	case <-timer.C:
		return context.DeadlineExceeded
	}
}

// acquire returns an idle connection (reused=true) or reserves a slot for a
// fresh dial (reused=false, caller must dial and call abortSlot on failure).
func (p *dotUpstreamPool) acquire(deadline time.Time) (*tls.Conn, bool, error) {
	for {
		p.mu.Lock()
		if p.closed {
			p.mu.Unlock()
			return nil, false, net.ErrClosed
		}
		if n := len(p.idle); n > 0 {
			c := p.idle[n-1]
			p.idle[n-1] = nil
			p.idle = p.idle[:n-1]
			p.mu.Unlock()
			return c, true, nil
		}
		if p.total < maxDoTConnsPerUpstream {
			p.total++
			p.mu.Unlock()
			return nil, false, nil
		}
		ch := p.notify
		p.mu.Unlock()
		if err := waitForPoolSignal(ch, deadline); err != nil {
			return nil, false, err
		}
	}
}

// reserveNew reserves a slot for a forced fresh dial, evicting an idle
// connection when the pool is at capacity.
func (p *dotUpstreamPool) reserveNew(deadline time.Time) error {
	for {
		p.mu.Lock()
		if p.closed {
			p.mu.Unlock()
			return net.ErrClosed
		}
		if p.total < maxDoTConnsPerUpstream {
			p.total++
			p.mu.Unlock()
			return nil
		}
		if n := len(p.idle); n > 0 {
			c := p.idle[n-1]
			p.idle[n-1] = nil
			p.idle = p.idle[:n-1]
			p.mu.Unlock()
			_ = c.Close()
			return nil
		}
		ch := p.notify
		p.mu.Unlock()
		if err := waitForPoolSignal(ch, deadline); err != nil {
			return err
		}
	}
}

func (p *dotUpstreamPool) abortSlot() {
	p.mu.Lock()
	if p.total > 0 {
		p.total--
	}
	p.signalLocked()
	p.mu.Unlock()
}

func (p *dotUpstreamPool) release(c *tls.Conn, reusable bool) {
	p.mu.Lock()
	if reusable && !p.closed && len(p.idle) < maxDoTConnsPerUpstream {
		p.idle = append(p.idle, c)
		p.signalLocked()
		p.mu.Unlock()
		return
	}
	if p.total > 0 {
		p.total--
	}
	p.signalLocked()
	p.mu.Unlock()
	_ = c.Close()
}

func (p *dotUpstreamPool) closeAll() {
	p.mu.Lock()
	p.closed = true
	idle := p.idle
	p.idle = nil
	if p.total >= len(idle) {
		p.total -= len(idle)
	} else {
		p.total = 0
	}
	p.signalLocked()
	p.mu.Unlock()
	for _, c := range idle {
		_ = c.Close()
	}
}

func (s *Server) dotPoolFor(upstream config.Endpoint, mark int) *dotUpstreamPool {
	key := upstreamKey{addr: upstream.Addr(), host: upstream.Host, mark: mark}
	s.dotMu.Lock()
	defer s.dotMu.Unlock()
	if s.dotConns == nil {
		s.dotConns = make(map[upstreamKey]*dotUpstreamPool)
	}
	pc := s.dotConns[key]
	if pc == nil {
		pc = newDotUpstreamPool()
		s.dotConns[key] = pc
	}
	return pc
}

func (s *Server) closeDotConns() {
	s.dotMu.Lock()
	conns := s.dotConns
	s.dotConns = nil
	s.dotMu.Unlock()
	for _, pc := range conns {
		pc.closeAll()
	}
}

func (s *Server) dialDoT(upstream config.Endpoint, mark int) (*tls.Conn, error) {
	dialer := net.Dialer{
		Timeout: s.timeout,
		Control: dialerControl(mark),
	}
	ctx, cancel := context.WithTimeout(context.Background(), s.timeout)
	defer cancel()
	raw, err := dialer.DialContext(ctx, "tcp", upstream.Addr())
	if err != nil {
		return nil, err
	}
	cfg := dotTLSConfig(upstream.Host)
	if cfg == nil {
		cfg = &tls.Config{}
	}
	cfg = cfg.Clone()
	cfg.ServerName = upstream.Host
	cfg.NextProtos = []string{dotALPN}
	conn := tls.Client(raw, cfg)
	_ = raw.SetDeadline(time.Now().Add(s.timeout))
	if err := conn.HandshakeContext(ctx); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return conn, nil
}

func (s *Server) forwardDoT(req []byte, upstream config.Endpoint, mark int) ([]byte, error) {
	pool := s.dotPoolFor(upstream, mark)
	conn, reused, err := pool.acquire(time.Now().Add(s.timeout))
	if err != nil {
		return nil, err
	}
	if !reused {
		conn, err = s.dialDoT(upstream, mark)
		if err != nil {
			pool.abortSlot()
			return nil, err
		}
	}
	_ = conn.SetDeadline(time.Now().Add(s.timeout))
	reply, err := exchangeTCPDNS(conn, req)
	if err == nil {
		pool.release(conn, true)
		return reply, nil
	}
	pool.release(conn, false)
	if !reused {
		return nil, err
	}
	// The resident connection failed (for example the peer closed it while
	// idle). Force one fresh dial and retry once, matching the old redial.
	if err := pool.reserveNew(time.Now().Add(s.timeout)); err != nil {
		return nil, err
	}
	conn, err = s.dialDoT(upstream, mark)
	if err != nil {
		pool.abortSlot()
		return nil, err
	}
	_ = conn.SetDeadline(time.Now().Add(s.timeout))
	reply, err = exchangeTCPDNS(conn, req)
	if err != nil {
		pool.release(conn, false)
		return nil, err
	}
	pool.release(conn, true)
	return reply, nil
}

type dohUpstream struct {
	client   *http.Client
	tr       *http.Transport
	endpoint string
}

func (s *Server) dohFor(upstream config.Endpoint, mark int) *dohUpstream {
	path := upstream.URLPath
	if path == "" {
		path = config.DefaultDoHPath
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	key := upstreamKey{addr: upstream.Addr(), host: upstream.Host, path: path, mark: mark}
	s.dohMu.Lock()
	defer s.dohMu.Unlock()
	if s.dohTransports == nil {
		s.dohTransports = make(map[upstreamKey]*dohUpstream)
	}
	if u := s.dohTransports[key]; u != nil {
		return u
	}
	dialer := &net.Dialer{
		Timeout: s.timeout,
		Control: dialerControl(mark),
	}
	tlsCfg := dotTLSConfig(upstream.Host)
	if tlsCfg == nil {
		tlsCfg = &tls.Config{}
	}
	tlsCfg = tlsCfg.Clone()
	if tlsCfg.ServerName == "" {
		tlsCfg.ServerName = upstream.Host
	}
	tr := &http.Transport{
		DialContext:         dialer.DialContext,
		TLSClientConfig:     tlsCfg,
		TLSHandshakeTimeout: s.timeout,
		MaxIdleConns:        8,
		MaxIdleConnsPerHost: 8,
		IdleConnTimeout:     90 * time.Second,
	}
	endpoint := (&url.URL{Scheme: "https", Host: upstream.Addr(), Path: path}).String()
	u := &dohUpstream{
		client:   &http.Client{Transport: tr, Timeout: s.timeout},
		tr:       tr,
		endpoint: endpoint,
	}
	s.dohTransports[key] = u
	return u
}

func (s *Server) closeDoHTransports() {
	s.dohMu.Lock()
	transports := s.dohTransports
	s.dohTransports = nil
	s.dohMu.Unlock()
	for _, u := range transports {
		if u.tr != nil {
			u.tr.CloseIdleConnections()
		}
	}
}

func (s *Server) forwardDoH(req []byte, upstream config.Endpoint, mark int) ([]byte, error) {
	u := s.dohFor(upstream, mark)
	ctx, cancel := context.WithTimeout(context.Background(), s.timeout)
	defer cancel()
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, u.endpoint, bytes.NewReader(req))
	if err != nil {
		return nil, err
	}
	httpReq.Header.Set("Content-Type", "application/dns-message")
	httpReq.Header.Set("Accept", "application/dns-message")

	resp, err := u.client.Do(httpReq)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("doh upstream %s: unexpected status %s", upstream.Addr(), resp.Status)
	}
	ct := resp.Header.Get("Content-Type")
	mediaType, _, err := mime.ParseMediaType(ct)
	if err != nil || !strings.EqualFold(mediaType, "application/dns-message") {
		return nil, fmt.Errorf("doh upstream %s: invalid content-type %q", upstream.Addr(), ct)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 65536))
	if err != nil {
		return nil, err
	}
	if len(body) == 0 || len(body) > 65535 {
		return nil, fmt.Errorf("doh upstream %s: invalid dns reply length %d", upstream.Addr(), len(body))
	}
	return body, nil
}

func exchangeTCPDNS(conn net.Conn, req []byte) ([]byte, error) {
	if len(req) > 65535 {
		return nil, fmt.Errorf("dns request too large: %d", len(req))
	}
	var lenBuf [2]byte
	binary.BigEndian.PutUint16(lenBuf[:], uint16(len(req))) //nolint:gosec // G115: len(req) checked <= 65535 above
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
