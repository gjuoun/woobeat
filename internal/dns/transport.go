package dns

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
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

func (s *Server) forwardPlain(req []byte, network string, upstream config.Endpoint, mark int, sc *queryScratch) ([]byte, error) {
	dialer := net.Dialer{
		Timeout: s.timeout,
		Control: dialerControl(mark),
	}
	ctx, cancel := context.WithTimeout(context.Background(), s.timeout)
	defer cancel()
	conn, err := dialer.DialContext(ctx, network, upstream.Addr())
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(s.timeout))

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

// dotUpstreamConn is one resident DoT connection for a single upstream,
// serialized by mu. DNS-over-TCP exchanges are strictly length-prefixed
// request/response, so one in-flight query at a time keeps frames aligned.
type dotUpstreamConn struct {
	mu   sync.Mutex
	conn *tls.Conn
}

func (c *dotUpstreamConn) closeLocked() {
	if c.conn != nil {
		_ = c.conn.Close()
		c.conn = nil
	}
}

func dotConnKey(upstream config.Endpoint, mark int) string {
	return fmt.Sprintf("%s|%s|%d", upstream.Addr(), upstream.Host, mark)
}

func (s *Server) dotConnFor(upstream config.Endpoint, mark int) *dotUpstreamConn {
	key := dotConnKey(upstream, mark)
	s.dotMu.Lock()
	defer s.dotMu.Unlock()
	if s.dotConns == nil {
		s.dotConns = make(map[string]*dotUpstreamConn)
	}
	pc := s.dotConns[key]
	if pc == nil {
		pc = &dotUpstreamConn{}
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
		pc.mu.Lock()
		pc.closeLocked()
		pc.mu.Unlock()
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
	pc := s.dotConnFor(upstream, mark)
	pc.mu.Lock()
	defer pc.mu.Unlock()

	// Reuse the upstream's single resident TLS connection. One mutex per
	// upstream serializes framed exchanges; if the peer closed the idle
	// connection we drop it and redial once, keeping exact frame alignment.
	if pc.conn != nil {
		_ = pc.conn.SetDeadline(time.Now().Add(s.timeout))
		reply, err := exchangeTCPDNS(pc.conn, req)
		if err == nil {
			return reply, nil
		}
		pc.closeLocked()
	}
	conn, err := s.dialDoT(upstream, mark)
	if err != nil {
		return nil, err
	}
	_ = conn.SetDeadline(time.Now().Add(s.timeout))
	reply, err := exchangeTCPDNS(conn, req)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	pc.conn = conn
	return reply, nil
}

func (s *Server) forwardDoH(req []byte, upstream config.Endpoint, mark int) ([]byte, error) {
	path := upstream.URLPath
	if path == "" {
		path = config.DefaultDoHPath
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	endpoint := (&url.URL{Scheme: "https", Host: upstream.Addr(), Path: path}).String()
	ctx, cancel := context.WithTimeout(context.Background(), s.timeout)
	defer cancel()
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(req))
	if err != nil {
		return nil, err
	}
	httpReq.Header.Set("Content-Type", "application/dns-message")
	httpReq.Header.Set("Accept", "application/dns-message")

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
		DisableKeepAlives:   true,
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: s.timeout}
	resp, err := client.Do(httpReq)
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
