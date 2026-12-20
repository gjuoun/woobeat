package dns

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"woobeat/internal/config"
)

const (
	testClientPriv = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk="
	testClientPeer = "HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw="
)

func testSelfSignedCert(t testing.TB) (tls.Certificate, *x509.Certificate) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "woobeat test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:              []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse cert: %v", err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: cert}, cert
}

func installTestRoot(t testing.TB, cert *x509.Certificate) {
	t.Helper()
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	old := dotTLSConfig
	dotTLSConfig = func(host string) *tls.Config {
		return &tls.Config{RootCAs: pool, ServerName: host, MinVersion: tls.VersionTLS12}
	}
	t.Cleanup(func() { dotTLSConfig = old })
}

func testReplyForQuery(req []byte, ip netip.Addr) []byte {
	msg, err := newResponse(req, dnsmessage.RCodeSuccess)
	if err != nil || len(msg.Questions) == 0 {
		return nil
	}
	q := msg.Questions[0]
	if q.Type == dnsmessage.TypeA && ip.Is4() {
		msg.Answers = []dnsmessage.Resource{{
			Header: dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60},
			Body:   &dnsmessage.AResource{A: ip.As4()},
		}}
	}
	b, err := msg.Pack()
	if err != nil {
		return nil
	}
	return b
}

func TestParseYAMLEncryptedUpstreamsAndLocalRecords(t *testing.T) {
	src := "interface:\n" +
		"  addresses: [10.191.0.2/24]\n" +
		"  private-key: " + testClientPriv + "\n" +
		"dns:\n" +
		"  listen: 127.0.0.1:5353\n" +
		"  tunnel-upstream: [tls://1.1.1.1:853]\n" +
		"  direct-upstream: [https://dns.example/dns-query, https://1.1.1.1:443/custom]\n" +
		"  local-suffix: Woobeat\n" +
		"  local-records:\n" +
		"    alice: 10.191.0.5\n" +
		"    bob.corp: 10.191.0.6\n" +
		"peers:\n" +
		"  - public-key: " + testClientPeer + "\n" +
		"    allowed-ips: [10.191.0.0/24]\n" +
		"rules:\n" +
		"  - match:\n" +
		"      domain: [api.tunnel.example]\n" +
		"    action: tunnel\n" +
		"  - match:\n" +
		"      domain: [direct.example]\n" +
		"    action: direct\n"
	cfg, err := config.ParseYAML(strings.NewReader(src))
	if err != nil {
		t.Fatalf("ParseYAML: %v", err)
	}
	if len(cfg.DNS.TunnelUpstream) != 1 {
		t.Fatalf("TunnelUpstream = %v", cfg.DNS.TunnelUpstream)
	}
	tun := cfg.DNS.TunnelUpstream[0]
	if tun.Scheme != config.SchemeTLS || tun.Host != "1.1.1.1" || tun.Port != 853 || tun.Addr() != "1.1.1.1:853" {
		t.Errorf("tunnel upstream = %+v, want tls 1.1.1.1:853", tun)
	}
	if len(cfg.DNS.DirectUpstream) != 2 {
		t.Fatalf("DirectUpstream = %v", cfg.DNS.DirectUpstream)
	}
	doh := cfg.DNS.DirectUpstream[0]
	if doh.Scheme != config.SchemeHTTPS || doh.Host != "dns.example" || doh.Port != 443 || doh.URLPath != "/dns-query" || doh.Addr() != "dns.example:443" {
		t.Errorf("doh upstream = %+v, want https dns.example:443 /dns-query", doh)
	}
	if got := cfg.DNS.DirectUpstream[1]; got.Scheme != config.SchemeHTTPS || got.Port != 443 || got.URLPath != "/custom" {
		t.Errorf("doh custom upstream = %+v", got)
	}
	if cfg.DNS.LocalSuffix != "Woobeat" {
		t.Errorf("LocalSuffix = %q, want Woobeat", cfg.DNS.LocalSuffix)
	}
	if got := cfg.DNS.LocalRecords["alice"]; got != netip.MustParseAddr("10.191.0.5") {
		t.Errorf("LocalRecords[alice] = %v", got)
	}
	if got := cfg.DNS.LocalRecords["bob.corp"]; got != netip.MustParseAddr("10.191.0.6") {
		t.Errorf("LocalRecords[bob.corp] = %v", got)
	}
}

func TestParseYAMLLocalRecordsRejectsBadIP(t *testing.T) {
	src := "interface:\n" +
		"  addresses: [10.191.0.2/24]\n" +
		"  private-key: " + testClientPriv + "\n" +
		"dns:\n" +
		"  listen: 127.0.0.1:5353\n" +
		"  direct-upstream: [192.168.99.2:53]\n" +
		"  local-suffix: woobeat\n" +
		"  local-records:\n" +
		"    alice: not-an-ip\n" +
		"peers:\n" +
		"  - public-key: " + testClientPeer + "\n" +
		"    allowed-ips: [10.191.0.0/24]\n"
	_, err := config.ParseYAML(strings.NewReader(src))
	if err == nil || !strings.Contains(err.Error(), "dns.local-records.alice") {
		t.Fatalf("err = %v, want dns.local-records.alice field error", err)
	}
	if !errors.Is(err, config.ErrInvalidDNS) {
		t.Errorf("err = %v, want errors.Is ErrInvalidDNS", err)
	}
}

func TestParseEndpointBadScheme(t *testing.T) {
	for _, bad := range []string{"quic://1.1.1.1:853", "udp://1.1.1.1:53", "tls://1.1.1.1", "https:///dns-query"} {
		if _, err := config.ParseEndpoint(bad); !errors.Is(err, config.ErrInvalidEndpoint) {
			t.Errorf("ParseEndpoint(%q) err = %v, want wrap ErrInvalidEndpoint", bad, err)
		}
	}
}

func TestTransportPlainUDPRegression(t *testing.T) {
	up := startFakeUpstream(t, map[string]netip.Addr{
		"plain.example": netip.MustParseAddr("192.0.2.55"),
	}, 60)
	ep, err := config.ParseEndpoint(up.Addr())
	if err != nil {
		t.Fatalf("ParseEndpoint: %v", err)
	}
	req := buildTestQuery(t, 0x5151, "plain.example.", dnsmessage.TypeA)
	srv := &Server{timeout: 2 * time.Second}
	reply, err := srv.forward(req, "udp", ep, 0)
	if err != nil {
		t.Fatalf("forward plain udp: %v", err)
	}
	ips, _, err := ExtractAnswerIPs(reply)
	if err != nil || len(ips) != 1 || ips[0].String() != "192.0.2.55" {
		t.Fatalf("plain reply = (%v, %v), want 192.0.2.55", ips, err)
	}
}

func TestTransportDoTWithSelfSignedStub(t *testing.T) {
	cert, parsed := testSelfSignedCert(t)
	installTestRoot(t, parsed)
	ln, err := tls.Listen("tcp4", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{dotALPN},
	})
	if err != nil {
		t.Fatalf("tls listen: %v", err)
	}
	defer ln.Close()
	var (
		mu       sync.Mutex
		gotALPN  string
		gotQuery string
	)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				tc, ok := c.(*tls.Conn)
				if !ok {
					return
				}
				if err := tc.Handshake(); err != nil {
					return
				}
				var lb [2]byte
				if _, err := io.ReadFull(tc, lb[:]); err != nil {
					return
				}
				n := int(binary.BigEndian.Uint16(lb[:]))
				req := make([]byte, n)
				if _, err := io.ReadFull(tc, req); err != nil {
					return
				}
				qname, _, _, err := ParseQuery(req)
				if err != nil {
					return
				}
				mu.Lock()
				gotALPN = tc.ConnectionState().NegotiatedProtocol
				gotQuery = qname
				mu.Unlock()
				reply := testReplyForQuery(req, netip.MustParseAddr("10.191.0.77"))
				if len(reply) == 0 {
					return
				}
				binary.BigEndian.PutUint16(lb[:], uint16(len(reply)))
				_, _ = tc.Write(lb[:])
				_, _ = tc.Write(reply)
			}(conn)
		}
	}()

	ep, err := config.ParseEndpoint("tls://" + ln.Addr().String())
	if err != nil {
		t.Fatalf("ParseEndpoint: %v", err)
	}
	req := buildTestQuery(t, 0x5252, "dot.example.", dnsmessage.TypeA)
	srv := &Server{timeout: 2 * time.Second}
	reply, err := srv.forward(req, "udp", ep, 0)
	if err != nil {
		t.Fatalf("forward DoT: %v", err)
	}
	ips, _, err := ExtractAnswerIPs(reply)
	if err != nil || len(ips) != 1 || ips[0].String() != "10.191.0.77" {
		t.Fatalf("DoT reply = (%v, %v), want 10.191.0.77", ips, err)
	}
	mu.Lock()
	defer mu.Unlock()
	if gotALPN != dotALPN {
		t.Errorf("negotiated ALPN = %q, want %q", gotALPN, dotALPN)
	}
	if gotQuery != "dot.example" {
		t.Errorf("DoT query = %q, want dot.example", gotQuery)
	}
}

func TestTransportDoHWithSelfSignedStub(t *testing.T) {
	cert, parsed := testSelfSignedCert(t)
	installTestRoot(t, parsed)
	var (
		mu        sync.Mutex
		gotMethod string
		gotCT     string
		gotPath   string
		gotQuery  string
	)
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "read", http.StatusBadRequest)
			return
		}
		qname, _, _, err := ParseQuery(body)
		if err != nil {
			http.Error(w, "bad dns", http.StatusBadRequest)
			return
		}
		mu.Lock()
		gotMethod = r.Method
		gotCT = r.Header.Get("Content-Type")
		gotPath = r.URL.Path
		gotQuery = qname
		mu.Unlock()
		reply := testReplyForQuery(body, netip.MustParseAddr("10.191.0.88"))
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(reply)
	}))
	ts.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	ts.StartTLS()
	defer ts.Close()

	addr := ts.Listener.Addr().String()
	ep, err := config.ParseEndpoint("https://" + addr + "/dns-query")
	if err != nil {
		t.Fatalf("ParseEndpoint: %v", err)
	}
	req := buildTestQuery(t, 0x5353, "doh.example.", dnsmessage.TypeA)
	srv := &Server{timeout: 2 * time.Second}
	reply, err := srv.forward(req, "udp", ep, 0)
	if err != nil {
		t.Fatalf("forward DoH: %v", err)
	}
	ips, _, err := ExtractAnswerIPs(reply)
	if err != nil || len(ips) != 1 || ips[0].String() != "10.191.0.88" {
		t.Fatalf("DoH reply = (%v, %v), want 10.191.0.88", ips, err)
	}
	mu.Lock()
	defer mu.Unlock()
	if gotMethod != http.MethodPost || gotCT != "application/dns-message" || gotPath != "/dns-query" || gotQuery != "doh.example" {
		t.Errorf("DoH request = (%s, %q, %q, %q), want POST application/dns-message /dns-query doh.example", gotMethod, gotCT, gotPath, gotQuery)
	}
}

func TestTransportPlainUDPReusesSocket(t *testing.T) {
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp stub: %v", err)
	}
	defer pc.Close()
	var (
		mu      sync.Mutex
		remotes = make(map[string]struct{})
	)
	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			mu.Lock()
			remotes[addr.String()] = struct{}{}
			mu.Unlock()
			reply := testReplyForQuery(buf[:n], netip.MustParseAddr("10.191.0.77"))
			if len(reply) > 0 {
				_, _ = pc.WriteTo(reply, addr)
			}
		}
	}()
	ep, err := config.ParseEndpoint(pc.LocalAddr().String())
	if err != nil {
		t.Fatalf("ParseEndpoint: %v", err)
	}
	srv := &Server{timeout: 2 * time.Second}
	defer srv.plainPool.closeAll()
	for i := 0; i < 3; i++ {
		req := buildTestQuery(t, uint16(0x8100+i), "plain.example.", dnsmessage.TypeA)
		reply, err := srv.forward(req, "udp", ep, 0)
		if err != nil || len(reply) == 0 {
			t.Fatalf("forward %d: reply=%d err=%v", i, len(reply), err)
		}
	}
	mu.Lock()
	unique := len(remotes)
	mu.Unlock()
	if unique != 1 {
		t.Errorf("upstream source addresses = %d, want 1 (pooled UDP socket reused)", unique)
	}
}

func TestTransportPlainTCPReusesConnection(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp stub: %v", err)
	}
	defer ln.Close()
	var accepts atomic.Int64
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			accepts.Add(1)
			go func(c net.Conn) {
				defer c.Close()
				var lb [2]byte
				for {
					if _, err := io.ReadFull(c, lb[:]); err != nil {
						return
					}
					n := int(binary.BigEndian.Uint16(lb[:]))
					req := make([]byte, n)
					if _, err := io.ReadFull(c, req); err != nil {
						return
					}
					reply := testReplyForQuery(req, netip.MustParseAddr("10.191.0.77"))
					if len(reply) == 0 {
						return
					}
					binary.BigEndian.PutUint16(lb[:], uint16(len(reply)))
					if _, err := c.Write(lb[:]); err != nil {
						return
					}
					if _, err := c.Write(reply); err != nil {
						return
					}
				}
			}(conn)
		}
	}()
	ep, err := config.ParseEndpoint(ln.Addr().String())
	if err != nil {
		t.Fatalf("ParseEndpoint: %v", err)
	}
	srv := &Server{timeout: 2 * time.Second}
	defer srv.plainPool.closeAll()
	for i := 0; i < 3; i++ {
		req := buildTestQuery(t, uint16(0x8200+i), "plain.example.", dnsmessage.TypeA)
		reply, err := srv.forward(req, "tcp", ep, 0)
		if err != nil || len(reply) == 0 {
			t.Fatalf("forward %d: reply=%d err=%v", i, len(reply), err)
		}
	}
	if got := accepts.Load(); got != 1 {
		t.Errorf("TCP accepts = %d, want 1 (pooled TCP connection reused)", got)
	}
}

func TestTransportDoHReusesTransport(t *testing.T) {
	cert, parsed := testSelfSignedCert(t)
	installTestRoot(t, parsed)
	var newConns atomic.Int64
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "read", http.StatusBadRequest)
			return
		}
		reply := testReplyForQuery(body, netip.MustParseAddr("10.191.0.88"))
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(reply)
	}))
	ts.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			newConns.Add(1)
		}
	}
	ts.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	ts.StartTLS()
	defer ts.Close()
	ep, err := config.ParseEndpoint("https://" + ts.Listener.Addr().String() + "/dns-query")
	if err != nil {
		t.Fatalf("ParseEndpoint: %v", err)
	}
	srv := &Server{timeout: 2 * time.Second}
	defer srv.closeDoHTransports()
	for i := 0; i < 3; i++ {
		req := buildTestQuery(t, uint16(0x8300+i), "doh.example.", dnsmessage.TypeA)
		reply, err := srv.forward(req, "udp", ep, 0)
		if err != nil || len(reply) == 0 {
			t.Fatalf("forward %d: reply=%d err=%v", i, len(reply), err)
		}
	}
	if got := newConns.Load(); got != 1 {
		t.Errorf("DoH connections = %d, want 1 (transport reused)", got)
	}
}

func TestTransportDoTReusesConnectionAndAlignsFrames(t *testing.T) {
	cert, parsed := testSelfSignedCert(t)
	installTestRoot(t, parsed)
	ln, err := tls.Listen("tcp4", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{dotALPN},
	})
	if err != nil {
		t.Fatalf("tls listen: %v", err)
	}
	defer ln.Close()
	var accepts atomic.Int64
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			accepts.Add(1)
			go func(c net.Conn) {
				defer c.Close()
				tc, ok := c.(*tls.Conn)
				if !ok {
					return
				}
				if err := tc.Handshake(); err != nil {
					return
				}
				var lb [2]byte
				for {
					if _, err := io.ReadFull(tc, lb[:]); err != nil {
						return
					}
					n := int(binary.BigEndian.Uint16(lb[:]))
					req := make([]byte, n)
					if _, err := io.ReadFull(tc, req); err != nil {
						return
					}
					reply := testReplyForQuery(req, netip.MustParseAddr("10.191.0.77"))
					if len(reply) == 0 {
						return
					}
					binary.BigEndian.PutUint16(lb[:], uint16(len(reply)))
					if _, err := tc.Write(lb[:]); err != nil {
						return
					}
					if _, err := tc.Write(reply); err != nil {
						return
					}
				}
			}(conn)
		}
	}()

	ep, err := config.ParseEndpoint("tls://" + ln.Addr().String())
	if err != nil {
		t.Fatalf("ParseEndpoint: %v", err)
	}
	srv := &Server{timeout: 2 * time.Second}
	defer srv.closeDotConns()

	const (
		workers = 8
		per     = 10
	)
	errCh := make(chan error, workers)
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < per; i++ {
				id := uint16(0x6000 + w*per + i)
				req := buildTestQuery(t, id, "dot.example.", dnsmessage.TypeA)
				reply, err := srv.forward(req, "udp", ep, 0)
				if err != nil {
					errCh <- err
					return
				}
				var p dnsmessage.Parser
				hdr, err := p.Start(reply)
				if err != nil {
					errCh <- err
					return
				}
				if hdr.ID != id {
					errCh <- errors.New("DoT response ID does not match request (frame misaligned)")
					return
				}
				ips, _, err := ExtractAnswerIPs(reply)
				if err != nil || len(ips) != 1 || ips[0].String() != "10.191.0.77" {
					errCh <- errors.New("unexpected DoT answer")
					return
				}
			}
		}(w)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Error(err)
	}
	if got := accepts.Load(); got < 1 || got > maxDoTConnsPerUpstream {
		t.Errorf("TLS accepts = %d, want 1..%d (pooled resident connections reused)", got, maxDoTConnsPerUpstream)
	}
}

func TestTransportDoTRedialsClosedConnection(t *testing.T) {
	cert, parsed := testSelfSignedCert(t)
	installTestRoot(t, parsed)
	ln, err := tls.Listen("tcp4", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{dotALPN},
	})
	if err != nil {
		t.Fatalf("tls listen: %v", err)
	}
	defer ln.Close()
	var accepts atomic.Int64
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			accepts.Add(1)
			go func(c net.Conn) {
				defer c.Close()
				tc, ok := c.(*tls.Conn)
				if !ok {
					return
				}
				if err := tc.Handshake(); err != nil {
					return
				}
				var lb [2]byte
				if _, err := io.ReadFull(tc, lb[:]); err != nil {
					return
				}
				n := int(binary.BigEndian.Uint16(lb[:]))
				req := make([]byte, n)
				if _, err := io.ReadFull(tc, req); err != nil {
					return
				}
				reply := testReplyForQuery(req, netip.MustParseAddr("10.191.0.77"))
				if len(reply) == 0 {
					return
				}
				binary.BigEndian.PutUint16(lb[:], uint16(len(reply)))
				_, _ = tc.Write(lb[:])
				_, _ = tc.Write(reply)
				// Return immediately: the peer closes this connection after one reply.
			}(conn)
		}
	}()

	ep, err := config.ParseEndpoint("tls://" + ln.Addr().String())
	if err != nil {
		t.Fatalf("ParseEndpoint: %v", err)
	}
	srv := &Server{timeout: 2 * time.Second}
	defer srv.closeDotConns()
	for i := 0; i < 3; i++ {
		id := uint16(0x7000 + i)
		req := buildTestQuery(t, id, "dot.example.", dnsmessage.TypeA)
		reply, err := srv.forward(req, "udp", ep, 0)
		if err != nil {
			t.Fatalf("forward %d: %v", i, err)
		}
		var p dnsmessage.Parser
		hdr, err := p.Start(reply)
		if err != nil {
			t.Fatalf("parse reply %d: %v", i, err)
		}
		if hdr.ID != id {
			t.Errorf("reply %d ID = 0x%x, want 0x%x", i, hdr.ID, id)
		}
	}
	if got := accepts.Load(); got != 3 {
		t.Errorf("TLS accepts = %d, want 3 (redial after peer close)", got)
	}
}
