package dns

import (
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"woobeat/internal/config"
	"woobeat/internal/rules"
)

type stubDNS struct {
	udp  net.PacketConn
	tcp  net.Listener
	recs map[string]netip.Addr
	tc   bool

	mu       sync.Mutex
	udpNames []string
	tcpNames []string
}

func startStubDNS(t *testing.T, records map[string]netip.Addr, truncateUDP bool) *stubDNS {
	t.Helper()
	udpConn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen stub udp: %v", err)
	}
	addr := udpConn.LocalAddr().String()
	tcpLn, err := net.Listen("tcp4", addr)
	if err != nil {
		_ = udpConn.Close()
		t.Fatalf("listen stub tcp %s: %v", addr, err)
	}
	s := &stubDNS{udp: udpConn, tcp: tcpLn, recs: records, tc: truncateUDP}
	go func() {
		buf := make([]byte, 4096)
		for {
			n, peer, err := udpConn.ReadFrom(buf)
			if err != nil {
				return
			}
			q := make([]byte, n)
			copy(q, buf[:n])
			qname, _, _, err := ParseQuery(q)
			if err != nil {
				continue
			}
			s.mu.Lock()
			s.udpNames = append(s.udpNames, qname)
			ip, ok := s.recs[qname]
			trunc := s.tc
			s.mu.Unlock()
			var ipPtr *netip.Addr
			if ok {
				ipPtr = &ip
			}
			reply := packStubReply(q, ipPtr, trunc)
			if len(reply) > 0 {
				_, _ = udpConn.WriteTo(reply, peer)
			}
		}
	}()
	go func() {
		for {
			conn, err := tcpLn.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(2 * time.Second))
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
				qname, _, _, err := ParseQuery(req)
				if err != nil {
					return
				}
				s.mu.Lock()
				s.tcpNames = append(s.tcpNames, qname)
				ip, ok := s.recs[qname]
				s.mu.Unlock()
				var ipPtr *netip.Addr
				if ok {
					ipPtr = &ip
				}
				reply := packStubReply(req, ipPtr, false)
				if len(reply) == 0 || len(reply) > 65535 {
					return
				}
				binary.BigEndian.PutUint16(lenBuf[:], uint16(len(reply)))
				_, _ = c.Write(lenBuf[:])
				_, _ = c.Write(reply)
			}(conn)
		}
	}()
	t.Cleanup(func() {
		_ = udpConn.Close()
		_ = tcpLn.Close()
	})
	return s
}

func packStubReply(query []byte, ip *netip.Addr, truncated bool) []byte {
	var p dnsmessage.Parser
	hdr, err := p.Start(query)
	if err != nil {
		return nil
	}
	q, err := p.Question()
	if err != nil {
		return nil
	}
	msg := dnsmessage.Message{
		Header: dnsmessage.Header{
			ID:                 hdr.ID,
			Response:           true,
			RecursionDesired:   hdr.RecursionDesired,
			RecursionAvailable: true,
			Truncated:          truncated,
		},
		Questions: []dnsmessage.Question{q},
	}
	if ip != nil && !truncated {
		a := ip.Unmap()
		switch {
		case q.Type == dnsmessage.TypeA && a.Is4():
			msg.Answers = append(msg.Answers, dnsmessage.Resource{
				Header: dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60},
				Body:   &dnsmessage.AResource{A: a.As4()},
			})
		case q.Type == dnsmessage.TypeAAAA && a.Is6():
			msg.Answers = append(msg.Answers, dnsmessage.Resource{
				Header: dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeAAAA, Class: dnsmessage.ClassINET, TTL: 60},
				Body:   &dnsmessage.AAAAResource{AAAA: a.As16()},
			})
		}
	}
	b, err := msg.Pack()
	if err != nil {
		return nil
	}
	return b
}

func (s *stubDNS) Addr() string { return s.udp.LocalAddr().String() }

func (s *stubDNS) UDPSnapshot() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]string, len(s.udpNames))
	copy(out, s.udpNames)
	return out
}

func (s *stubDNS) TCPSnapshot() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]string, len(s.tcpNames))
	copy(out, s.tcpNames)
	return out
}

func (s *stubDNS) Endpoint(t *testing.T) config.Endpoint {
	t.Helper()
	ep, err := config.ParseEndpoint(s.Addr())
	if err != nil {
		t.Fatalf("ParseEndpoint(%q): %v", s.Addr(), err)
	}
	return ep
}

func authQueryUDP(t *testing.T, addr, name string, qtype dnsmessage.Type, wait time.Duration) ([]netip.Addr, dnsmessage.RCode, error) {
	t.Helper()
	conn, err := net.DialTimeout("udp4", addr, 2*time.Second)
	if err != nil {
		return nil, 0, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(wait))
	q := buildTestQuery(t, 0x6161, name+".", qtype)
	if _, err := conn.Write(q); err != nil {
		return nil, 0, err
	}
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, 0, err
	}
	var p dnsmessage.Parser
	hdr, err := p.Start(buf[:n])
	if err != nil {
		return nil, 0, err
	}
	ips, _, err := ExtractAnswerIPs(buf[:n])
	return ips, hdr.RCode, err
}

func authQueryTCP(t *testing.T, addr, name string, qtype dnsmessage.Type, wait time.Duration) ([]netip.Addr, dnsmessage.RCode, error) {
	t.Helper()
	conn, err := net.DialTimeout("tcp4", addr, 2*time.Second)
	if err != nil {
		return nil, 0, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(wait))
	q := buildTestQuery(t, 0x6262, name+".", qtype)
	var lenBuf [2]byte
	binary.BigEndian.PutUint16(lenBuf[:], uint16(len(q)))
	if _, err := conn.Write(lenBuf[:]); err != nil {
		return nil, 0, err
	}
	if _, err := conn.Write(q); err != nil {
		return nil, 0, err
	}
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		return nil, 0, err
	}
	n := int(binary.BigEndian.Uint16(lenBuf[:]))
	if n <= 0 || n > 65535 {
		return nil, 0, nil
	}
	resp := make([]byte, n)
	if _, err := io.ReadFull(conn, resp); err != nil {
		return nil, 0, err
	}
	var p dnsmessage.Parser
	hdr, err := p.Start(resp)
	if err != nil {
		return nil, 0, err
	}
	ips, _, err := ExtractAnswerIPs(resp)
	return ips, hdr.RCode, err
}

// TestNewAuthoritativeServerEphemeralPortPair repeatedly binds ephemeral-port
// servers to check that TCP and UDP share one port and creation survives
// transient cross-protocol port collisions.
func TestNewAuthoritativeServerEphemeralPortPair(t *testing.T) {
	for i := 0; i < 16; i++ {
		srv, err := NewAuthoritativeServer(AuthoritativeOptions{
			Listen: "127.0.0.1:0",
			Suffix: "woobeat",
		})
		if err != nil {
			t.Fatalf("iteration %d: NewAuthoritativeServer: %v", i, err)
		}
		udpAddr := srv.udpConn.LocalAddr().String()
		tcpAddr := srv.tcpLn.Addr().String()
		if udpAddr != tcpAddr {
			_ = srv.Close()
			t.Fatalf("iteration %d: udp %s != tcp %s", i, udpAddr, tcpAddr)
		}
		if err := srv.Close(); err != nil {
			t.Fatalf("iteration %d: Close: %v", i, err)
		}
	}
}

func TestAuthoritativeHitAndNoData(t *testing.T) {
	stub := startStubDNS(t, map[string]netip.Addr{
		"external.example": netip.MustParseAddr("192.0.2.10"),
	}, false)
	srv, err := NewAuthoritativeServer(AuthoritativeOptions{
		Listen: "127.0.0.1:0",
		Suffix: "Woobeat.",
		Records: map[string]netip.Addr{
			"Alice":         netip.MustParseAddr("10.191.0.2"),
			"carol.woobeat": netip.MustParseAddr("10.191.0.3"),
		},
		Upstreams: []config.Endpoint{stub.Endpoint(t)},
		Timeout:   500 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewAuthoritativeServer: %v", err)
	}
	defer srv.Close()

	ips, rcode, err := authQueryUDP(t, srv.ListenAddr(), "alice.woobeat", dnsmessage.TypeA, 2*time.Second)
	if err != nil || rcode != dnsmessage.RCodeSuccess || len(ips) != 1 || ips[0].String() != "10.191.0.2" {
		t.Fatalf("alice.woobeat = (%v, %v, %v), want 10.191.0.2 NOERROR", ips, rcode, err)
	}
	ips, rcode, err = authQueryUDP(t, srv.ListenAddr(), "carol.woobeat", dnsmessage.TypeA, 2*time.Second)
	if err != nil || rcode != dnsmessage.RCodeSuccess || len(ips) != 1 || ips[0].String() != "10.191.0.3" {
		t.Fatalf("carol.woobeat = (%v, %v, %v), want 10.191.0.3 NOERROR", ips, rcode, err)
	}
	// Address family mismatch is an empty NOERROR (NODATA).
	ips, rcode, err = authQueryUDP(t, srv.ListenAddr(), "alice.woobeat", dnsmessage.TypeAAAA, 2*time.Second)
	if err != nil || rcode != dnsmessage.RCodeSuccess || len(ips) != 0 {
		t.Fatalf("alice.woobeat AAAA = (%v, %v, %v), want empty NOERROR", ips, rcode, err)
	}
	// TCP listener mirrors UDP answers.
	ips, rcode, err = authQueryTCP(t, srv.ListenAddr(), "alice.woobeat", dnsmessage.TypeA, 2*time.Second)
	if err != nil || rcode != dnsmessage.RCodeSuccess || len(ips) != 1 || ips[0].String() != "10.191.0.2" {
		t.Fatalf("alice.woobeat TCP = (%v, %v, %v), want 10.191.0.2 NOERROR", ips, rcode, err)
	}
	if got := stub.UDPSnapshot(); len(got) != 0 {
		t.Fatalf("authoritative hit leaked to upstream: %v", got)
	}
	st := srv.Stats()
	if st.Hits != 4 || st.NXDomain != 0 || st.Forwarded != 0 || st.Errors != 0 || st.Rejected != 0 {
		t.Errorf("Stats = %+v", st)
	}
}

func TestAuthoritativeNXDomainNoLeak(t *testing.T) {
	stub := startStubDNS(t, map[string]netip.Addr{
		"bob.woobeat": netip.MustParseAddr("192.0.2.99"),
	}, false)
	srv, err := NewAuthoritativeServer(AuthoritativeOptions{
		Listen:    "127.0.0.1:0",
		Suffix:    "woobeat",
		Records:   map[string]netip.Addr{"alice": netip.MustParseAddr("10.191.0.2")},
		Upstreams: []config.Endpoint{stub.Endpoint(t)},
		Timeout:   500 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewAuthoritativeServer: %v", err)
	}
	defer srv.Close()

	ips, rcode, err := authQueryUDP(t, srv.ListenAddr(), "bob.woobeat", dnsmessage.TypeA, 2*time.Second)
	if err != nil || rcode != dnsmessage.RCodeNameError || len(ips) != 0 {
		t.Fatalf("bob.woobeat = (%v, %v, %v), want NXDOMAIN", ips, rcode, err)
	}
	if got := stub.UDPSnapshot(); len(got) != 0 {
		t.Fatalf("NXDOMAIN leaked to upstream: %v", got)
	}
	if got := stub.TCPSnapshot(); len(got) != 0 {
		t.Fatalf("NXDOMAIN leaked to upstream over TCP: %v", got)
	}
	st := srv.Stats()
	if st.NXDomain != 1 || st.Hits != 0 || st.Forwarded != 0 {
		t.Errorf("Stats = %+v", st)
	}
}

func TestAuthoritativeForwardsForeignNames(t *testing.T) {
	stub := startStubDNS(t, map[string]netip.Addr{
		"external.example": netip.MustParseAddr("192.0.2.10"),
	}, false)
	srv, err := NewAuthoritativeServer(AuthoritativeOptions{
		Listen:    "127.0.0.1:0",
		Suffix:    "woobeat",
		Records:   map[string]netip.Addr{"alice": netip.MustParseAddr("10.191.0.2")},
		Upstreams: []config.Endpoint{stub.Endpoint(t)},
		Timeout:   500 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewAuthoritativeServer: %v", err)
	}
	defer srv.Close()

	ips, rcode, err := authQueryUDP(t, srv.ListenAddr(), "external.example", dnsmessage.TypeA, 2*time.Second)
	if err != nil || rcode != dnsmessage.RCodeSuccess || len(ips) != 1 || ips[0].String() != "192.0.2.10" {
		t.Fatalf("external.example = (%v, %v, %v), want 192.0.2.10 NOERROR", ips, rcode, err)
	}
	if got := stub.UDPSnapshot(); len(got) != 1 || got[0] != "external.example" {
		t.Fatalf("upstream UDP queries = %v, want [external.example]", got)
	}
	st := srv.Stats()
	if st.Forwarded != 1 || st.Hits != 0 || st.Errors != 0 {
		t.Errorf("Stats = %+v", st)
	}

	// Empty upstream list yields SERVFAIL for non-authoritative names.
	noUp, err := NewAuthoritativeServer(AuthoritativeOptions{
		Listen:  "127.0.0.1:0",
		Suffix:  "woobeat",
		Records: map[string]netip.Addr{"alice": netip.MustParseAddr("10.191.0.2")},
	})
	if err != nil {
		t.Fatalf("NewAuthoritativeServer(no upstream): %v", err)
	}
	defer noUp.Close()
	_, rcode, err = authQueryUDP(t, noUp.ListenAddr(), "external.example", dnsmessage.TypeA, 2*time.Second)
	if err != nil || rcode != dnsmessage.RCodeServerFailure {
		t.Fatalf("no-upstream external.example = (%v, %v), want SERVFAIL", rcode, err)
	}
}

func TestAuthoritativeRejectsDisallowedSource(t *testing.T) {
	stub := startStubDNS(t, map[string]netip.Addr{
		"external.example": netip.MustParseAddr("192.0.2.10"),
	}, false)
	srv, err := NewAuthoritativeServer(AuthoritativeOptions{
		Listen:         "127.0.0.1:0",
		Suffix:         "woobeat",
		Records:        map[string]netip.Addr{"alice": netip.MustParseAddr("10.191.0.2")},
		Upstreams:      []config.Endpoint{stub.Endpoint(t)},
		AllowedSources: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")},
		Timeout:        500 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewAuthoritativeServer: %v", err)
	}
	defer srv.Close()

	_, _, err = authQueryUDP(t, srv.ListenAddr(), "alice.woobeat", dnsmessage.TypeA, 250*time.Millisecond)
	if err == nil {
		t.Fatalf("expected no reply from disallowed loopback source, got one")
	}
	deadline := time.Now().Add(2 * time.Second)
	for srv.Stats().Rejected == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	st := srv.Stats()
	if st.Rejected != 1 || st.Hits != 0 || st.Forwarded != 0 || st.NXDomain != 0 {
		t.Fatalf("Stats = %+v, want Rejected=1", st)
	}
	if got := stub.UDPSnapshot(); len(got) != 0 {
		t.Fatalf("disallowed query leaked to upstream: %v", got)
	}
}

func TestServerLocalRecordsIntegration(t *testing.T) {
	stub := startStubDNS(t, map[string]netip.Addr{
		"direct.example": netip.MustParseAddr("192.0.2.20"),
	}, false)
	cfg, eng := testEngine(t, stub.Addr(), stub.Addr())

	var observed atomic.Int32
	obs := IPObserverFunc(func(domain string, ruleIdx int, dec rules.Decision, ips []netip.Addr, ttl time.Duration) {
		observed.Add(1)
	})
	srv, err := NewServer(Options{
		Config:       cfg.DNS,
		Engine:       eng,
		Observer:     obs,
		LocalSuffix:  "Woobeat",
		LocalRecords: map[string]netip.Addr{"Alice": netip.MustParseAddr("10.191.0.5")},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer srv.Close()

	ips, rcode, err := authQueryUDP(t, srv.ListenAddr(), "alice.woobeat", dnsmessage.TypeA, 2*time.Second)
	if err != nil || rcode != dnsmessage.RCodeSuccess || len(ips) != 1 || ips[0].String() != "10.191.0.5" {
		t.Fatalf("local alice.woobeat = (%v, %v, %v), want 10.191.0.5 NOERROR", ips, rcode, err)
	}
	if observed.Load() != 0 {
		t.Fatalf("observer invoked for local record: %d", observed.Load())
	}
	if got := stub.UDPSnapshot(); len(got) != 0 {
		t.Fatalf("local record leaked to upstream: %v", got)
	}

	ips, rcode, err = authQueryUDP(t, srv.ListenAddr(), "alice.woobeat", dnsmessage.TypeAAAA, 2*time.Second)
	if err != nil || rcode != dnsmessage.RCodeSuccess || len(ips) != 0 {
		t.Fatalf("local alice.woobeat AAAA = (%v, %v, %v), want empty NOERROR", ips, rcode, err)
	}

	ips, rcode, err = authQueryUDP(t, srv.ListenAddr(), "bob.woobeat", dnsmessage.TypeA, 2*time.Second)
	if err != nil || rcode != dnsmessage.RCodeNameError || len(ips) != 0 {
		t.Fatalf("local bob.woobeat = (%v, %v, %v), want NXDOMAIN", ips, rcode, err)
	}
	if got := stub.UDPSnapshot(); len(got) != 0 {
		t.Fatalf("local NXDOMAIN leaked to upstream: %v", got)
	}
	if st := srv.Stats(); st.TunnelQueries != 3 {
		t.Errorf("TunnelQueries = %d, want 3", st.TunnelQueries)
	}

	// Non-local names still take the normal forwarded path.
	ips, rcode, err = authQueryUDP(t, srv.ListenAddr(), "direct.example", dnsmessage.TypeA, 2*time.Second)
	if err != nil || rcode != dnsmessage.RCodeSuccess || len(ips) != 1 || ips[0].String() != "192.0.2.20" {
		t.Fatalf("direct.example = (%v, %v, %v), want 192.0.2.20 NOERROR", ips, rcode, err)
	}
	if got := stub.UDPSnapshot(); len(got) != 1 || got[0] != "direct.example" {
		t.Fatalf("upstream UDP queries = %v, want [direct.example]", got)
	}
	if observed.Load() != 1 {
		t.Errorf("observer calls = %d, want 1", observed.Load())
	}
}

func TestAuthoritativeTCFallsBackToTCP(t *testing.T) {
	stub := startStubDNS(t, map[string]netip.Addr{
		"external.example": netip.MustParseAddr("192.0.2.33"),
	}, true)
	srv, err := NewAuthoritativeServer(AuthoritativeOptions{
		Listen:    "127.0.0.1:0",
		Suffix:    "woobeat",
		Records:   map[string]netip.Addr{"alice": netip.MustParseAddr("10.191.0.2")},
		Upstreams: []config.Endpoint{stub.Endpoint(t)},
		Timeout:   500 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewAuthoritativeServer: %v", err)
	}
	defer srv.Close()

	ips, rcode, err := authQueryUDP(t, srv.ListenAddr(), "external.example", dnsmessage.TypeA, 2*time.Second)
	if err != nil || rcode != dnsmessage.RCodeSuccess || len(ips) != 1 || ips[0].String() != "192.0.2.33" {
		t.Fatalf("external.example = (%v, %v, %v), want 192.0.2.33 NOERROR", ips, rcode, err)
	}
	if got := stub.UDPSnapshot(); len(got) != 1 {
		t.Fatalf("upstream UDP queries = %v, want 1", got)
	}
	if got := stub.TCPSnapshot(); len(got) != 1 || got[0] != "external.example" {
		t.Fatalf("upstream TCP queries = %v, want [external.example]", got)
	}
}

func TestServerTCFallsBackToTCP(t *testing.T) {
	stub := startStubDNS(t, map[string]netip.Addr{
		"api.tunnel.example": netip.MustParseAddr("10.191.0.77"),
	}, true)
	cfg, eng := testEngine(t, stub.Addr(), stub.Addr())
	srv, err := NewServer(Options{Config: cfg.DNS, Engine: eng})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer srv.Close()

	ips, rcode, err := authQueryUDP(t, srv.ListenAddr(), "api.tunnel.example", dnsmessage.TypeA, 2*time.Second)
	if err != nil || rcode != dnsmessage.RCodeSuccess || len(ips) != 1 || ips[0].String() != "10.191.0.77" {
		t.Fatalf("api.tunnel.example = (%v, %v, %v), want 10.191.0.77 NOERROR", ips, rcode, err)
	}
	if got := stub.UDPSnapshot(); len(got) != 1 {
		t.Fatalf("upstream UDP queries = %v, want 1", got)
	}
	if got := stub.TCPSnapshot(); len(got) != 1 || got[0] != "api.tunnel.example" {
		t.Fatalf("upstream TCP queries = %v, want [api.tunnel.example]", got)
	}
}

func TestAuthoritativePeerIPv6Records(t *testing.T) {
	peers := []config.Peer{
		{
			Name:       "v6",
			AllowedIPs: config.PrefixList{netip.MustParsePrefix("fd00::9/128")},
		},
		{
			// First-prefix extraction is the current design: the v4 prefix wins
			// and the v6 prefix is ignored for records (but kept in sources).
			Name: "dualv4first",
			AllowedIPs: config.PrefixList{
				netip.MustParsePrefix("10.191.0.2/32"),
				netip.MustParsePrefix("fd00::2/128"),
			},
		},
		{
			Name: "dualv6first",
			AllowedIPs: config.PrefixList{
				netip.MustParsePrefix("fd00::3/128"),
				netip.MustParsePrefix("10.191.0.3/32"),
			},
		},
	}

	recs := AuthoritativeRecordsFromPeers(peers)
	if len(recs) != 3 {
		t.Fatalf("records = %v, want 3 entries", recs)
	}
	for name, want := range map[string]string{
		"v6":          "fd00::9",
		"dualv4first": "10.191.0.2",
		"dualv6first": "fd00::3",
	} {
		got, ok := recs[name]
		if !ok || got.String() != want {
			t.Errorf("record[%q] = %v (ok=%v), want %s", name, got, ok, want)
		}
	}

	sources := SourcesFromPeers(peers)
	wantSources := []string{
		"fd00::9/128",
		"10.191.0.2/32",
		"fd00::2/128",
		"fd00::3/128",
		"10.191.0.3/32",
	}
	if len(sources) != len(wantSources) {
		t.Fatalf("sources = %v, want %v", sources, wantSources)
	}
	for i, w := range wantSources {
		if sources[i].String() != w {
			t.Errorf("sources[%d] = %v, want %s", i, sources[i], w)
		}
	}
	if !sourceAllowed(netip.MustParseAddr("fd00::9"), sources) {
		t.Error("sourceAllowed(fd00::9) = false, want true")
	}
	if !sourceAllowed(netip.MustParseAddr("fd00::2"), sources) {
		t.Error("sourceAllowed(fd00::2) = false, want true")
	}
	if sourceAllowed(netip.MustParseAddr("fd00::8"), sources) {
		t.Error("sourceAllowed(fd00::8) = true, want false")
	}
	if !sourceAllowed(netip.MustParseAddr("10.191.0.3"), sources) {
		t.Error("sourceAllowed(10.191.0.3) = false, want true")
	}

	allowed := append(append([]netip.Prefix(nil), sources...), netip.MustParsePrefix("127.0.0.1/32"))
	srv, err := NewAuthoritativeServer(AuthoritativeOptions{
		Listen:         "127.0.0.1:0",
		Suffix:         "woobeat",
		Records:        recs,
		AllowedSources: allowed,
		Timeout:        500 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewAuthoritativeServer: %v", err)
	}
	defer srv.Close()

	// IPv6 peer record answers AAAA and yields NODATA for A.
	ips, rcode, err := authQueryUDP(t, srv.ListenAddr(), "v6.woobeat", dnsmessage.TypeAAAA, 2*time.Second)
	if err != nil || rcode != dnsmessage.RCodeSuccess || len(ips) != 1 || ips[0].String() != "fd00::9" {
		t.Fatalf("v6.woobeat AAAA = (%v, %v, %v), want fd00::9 NOERROR", ips, rcode, err)
	}
	ips, rcode, err = authQueryUDP(t, srv.ListenAddr(), "v6.woobeat", dnsmessage.TypeA, 2*time.Second)
	if err != nil || rcode != dnsmessage.RCodeSuccess || len(ips) != 0 {
		t.Fatalf("v6.woobeat A = (%v, %v, %v), want empty NOERROR", ips, rcode, err)
	}

	// dualv4first resolves the first prefix (v4): A answers, AAAA is NODATA.
	ips, rcode, err = authQueryUDP(t, srv.ListenAddr(), "dualv4first.woobeat", dnsmessage.TypeA, 2*time.Second)
	if err != nil || rcode != dnsmessage.RCodeSuccess || len(ips) != 1 || ips[0].String() != "10.191.0.2" {
		t.Fatalf("dualv4first.woobeat A = (%v, %v, %v), want 10.191.0.2 NOERROR", ips, rcode, err)
	}
	ips, rcode, err = authQueryUDP(t, srv.ListenAddr(), "dualv4first.woobeat", dnsmessage.TypeAAAA, 2*time.Second)
	if err != nil || rcode != dnsmessage.RCodeSuccess || len(ips) != 0 {
		t.Fatalf("dualv4first.woobeat AAAA = (%v, %v, %v), want empty NOERROR", ips, rcode, err)
	}

	// dualv6first resolves the first prefix (v6): AAAA answers, A is NODATA.
	ips, rcode, err = authQueryUDP(t, srv.ListenAddr(), "dualv6first.woobeat", dnsmessage.TypeAAAA, 2*time.Second)
	if err != nil || rcode != dnsmessage.RCodeSuccess || len(ips) != 1 || ips[0].String() != "fd00::3" {
		t.Fatalf("dualv6first.woobeat AAAA = (%v, %v, %v), want fd00::3 NOERROR", ips, rcode, err)
	}
	ips, rcode, err = authQueryUDP(t, srv.ListenAddr(), "dualv6first.woobeat", dnsmessage.TypeA, 2*time.Second)
	if err != nil || rcode != dnsmessage.RCodeSuccess || len(ips) != 0 {
		t.Fatalf("dualv6first.woobeat A = (%v, %v, %v), want empty NOERROR", ips, rcode, err)
	}

	st := srv.Stats()
	if st.Hits != 6 || st.NXDomain != 0 || st.Forwarded != 0 || st.Rejected != 0 || st.Errors != 0 {
		t.Errorf("Stats = %+v, want Hits=6 only", st)
	}
}
