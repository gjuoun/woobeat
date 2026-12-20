package dns

import (
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"woobeat/internal/config"
	"woobeat/internal/rules"
)

// These benchmarks measure the DNS forwarding plane over loopback sockets.
// They are developer microbenchmarks only: loopback numbers are NOT product
// gates and must not be compared with container packet benchmarks.

func benchQueryPacket(b *testing.B, id uint16, name string) []byte {
	b.Helper()
	msg := dnsmessage.Message{
		Header: dnsmessage.Header{ID: id, RecursionDesired: true},
		Questions: []dnsmessage.Question{{
			Name:  dnsmessage.MustNewName(name),
			Type:  dnsmessage.TypeA,
			Class: dnsmessage.ClassINET,
		}},
	}
	pkt, err := msg.Pack()
	if err != nil {
		b.Fatalf("pack query: %v", err)
	}
	return pkt
}

func benchResponsePacket(b *testing.B, id uint16, name string, ip string, ttl uint32) []byte {
	b.Helper()
	qname := dnsmessage.MustNewName(name)
	addr := netip.MustParseAddr(ip).As4()
	msg := dnsmessage.Message{
		Header: dnsmessage.Header{
			ID:                 id,
			Response:           true,
			RecursionDesired:   true,
			RecursionAvailable: true,
		},
		Questions: []dnsmessage.Question{{
			Name:  qname,
			Type:  dnsmessage.TypeA,
			Class: dnsmessage.ClassINET,
		}},
		Answers: []dnsmessage.Resource{{
			Header: dnsmessage.ResourceHeader{
				Name:  qname,
				Type:  dnsmessage.TypeA,
				Class: dnsmessage.ClassINET,
				TTL:   ttl,
			},
			Body: &dnsmessage.AResource{A: addr},
		}},
	}
	pkt, err := msg.Pack()
	if err != nil {
		b.Fatalf("pack response: %v", err)
	}
	return pkt
}

func benchDNSConfig(b *testing.B, tunnelUp, directUp, localSuffix string) (*config.Config, *rules.Engine) {
	b.Helper()
	var sb strings.Builder
	sb.WriteString("interface:\n")
	sb.WriteString("  addresses: [10.191.0.2/24]\n")
	sb.WriteString("  private-key: yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=\n")
	sb.WriteString("dns:\n")
	sb.WriteString("  listen: 127.0.0.1:5353\n")
	sb.WriteString("  tunnel-upstream: [" + tunnelUp + "]\n")
	sb.WriteString("  direct-upstream: [" + directUp + "]\n")
	if localSuffix != "" {
		sb.WriteString("  local-suffix: " + localSuffix + "\n")
		sb.WriteString("  local-records:\n")
		sb.WriteString("    alice: 10.191.0.5\n")
	}
	sb.WriteString("peers:\n")
	sb.WriteString("  - public-key: HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw=\n")
	sb.WriteString("    allowed-ips: [10.191.0.0/24]\n")
	sb.WriteString("rules:\n")
	sb.WriteString("  - match:\n")
	sb.WriteString("      domain: [api.tunnel.example, \"*.corp.example\"]\n")
	sb.WriteString("    action: tunnel\n")
	sb.WriteString("  - match:\n")
	sb.WriteString("      domain: [direct.example]\n")
	sb.WriteString("    action: direct\n")
	cfg, err := config.ParseYAML(strings.NewReader(sb.String()))
	if err != nil {
		b.Fatalf("ParseYAML: %v", err)
	}
	cfg.DNS.Listen.Port = 0
	eng, err := rules.Compile(cfg)
	if err != nil {
		b.Fatalf("Compile: %v", err)
	}
	return cfg, eng
}

type benchUDPStub struct {
	conn *net.UDPConn
}

func startBenchUDPStub(b *testing.B, qname string, ttl uint32) *benchUDPStub {
	b.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		b.Fatalf("listen bench udp stub: %v", err)
	}
	template := benchResponsePacket(b, 0x4242, qname, "10.191.0.77", ttl)
	go func() {
		req := make([]byte, 4096)
		out := make([]byte, len(template))
		for {
			n, peer, err := conn.ReadFromUDPAddrPort(req)
			if err != nil {
				return
			}
			if n < 2 {
				continue
			}
			copy(out, template)
			out[0], out[1] = req[0], req[1]
			_, _ = conn.WriteToUDPAddrPort(out, peer)
		}
	}()
	b.Cleanup(func() { _ = conn.Close() })
	return &benchUDPStub{conn: conn}
}

func (u *benchUDPStub) Addr() string { return u.conn.LocalAddr().String() }

func benchUDPClient(b *testing.B, serverAddr string) *net.UDPConn {
	b.Helper()
	raddr, err := net.ResolveUDPAddr("udp4", serverAddr)
	if err != nil {
		b.Fatalf("resolve dns %s: %v", serverAddr, err)
	}
	conn, err := net.DialUDP("udp4", nil, raddr)
	if err != nil {
		b.Fatalf("dial dns %s: %v", serverAddr, err)
	}
	if err := conn.SetDeadline(time.Now().Add(30 * time.Second)); err != nil {
		b.Fatalf("set deadline: %v", err)
	}
	b.Cleanup(func() { _ = conn.Close() })
	return conn
}

func benchSendRecv(b *testing.B, conn *net.UDPConn, query, reply []byte) {
	b.Helper()
	if _, err := conn.Write(query); err != nil {
		b.Fatalf("write query: %v", err)
	}
	if _, err := conn.Read(reply); err != nil {
		b.Fatalf("read reply: %v", err)
	}
}

func BenchmarkDNSServerUDPCacheHit(b *testing.B) {
	stub := startBenchUDPStub(b, "api.tunnel.example.", 60)
	cfg, eng := benchDNSConfig(b, stub.Addr(), "127.0.0.1:1", "")
	srv, err := NewServer(Options{Config: cfg.DNS, Engine: eng})
	if err != nil {
		b.Fatalf("NewServer: %v", err)
	}
	defer srv.Close()

	query := benchQueryPacket(b, 0x1234, "api.tunnel.example.")
	conn := benchUDPClient(b, srv.ListenAddr())
	reply := make([]byte, 4096)
	benchSendRecv(b, conn, query, reply) // warm cache entry

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		benchSendRecv(b, conn, query, reply)
	}
}

func BenchmarkDNSServerUDPCacheHitParallel(b *testing.B) {
	stub := startBenchUDPStub(b, "api.tunnel.example.", 60)
	cfg, eng := benchDNSConfig(b, stub.Addr(), "127.0.0.1:1", "")
	srv, err := NewServer(Options{Config: cfg.DNS, Engine: eng})
	if err != nil {
		b.Fatalf("NewServer: %v", err)
	}
	defer srv.Close()

	query := benchQueryPacket(b, 0x1234, "api.tunnel.example.")
	warm := benchUDPClient(b, srv.ListenAddr())
	warmReply := make([]byte, 4096)
	benchSendRecv(b, warm, query, warmReply)

	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		conn := benchUDPClient(b, srv.ListenAddr())
		reply := make([]byte, 4096)
		for pb.Next() {
			benchSendRecv(b, conn, query, reply)
		}
	})
}

func BenchmarkDNSServerUDPForward(b *testing.B) {
	// TTL 0 responses are never cached, so every iteration exercises the full
	// route decision + upstream forward + cache-skip path (observer is nil).
	stub := startBenchUDPStub(b, "api.tunnel.example.", 0)
	cfg, eng := benchDNSConfig(b, stub.Addr(), "127.0.0.1:1", "")
	srv, err := NewServer(Options{Config: cfg.DNS, Engine: eng})
	if err != nil {
		b.Fatalf("NewServer: %v", err)
	}
	defer srv.Close()

	query := benchQueryPacket(b, 0x1234, "api.tunnel.example.")
	conn := benchUDPClient(b, srv.ListenAddr())
	reply := make([]byte, 4096)

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		benchSendRecv(b, conn, query, reply)
	}
}

func BenchmarkDNSServerLocalAuthoritative(b *testing.B) {
	cfg, eng := benchDNSConfig(b, "127.0.0.1:1", "127.0.0.1:1", "woobeat")
	srv, err := NewServer(Options{
		Config:       cfg.DNS,
		Engine:       eng,
		LocalSuffix:  "woobeat",
		LocalRecords: map[string]netip.Addr{"alice": netip.MustParseAddr("10.191.0.5")},
	})
	if err != nil {
		b.Fatalf("NewServer: %v", err)
	}
	defer srv.Close()

	query := benchQueryPacket(b, 0x1234, "alice.woobeat.")
	conn := benchUDPClient(b, srv.ListenAddr())
	reply := make([]byte, 4096)

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		benchSendRecv(b, conn, query, reply)
	}
}

func BenchmarkDNSAuthoritativeUDPHit(b *testing.B) {
	srv, err := NewAuthoritativeServer(AuthoritativeOptions{
		Listen:  "127.0.0.1:0",
		Suffix:  "woobeat",
		Records: map[string]netip.Addr{"alice": netip.MustParseAddr("10.191.0.5")},
		Timeout: 2 * time.Second,
	})
	if err != nil {
		b.Fatalf("NewAuthoritativeServer: %v", err)
	}
	defer srv.Close()

	query := benchQueryPacket(b, 0x1234, "alice.woobeat.")
	conn := benchUDPClient(b, srv.ListenAddr())
	reply := make([]byte, 4096)

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		benchSendRecv(b, conn, query, reply)
	}
}

func BenchmarkDNSForwardDoTReuse(b *testing.B) {
	cert, parsed := testSelfSignedCert(b)
	installTestRoot(b, parsed)
	ln, err := tls.Listen("tcp4", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{dotALPN},
	})
	if err != nil {
		b.Fatalf("tls listen: %v", err)
	}
	b.Cleanup(func() { _ = ln.Close() })

	query := benchQueryPacket(b, 0x5252, "dot.example.")
	replyPacket := benchResponsePacket(b, 0x5252, "dot.example.", "10.191.0.77", 60)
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
					binary.BigEndian.PutUint16(lb[:], uint16(len(replyPacket)))
					if _, err := tc.Write(lb[:]); err != nil {
						return
					}
					if _, err := tc.Write(replyPacket); err != nil {
						return
					}
				}
			}(conn)
		}
	}()

	ep, err := config.ParseEndpoint("tls://" + ln.Addr().String())
	if err != nil {
		b.Fatalf("ParseEndpoint: %v", err)
	}
	cfg, eng := benchDNSConfig(b, "tls://"+ln.Addr().String(), "127.0.0.1:1", "")
	srv, err := NewServer(Options{Config: cfg.DNS, Engine: eng})
	if err != nil {
		b.Fatalf("NewServer: %v", err)
	}
	defer srv.Close()

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		reply, err := srv.forward(query, "udp", ep, 0)
		if err != nil || len(reply) == 0 {
			b.Fatalf("forward DoT: reply=%d err=%v", len(reply), err)
		}
	}
	b.StopTimer()
	b.ReportMetric(float64(accepts.Load()), "tls-conns")
}
