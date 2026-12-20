package dns

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"woobeat/internal/config"
)

type keepAliveUpstream struct {
	udp     net.PacketConn
	tcp     net.Listener
	ip      netip.Addr
	mu      sync.Mutex
	queries int
}

func listenUDPTCP(t *testing.T) (net.PacketConn, net.Listener) {
	t.Helper()
	for range 10 {
		udpConn, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen udp: %v", err)
		}
		tcpLn, err := net.Listen("tcp4", udpConn.LocalAddr().String())
		if err == nil {
			return udpConn, tcpLn
		}
		_ = udpConn.Close()
	}
	t.Fatalf("listen udp+tcp pair: addr taken on every attempt")
	return nil, nil
}

func startKeepAliveUpstream(t *testing.T, ip netip.Addr) *keepAliveUpstream {
	t.Helper()
	udpConn, tcpLn := listenUDPTCP(t)
	u := &keepAliveUpstream{udp: udpConn, tcp: tcpLn, ip: ip}
	go u.serveUDP()
	go u.serveTCP()
	t.Cleanup(func() {
		_ = udpConn.Close()
		_ = tcpLn.Close()
	})
	return u
}

func (u *keepAliveUpstream) serveUDP() {
	buf := make([]byte, 4096)
	for {
		n, peer, err := u.udp.ReadFrom(buf)
		if err != nil {
			return
		}
		req := make([]byte, n)
		copy(req, buf[:n])
		reply := packStubReply(req, nil, true)
		if len(reply) > 0 {
			_, _ = u.udp.WriteTo(reply, peer)
		}
	}
}

func (u *keepAliveUpstream) serveTCP() {
	for {
		conn, err := u.tcp.Accept()
		if err != nil {
			return
		}
		go u.serveConn(conn)
	}
}

func (u *keepAliveUpstream) Addr() string { return u.tcp.Addr().String() }

func (u *keepAliveUpstream) QueryCount() int {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.queries
}

func readTCPQuery(c net.Conn) ([]byte, error) {
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	var lenBuf [2]byte
	if _, err := io.ReadFull(c, lenBuf[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(lenBuf[:]))
	if n <= 0 || n > 65535 {
		return nil, io.ErrUnexpectedEOF
	}
	req := make([]byte, n)
	if _, err := io.ReadFull(c, req); err != nil {
		return nil, err
	}
	if _, _, _, err := ParseQuery(req); err != nil {
		return nil, err
	}
	return req, nil
}

func writeTCPFrame(c net.Conn, reply []byte) error {
	if len(reply) == 0 || len(reply) > 65535 {
		return io.ErrShortWrite
	}
	var lenBuf [2]byte
	binary.BigEndian.PutUint16(lenBuf[:], uint16(len(reply)))
	if _, err := c.Write(lenBuf[:]); err != nil {
		return err
	}
	_, err := c.Write(reply)
	return err
}

func (u *keepAliveUpstream) serveConn(c net.Conn) {
	defer c.Close()
	for {
		req, err := readTCPQuery(c)
		if err != nil {
			return
		}
		u.mu.Lock()
		u.queries++
		u.mu.Unlock()
		ip := u.ip
		if err := writeTCPFrame(c, packStubReply(req, &ip, false)); err != nil {
			return
		}
	}
}

func mustQueryTCP(t *testing.T, addr, name, wantIP string) {
	t.Helper()
	ips, rcode, err := authQueryTCP(t, addr, name, dnsmessage.TypeA, 2*time.Second)
	if err != nil || rcode != dnsmessage.RCodeSuccess || len(ips) != 1 || ips[0].String() != wantIP {
		t.Fatalf("%s = (%v, %v, %v)", name, ips, rcode, err)
	}
}

func expectKeepAliveStats(t *testing.T, st Stats) {
	t.Helper()
	if st.PoolGetMiss != 1 || st.PoolGetHit < 1 || st.PoolReuseRetry != 0 || st.PoolReuseRetryTimeout != 0 || st.PoolPut < 2 {
		t.Fatalf("Stats = %+v", st)
	}
}

func TestServerStatsPoolCountersKeepAlive(t *testing.T) {
	up := startKeepAliveUpstream(t, netip.MustParseAddr("192.0.2.55"))
	cfg, eng := testEngine(t, up.Addr(), up.Addr())
	srv, err := NewServer(Options{Config: cfg.DNS, Engine: eng})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer srv.Close()
	for _, name := range []string{"api.tunnel.example", "git.corp.example"} {
		mustQueryTCP(t, srv.ListenAddr(), name, "192.0.2.55")
	}
	expectKeepAliveStats(t, srv.Stats())
	if up.QueryCount() != 2 {
		t.Fatalf("upstream queries = %d, want 2", up.QueryCount())
	}
}

func TestServerStatsPoolCountersSingleShot(t *testing.T) {
	up := startStubDNS(t, map[string]netip.Addr{
		"api.tunnel.example": netip.MustParseAddr("192.0.2.66"),
		"git.corp.example":   netip.MustParseAddr("192.0.2.67"),
	}, false)
	cfg, eng := testEngine(t, up.Addr(), up.Addr())
	srv, err := NewServer(Options{Config: cfg.DNS, Engine: eng})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer srv.Close()
	for _, name := range []string{"api.tunnel.example", "git.corp.example"} {
		_, rcode, err := authQueryTCP(t, srv.ListenAddr(), name, dnsmessage.TypeA, 2*time.Second)
		if err != nil || rcode != dnsmessage.RCodeSuccess {
			t.Fatalf("%s = (%v, %v)", name, rcode, err)
		}
	}
	st := srv.Stats()
	if st.PoolGetMiss != 1 || st.PoolGetHit != 1 || st.PoolReuseRetry != 1 || st.PoolReuseRetryTimeout != 0 {
		t.Fatalf("Stats = %+v", st)
	}
}

func expectAuthoritativeStats(t *testing.T, st AuthoritativeStats) {
	t.Helper()
	if st.PoolGetMiss != 2 || st.PoolGetHit != 2 || st.PoolPut != 4 || st.PoolReuseRetry != 0 || st.PoolReuseRetryTimeout != 0 {
		t.Fatalf("Stats = %+v", st)
	}
}

func TestAuthoritativeStatsPoolCounters(t *testing.T) {
	up := startKeepAliveUpstream(t, netip.MustParseAddr("192.0.2.77"))
	ep, err := config.ParseEndpoint(up.Addr())
	if err != nil {
		t.Fatalf("ParseEndpoint: %v", err)
	}
	srv, err := NewAuthoritativeServer(AuthoritativeOptions{
		Listen:    "127.0.0.1:0",
		Suffix:    "woobeat",
		Upstreams: []config.Endpoint{ep},
		Timeout:   500 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewAuthoritativeServer: %v", err)
	}
	defer srv.Close()
	for i := 0; i < 2; i++ {
		mustQueryTCP(t, srv.ListenAddr(), "external.example", "192.0.2.77")
	}
	expectAuthoritativeStats(t, srv.Stats())
	if up.QueryCount() != 2 {
		t.Fatalf("tcp upstream queries = %d, want 2", up.QueryCount())
	}
}

func readStatsFile(t *testing.T, path string) map[string]any {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read stats file: %v", err)
	}
	var got map[string]any
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatalf("decode stats file: %v", err)
	}
	return got
}

func expectedStatsSnapshot(st Stats) map[string]any {
	return map[string]any{
		"tunnelQueries":         float64(st.TunnelQueries),
		"directQueries":         float64(st.DirectQueries),
		"cacheHits":             float64(st.CacheHits),
		"cacheEnabled":          st.CacheEnabled,
		"errors":                float64(st.Errors),
		"poolGetHit":            float64(st.PoolGetHit),
		"poolGetMiss":           float64(st.PoolGetMiss),
		"poolReuseRetry":        float64(st.PoolReuseRetry),
		"poolReuseRetryTimeout": float64(st.PoolReuseRetryTimeout),
		"poolPut":               float64(st.PoolPut),
		"poolPutOverflow":       float64(st.PoolPutOverflow),
	}
}

func expectStatsEqual(t *testing.T, got, want map[string]any) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("stats keys = %v, want %d keys", got, len(want))
	}
	for k, v := range want {
		if got[k] != v {
			t.Fatalf("stats[%q] = %v, want %v (%v)", k, got[k], v, got)
		}
	}
}

func TestServerStatsFileOnClose(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "stats.json")
	t.Setenv("WOOBEAT_DNS_STATS_FILE", path)
	t.Setenv("WOOBEAT_DNS_CACHE", "")
	up := startKeepAliveUpstream(t, netip.MustParseAddr("192.0.2.55"))
	cfg, eng := testEngine(t, up.Addr(), up.Addr())
	srv, err := NewServer(Options{Config: cfg.DNS, Engine: eng})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	mustQueryTCP(t, srv.ListenAddr(), "api.tunnel.example", "192.0.2.55")
	before := srv.Stats()
	if err := srv.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	got := readStatsFile(t, path)
	expectStatsEqual(t, got, expectedStatsSnapshot(before))
	if got["cacheEnabled"] != true {
		t.Fatalf("stats cacheEnabled = %v, want true (%v)", got["cacheEnabled"], got)
	}
	if before.TunnelQueries != 1 || before.PoolGetMiss != 1 || before.PoolPut != 1 {
		t.Fatalf("unexpected counters: %+v", before)
	}
	t.Setenv("WOOBEAT_DNS_STATS_FILE", "")
	srv2, err := NewServer(Options{Config: cfg.DNS, Engine: eng})
	if err != nil {
		t.Fatalf("NewServer2: %v", err)
	}
	if err := srv2.Close(); err != nil {
		t.Fatalf("Close2: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "none.json")); !os.IsNotExist(err) {
		t.Fatalf("unexpected stats file written")
	}
}

func TestServerStatsFileCacheOff(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "stats-off.json")
	t.Setenv("WOOBEAT_DNS_STATS_FILE", path)
	t.Setenv("WOOBEAT_DNS_CACHE", "0")
	tunUp := startFakeUpstream(t, map[string]netip.Addr{
		"api.tunnel.example": netip.MustParseAddr("10.191.0.10"),
	}, 60)
	dirUp := startFakeUpstream(t, map[string]netip.Addr{}, 60)
	cfg, eng := testEngine(t, tunUp.Addr(), dirUp.Addr())
	srv, err := NewServer(Options{Config: cfg.DNS, Engine: eng})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	for i := 0; i < 2; i++ {
		ips, rcode, _ := sendCacheTestQuery(t, srv.ListenAddr(), "api.tunnel.example", dnsmessage.TypeA, uint16(0x7000+i))
		if rcode != dnsmessage.RCodeSuccess || len(ips) != 1 {
			t.Fatalf("query %d = (%v, %v)", i, ips, rcode)
		}
	}
	if err := srv.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	got := readStatsFile(t, path)
	if got["cacheEnabled"] != false {
		t.Fatalf("cacheEnabled = %v, want false (%v)", got["cacheEnabled"], got)
	}
	if got["cacheHits"] != float64(0) {
		t.Fatalf("cacheHits = %v, want 0 (%v)", got["cacheHits"], got)
	}
	if got["tunnelQueries"] != float64(2) {
		t.Fatalf("tunnelQueries = %v, want 2 (%v)", got["tunnelQueries"], got)
	}
}

func TestServerStatsCacheEnabledOnOff(t *testing.T) {
	cases := []struct {
		value string
		want  bool
	}{
		{"", true},
		{"1", true},
		{"true", true},
		{"0", false},
		{"false", false},
	}
	for i, tc := range cases {
		t.Run(fmt.Sprintf("env%d", i), func(t *testing.T) {
			t.Setenv("WOOBEAT_DNS_CACHE", tc.value)
			up := startFakeUpstream(t, map[string]netip.Addr{}, 60)
			cfg, eng := testEngine(t, up.Addr(), up.Addr())
			srv, err := NewServer(Options{Config: cfg.DNS, Engine: eng})
			if err != nil {
				t.Fatalf("NewServer: %v", err)
			}
			defer srv.Close()
			if got := srv.Stats().CacheEnabled; got != tc.want {
				t.Fatalf("CacheEnabled(%q) = %v, want %v", tc.value, got, tc.want)
			}
		})
	}
}
