package dns

import (
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"woobeat/internal/config"
	"woobeat/internal/rules"
)

type fakeDNSUpstream struct {
	pc      net.PacketConn
	mu      sync.Mutex
	queries []string
	records map[string]netip.Addr
	ttl     uint32
}

func startFakeUpstream(t *testing.T, records map[string]netip.Addr, ttl uint32) *fakeDNSUpstream {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen fake upstream: %v", err)
	}
	u := &fakeDNSUpstream{pc: pc, records: records, ttl: ttl}
	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			qname, _, id, err := ParseQuery(buf[:n])
			if err != nil {
				continue
			}
			u.mu.Lock()
			u.queries = append(u.queries, qname)
			ip, ok := u.records[qname]
			u.mu.Unlock()
			var ips []netip.Addr
			if ok {
				ips = []netip.Addr{ip}
			}
			reply := buildTestResponse(t, id, qname+".", ips, u.ttl)
			_, _ = pc.WriteTo(reply, addr)
		}
	}()
	t.Cleanup(func() { _ = pc.Close() })
	return u
}

func (u *fakeDNSUpstream) Addr() string { return u.pc.LocalAddr().String() }
func (u *fakeDNSUpstream) Queries() []string {
	u.mu.Lock()
	defer u.mu.Unlock()
	out := make([]string, len(u.queries))
	copy(out, u.queries)
	return out
}

func sendUDPQuery(t *testing.T, serverAddr, domain string) ([]netip.Addr, dnsmessage.RCode) {
	t.Helper()
	return sendUDPQueryType(t, serverAddr, domain, dnsmessage.TypeA, 0x4242)
}

func sendUDPQueryType(t *testing.T, serverAddr, domain string, qtype dnsmessage.Type, id uint16) ([]netip.Addr, dnsmessage.RCode) {
	t.Helper()
	conn, err := net.DialTimeout("udp4", serverAddr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial dns %s: %v", serverAddr, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	q := buildTestQuery(t, id, domain+".", qtype)
	if _, err := conn.Write(q); err != nil {
		t.Fatalf("write query: %v", err)
	}
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("read reply: %v", err)
	}
	var p dnsmessage.Parser
	hdr, err := p.Start(buf[:n])
	if err != nil {
		t.Fatalf("parse reply hdr: %v", err)
	}
	ips, _, err := ExtractAnswerIPs(buf[:n])
	if err != nil {
		t.Fatalf("ExtractAnswerIPs: %v", err)
	}
	return ips, hdr.RCode
}

func testEngine(t *testing.T, tunnelUp, directUp string) (*config.Config, *rules.Engine) {
	t.Helper()
	src := "interface:\n" +
		"  addresses: [10.191.0.2/24]\n" +
		"  private-key: yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=\n" +
		"dns:\n" +
		"  listen: 127.0.0.1:5353\n" +
		"  tunnel-upstream: [" + tunnelUp + "]\n" +
		"  direct-upstream: [" + directUp + "]\n" +
		"peers:\n" +
		"  - public-key: HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw=\n" +
		"    allowed-ips: [10.191.0.0/24]\n" +
		"rules:\n" +
		"  - match:\n" +
		"      domain: [api.tunnel.example, \"*.corp.example\"]\n" +
		"    action: tunnel\n" +
		"  - match:\n" +
		"      domain: [direct.example]\n" +
		"    action: direct\n"
	cfg, err := config.ParseYAML(strings.NewReader(src))
	if err != nil {
		t.Fatalf("ParseYAML: %v", err)
	}
	cfg.DNS.Listen.Port = 0 // ephemeral port for hermetic tests
	eng, err := rules.Compile(cfg)
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	return cfg, eng
}

func TestSplitDNSRoutesByDomainRule(t *testing.T) {
	tunUp := startFakeUpstream(t, map[string]netip.Addr{
		"api.tunnel.example": netip.MustParseAddr("10.191.0.10"),
		"git.corp.example":   netip.MustParseAddr("10.191.0.11"),
	}, 60)
	dirUp := startFakeUpstream(t, map[string]netip.Addr{
		"direct.example": netip.MustParseAddr("192.168.99.10"),
		"other.example":  netip.MustParseAddr("192.168.99.20"),
	}, 45)

	cfg, eng := testEngine(t, tunUp.Addr(), dirUp.Addr())
	srv, err := NewServer(Options{Config: cfg.DNS, Engine: eng})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer srv.Close()

	ips, rcode := sendUDPQuery(t, srv.ListenAddr(), "api.tunnel.example")
	if rcode != dnsmessage.RCodeSuccess || len(ips) != 1 || ips[0].String() != "10.191.0.10" {
		t.Fatalf("api.tunnel.example = (%v, %v)", ips, rcode)
	}
	ips, rcode = sendUDPQuery(t, srv.ListenAddr(), "git.corp.example")
	if rcode != dnsmessage.RCodeSuccess || len(ips) != 1 || ips[0].String() != "10.191.0.11" {
		t.Fatalf("git.corp.example = (%v, %v)", ips, rcode)
	}
	ips, rcode = sendUDPQuery(t, srv.ListenAddr(), "direct.example")
	if rcode != dnsmessage.RCodeSuccess || len(ips) != 1 || ips[0].String() != "192.168.99.10" {
		t.Fatalf("direct.example = (%v, %v)", ips, rcode)
	}
	ips, rcode = sendUDPQuery(t, srv.ListenAddr(), "other.example")
	if rcode != dnsmessage.RCodeSuccess || len(ips) != 1 || ips[0].String() != "192.168.99.20" {
		t.Fatalf("other.example = (%v, %v)", ips, rcode)
	}
	st := srv.Stats()
	if st.TunnelQueries != 2 || st.DirectQueries != 2 || st.Errors != 0 {
		t.Errorf("Stats = %+v, want Tunnel=2 Direct=2 Errors=0", st)
	}
}

func TestSplitDNSNoCrossLeak(t *testing.T) {
	tunUp := startFakeUpstream(t, map[string]netip.Addr{
		"secret.corp.example": netip.MustParseAddr("10.191.0.42"),
	}, 60)
	dirUp := startFakeUpstream(t, map[string]netip.Addr{
		"direct.example": netip.MustParseAddr("192.168.99.42"),
	}, 60)

	cfg, eng := testEngine(t, tunUp.Addr(), dirUp.Addr())
	srv, err := NewServer(Options{Config: cfg.DNS, Engine: eng})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer srv.Close()

	_, _ = sendUDPQuery(t, srv.ListenAddr(), "secret.corp.example")
	_, _ = sendUDPQuery(t, srv.ListenAddr(), "direct.example")

	for _, q := range dirUp.Queries() {
		if q == "secret.corp.example" {
			t.Fatalf("DNS LEAK: tunnel domain %q sent to direct upstream!", q)
		}
	}
	for _, q := range tunUp.Queries() {
		if q == "direct.example" {
			t.Fatalf("DNS CROSS-LEAK: direct domain %q sent to tunnel upstream!", q)
		}
	}
	if len(tunUp.Queries()) != 1 || len(dirUp.Queries()) != 1 {
		t.Errorf("unexpected query counts: tunnel=%v direct=%v", tunUp.Queries(), dirUp.Queries())
	}
}

func TestSplitDNSCallbackBeforeReply(t *testing.T) {
	tunUp := startFakeUpstream(t, map[string]netip.Addr{
		"api.tunnel.example": netip.MustParseAddr("10.191.0.99"),
	}, 30)
	dirUp := startFakeUpstream(t, map[string]netip.Addr{
		"direct.example": netip.MustParseAddr("192.168.99.99"),
	}, 30)

	cfg, eng := testEngine(t, tunUp.Addr(), dirUp.Addr())

	var callbackDone atomic.Int64
	var observedDec atomic.Int32
	obs := IPObserverFunc(func(domain string, ruleIdx int, dec rules.Decision, ips []netip.Addr, ttl time.Duration) {
		// Deliberate small delay proves the server blocks reply until callback finishes.
		time.Sleep(15 * time.Millisecond)
		if domain == "api.tunnel.example" && len(ips) == 1 && ips[0].String() == "10.191.0.99" && ttl == 30*time.Second {
			observedDec.Store(int32(dec) + 1)
			callbackDone.Add(1)
		}
	})

	srv, err := NewServer(Options{Config: cfg.DNS, Engine: eng, Observer: obs})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer srv.Close()

	// Concurrent queries under -race.
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ips, rcode := sendUDPQuery(t, srv.ListenAddr(), "api.tunnel.example")
			if rcode != dnsmessage.RCodeSuccess || len(ips) != 1 {
				t.Errorf("unexpected reply: %v %v", ips, rcode)
				return
			}
			// Must ALREADY be >= 1 the instant the client receives the reply!
			if callbackDone.Load() == 0 {
				t.Errorf("client received DNS reply BEFORE observer callback completed!")
			}
		}()
	}
	wg.Wait()
	if callbackDone.Load() != 4 {
		t.Errorf("callbackDone = %d, want 4", callbackDone.Load())
	}
	if rules.Decision(observedDec.Load()-1) != rules.Route {
		t.Errorf("observed decision = %v, want Route", rules.Decision(observedDec.Load()-1))
	}
}

func TestServerLocalRecordsIPv6(t *testing.T) {
	up := startFakeUpstream(t, map[string]netip.Addr{}, 60)
	cfg, eng := testEngine(t, up.Addr(), up.Addr())

	var observed atomic.Int32
	obs := IPObserverFunc(func(domain string, ruleIdx int, dec rules.Decision, ips []netip.Addr, ttl time.Duration) {
		observed.Add(1)
	})
	srv, err := NewServer(Options{
		Config:       cfg.DNS,
		Engine:       eng,
		Observer:     obs,
		LocalSuffix:  "woobeat",
		LocalRecords: map[string]netip.Addr{"alice": netip.MustParseAddr("fd00::5")},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer srv.Close()

	ips, rcode := sendUDPQueryType(t, srv.ListenAddr(), "alice.woobeat", dnsmessage.TypeAAAA, 0x5101)
	if rcode != dnsmessage.RCodeSuccess || len(ips) != 1 || ips[0].String() != "fd00::5" {
		t.Fatalf("local alice.woobeat AAAA = (%v, %v), want fd00::5 NOERROR", ips, rcode)
	}

	// IPv6-only local record must yield NODATA (empty NOERROR) for A.
	ips, rcode = sendUDPQueryType(t, srv.ListenAddr(), "alice.woobeat", dnsmessage.TypeA, 0x5102)
	if rcode != dnsmessage.RCodeSuccess || len(ips) != 0 {
		t.Fatalf("local alice.woobeat A = (%v, %v), want empty NOERROR", ips, rcode)
	}
	if observed.Load() != 0 {
		t.Fatalf("observer invoked for local record: %d", observed.Load())
	}
	if got := up.Queries(); len(got) != 0 {
		t.Fatalf("local records leaked to upstream: %v", got)
	}
	if st := srv.Stats(); st.TunnelQueries != 2 || st.Errors != 0 {
		t.Errorf("Stats = %+v, want TunnelQueries=2 Errors=0", st)
	}
}

type staticAnswerUpstream struct {
	pc      net.PacketConn
	records map[string][]netip.Addr
	ttl     uint32

	mu      sync.Mutex
	queries []dnsmessage.Type
}

func startStaticAnswerUpstream(t *testing.T, records map[string][]netip.Addr, ttl uint32) *staticAnswerUpstream {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen static upstream: %v", err)
	}
	u := &staticAnswerUpstream{pc: pc, records: records, ttl: ttl}
	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			qname, qtype, _, err := ParseQuery(buf[:n])
			if err != nil {
				continue
			}
			u.mu.Lock()
			u.queries = append(u.queries, qtype)
			ips := u.records[qname]
			u.mu.Unlock()
			reply := packQueryReplyIPs(t, buf[:n], ips, u.ttl, false)
			_, _ = pc.WriteTo(reply, addr)
		}
	}()
	t.Cleanup(func() { _ = pc.Close() })
	return u
}

func (u *staticAnswerUpstream) Addr() string { return u.pc.LocalAddr().String() }

func TestServerObserverCarriesIPv6Answer(t *testing.T) {
	up := startStaticAnswerUpstream(t, map[string][]netip.Addr{
		"api.tunnel.example": {
			netip.MustParseAddr("10.191.0.10"),
			netip.MustParseAddr("fd00::10"),
		},
	}, 30)
	cfg, eng := testEngine(t, up.Addr(), up.Addr())

	type observedCall struct {
		domain string
		ips    []netip.Addr
		ttl    time.Duration
	}
	observations := make(chan observedCall, 1)
	obs := IPObserverFunc(func(domain string, ruleIdx int, dec rules.Decision, ips []netip.Addr, ttl time.Duration) {
		copied := append([]netip.Addr(nil), ips...)
		observations <- observedCall{domain: domain, ips: copied, ttl: ttl}
	})

	srv, err := NewServer(Options{Config: cfg.DNS, Engine: eng, Observer: obs})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer srv.Close()

	ips, rcode := sendUDPQueryType(t, srv.ListenAddr(), "api.tunnel.example", dnsmessage.TypeA, 0x5201)
	if rcode != dnsmessage.RCodeSuccess || len(ips) != 2 {
		t.Fatalf("api.tunnel.example mixed reply = (%v, %v), want 2 answers", ips, rcode)
	}
	select {
	case call := <-observations:
		if call.domain != "api.tunnel.example" || call.ttl != 30*time.Second {
			t.Fatalf("observer call = %+v", call)
		}
		want := []string{"10.191.0.10", "fd00::10"}
		if len(call.ips) != len(want) {
			t.Fatalf("observer ips = %v, want %v", call.ips, want)
		}
		for i, w := range want {
			if call.ips[i].String() != w || call.ips[i].Is4In6() {
				t.Errorf("observer ips[%d] = %v, want %s (unmapped)", i, call.ips[i], w)
			}
		}
	case <-time.After(2 * time.Second):
		t.Fatal("observer was not invoked")
	}
}

// TestServerObserverRuleIdx verifies decideRoute's single MatchDomainRule
// pass hands the observer the matched rule index: rule 0 (tunnel) and
// rule 1 (direct) from testEngine's two-rule config, and -1 with the
// fallback decision (Direct here: no default tunnel, direct upstream set)
// for an unmatched domain.
func TestServerObserverRuleIdx(t *testing.T) {
	tunUp := startFakeUpstream(t, map[string]netip.Addr{
		"api.tunnel.example": netip.MustParseAddr("10.191.0.10"),
	}, 60)
	dirUp := startFakeUpstream(t, map[string]netip.Addr{
		"direct.example": netip.MustParseAddr("192.168.99.10"),
		"other.example":  netip.MustParseAddr("192.168.99.20"),
	}, 60)

	cfg, eng := testEngine(t, tunUp.Addr(), dirUp.Addr())

	type observedCall struct {
		domain  string
		ruleIdx int
		dec     rules.Decision
	}
	calls := make(chan observedCall, 4)
	obs := IPObserverFunc(func(domain string, ruleIdx int, dec rules.Decision, ips []netip.Addr, ttl time.Duration) {
		calls <- observedCall{domain: domain, ruleIdx: ruleIdx, dec: dec}
	})

	srv, err := NewServer(Options{Config: cfg.DNS, Engine: eng, Observer: obs})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer srv.Close()

	want := []struct {
		domain  string
		ruleIdx int
		dec     rules.Decision
	}{
		{"api.tunnel.example", 0, rules.Route},
		{"direct.example", 1, rules.Direct},
		{"other.example", -1, rules.Direct},
	}
	for _, w := range want {
		ips, rcode := sendUDPQuery(t, srv.ListenAddr(), w.domain)
		if rcode != dnsmessage.RCodeSuccess || len(ips) != 1 {
			t.Fatalf("%s = (%v, %v), want 1 answer NOERROR", w.domain, ips, rcode)
		}
		// Observer runs synchronously before the reply, so the call is
		// already queued by the time sendUDPQuery returns.
		select {
		case call := <-calls:
			if call.domain != w.domain || call.ruleIdx != w.ruleIdx || call.dec != w.dec {
				t.Errorf("observer call = %+v, want domain=%s ruleIdx=%d dec=%v", call, w.domain, w.ruleIdx, w.dec)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("observer not invoked for %s", w.domain)
		}
	}
}
