package dns

import (
	"net/netip"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"woobeat/internal/config"
)

func parseAuthReply(t *testing.T, reply []byte) ([]netip.Addr, dnsmessage.RCode) {
	t.Helper()
	if len(reply) == 0 {
		t.Fatalf("empty DNS reply")
	}
	var p dnsmessage.Parser
	hdr, err := p.Start(reply)
	if err != nil {
		t.Fatalf("parse reply header: %v", err)
	}
	ips, _, err := ExtractAnswerIPs(reply)
	if err != nil {
		t.Fatalf("extract answer IPs: %v", err)
	}
	return ips, hdr.RCode
}

func TestAuthoritativeUpdateReplacesRecordsAndSources(t *testing.T) {
	srv, err := NewAuthoritativeServer(AuthoritativeOptions{
		Listen:         "127.0.0.1:0",
		Suffix:         "woobeat",
		Records:        map[string]netip.Addr{"old": netip.MustParseAddr("10.191.0.2")},
		AllowedSources: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")},
		Timeout:        200 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewAuthoritativeServer: %v", err)
	}
	defer srv.Close()

	srcOld := netip.MustParseAddr("10.0.0.5")
	srcNew := netip.MustParseAddr("10.191.0.5")
	qOld := buildTestQuery(t, 0x2001, "old.woobeat.", dnsmessage.TypeA)
	qNew := buildTestQuery(t, 0x2002, "new.woobeat.", dnsmessage.TypeA)

	ips, rcode := parseAuthReply(t, srv.handleQuery(qOld, srcOld))
	if rcode != dnsmessage.RCodeSuccess || len(ips) != 1 || ips[0].String() != "10.191.0.2" {
		t.Fatalf("before update old.woobeat = (%v, %v), want 10.191.0.2 NOERROR", ips, rcode)
	}
	if reply := srv.handleQuery(qNew, srcOld); len(reply) != 0 {
		_, rcode = parseAuthReply(t, reply)
		if rcode != dnsmessage.RCodeNameError {
			t.Fatalf("before update new.woobeat rcode = %v, want NXDOMAIN", rcode)
		}
	}

	records := map[string]netip.Addr{"new": netip.MustParseAddr("10.191.0.9")}
	sources := []netip.Prefix{netip.MustParsePrefix("10.191.0.0/16")}
	srv.Update(records, sources)
	// Mutating the caller's map/slice after Update must not affect the server.
	records["old"] = netip.MustParseAddr("10.191.0.8")
	sources[0] = netip.MustParsePrefix("10.0.0.0/8")

	ips, rcode = parseAuthReply(t, srv.handleQuery(qNew, srcNew))
	if rcode != dnsmessage.RCodeSuccess || len(ips) != 1 || ips[0].String() != "10.191.0.9" {
		t.Fatalf("after update new.woobeat = (%v, %v), want 10.191.0.9 NOERROR", ips, rcode)
	}
	ips, rcode = parseAuthReply(t, srv.handleQuery(qOld, srcNew))
	if rcode != dnsmessage.RCodeNameError || len(ips) != 0 {
		t.Fatalf("after update old.woobeat = (%v, %v), want NXDOMAIN", ips, rcode)
	}
	if reply := srv.handleQuery(qNew, srcOld); len(reply) != 0 {
		t.Fatalf("old source was not rejected after allowed-sources refresh")
	}
}

func TestAuthoritativeUpdateConcurrentQueries(t *testing.T) {
	srv, err := NewAuthoritativeServer(AuthoritativeOptions{
		Listen:         "127.0.0.1:0",
		Suffix:         "woobeat",
		Records:        map[string]netip.Addr{"alice": netip.MustParseAddr("10.191.0.2")},
		AllowedSources: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")},
		Timeout:        200 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewAuthoritativeServer: %v", err)
	}
	defer srv.Close()

	oldRecords := map[string]netip.Addr{"alice": netip.MustParseAddr("10.191.0.2")}
	newRecords := map[string]netip.Addr{"bob": netip.MustParseAddr("10.191.0.3")}
	oldSources := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
	newSources := []netip.Prefix{netip.MustParsePrefix("10.191.0.0/16")}
	qAlice := buildTestQuery(t, 0x3001, "alice.woobeat.", dnsmessage.TypeA)
	qBob := buildTestQuery(t, 0x3002, "bob.woobeat.", dnsmessage.TypeA)
	srcA := netip.MustParseAddr("10.0.0.5")
	srcB := netip.MustParseAddr("10.191.0.5")
	srcDenied := netip.MustParseAddr("192.0.2.1")

	var wg sync.WaitGroup
	stop := make(chan struct{})
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					srv.handleQuery(qAlice, srcA)
					srv.handleQuery(qBob, srcB)
					srv.handleQuery(qAlice, srcDenied)
				}
			}
		}()
	}
	var updaters sync.WaitGroup
	for i := 0; i < 4; i++ {
		updaters.Add(1)
		go func(id int) {
			defer updaters.Done()
			for j := 0; j < 200; j++ {
				if (id+j)%2 == 0 {
					srv.Update(oldRecords, oldSources)
				} else {
					srv.Update(newRecords, newSources)
				}
			}
		}(i)
	}
	updaters.Wait()
	close(stop)
	wg.Wait()

	srv.Update(newRecords, newSources)
	ips, rcode := parseAuthReply(t, srv.handleQuery(qBob, srcB))
	if rcode != dnsmessage.RCodeSuccess || len(ips) != 1 || ips[0].String() != "10.191.0.3" {
		t.Fatalf("after concurrent updates bob.woobeat = (%v, %v), want 10.191.0.3 NOERROR", ips, rcode)
	}
	ips, rcode = parseAuthReply(t, srv.handleQuery(qAlice, srcB))
	if rcode != dnsmessage.RCodeNameError || len(ips) != 0 {
		t.Fatalf("after concurrent updates alice.woobeat = (%v, %v), want NXDOMAIN", ips, rcode)
	}
}

func TestAuthoritativePeerHelpers(t *testing.T) {
	peers := []config.Peer{
		{
			Name:       "Alice",
			AllowedIPs: config.PrefixList{netip.MustParsePrefix("10.191.0.2/32"), netip.MustParsePrefix("10.191.0.9/32")},
		},
		{
			Name:       "v6",
			AllowedIPs: config.PrefixList{netip.MustParsePrefix("fd00::2/128")},
		},
		{
			Name:       "mapped",
			AllowedIPs: config.PrefixList{netip.MustParsePrefix("::ffff:10.191.0.0/120")},
		},
		{
			Name:       "",
			AllowedIPs: config.PrefixList{netip.MustParsePrefix("10.191.0.50/32")},
		},
	}
	recs := AuthoritativeRecordsFromPeers(peers)
	if len(recs) != 3 {
		t.Fatalf("records = %v, want 3 entries", recs)
	}
	if got := recs["alice"]; got.String() != "10.191.0.2" {
		t.Errorf("alice record = %v, want 10.191.0.2", got)
	}
	if got := recs["v6"]; got.String() != "fd00::2" {
		t.Errorf("v6 record = %v, want fd00::2", got)
	}
	if got := recs["mapped"]; got.String() != "10.191.0.0" || got.Is4In6() {
		t.Errorf("mapped record = %v (Is4In6=%v), want unmapped 10.191.0.0", got, got.Is4In6())
	}

	sources := SourcesFromPeers(peers)
	want := []string{"10.191.0.2/32", "10.191.0.9/32", "fd00::2/128", "10.191.0.0/24", "10.191.0.50/32"}
	if len(sources) != len(want) {
		t.Fatalf("sources = %v, want %v", sources, want)
	}
	for i, w := range want {
		if sources[i].String() != w {
			t.Errorf("sources[%d] = %v, want %s", i, sources[i], w)
		}
	}
}
