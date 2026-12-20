package dns

import (
	"net/netip"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

var benchDNSSink int

func BenchmarkParseQuery(b *testing.B) {
	pkt := benchQueryPacket(b, 0x1234, "api.tunnel.example.")
	if _, _, _, err := ParseQuery(pkt); err != nil {
		b.Fatalf("ParseQuery warm-up: %v", err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		qname, qtype, id, err := ParseQuery(pkt)
		if err != nil {
			b.Fatalf("ParseQuery: %v", err)
		}
		benchDNSSink += len(qname) + int(qtype) + int(id)
	}
}

func BenchmarkExtractAnswerIPs(b *testing.B) {
	pkt := benchResponsePacket(b, 0x1234, "api.tunnel.example.", "10.191.0.77", 60)
	ips, ttl, err := ExtractAnswerIPs(pkt)
	if err != nil || len(ips) != 1 || ttl != 60 {
		b.Fatalf("ExtractAnswerIPs warm-up ips=%v ttl=%d err=%v", ips, ttl, err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		ips, _, err := ExtractAnswerIPs(pkt)
		if err != nil {
			b.Fatalf("ExtractAnswerIPs: %v", err)
		}
		benchDNSSink += len(ips)
	}
}

func BenchmarkSplitServerCacheHit(b *testing.B) {
	srv := &Server{cache: make(map[cacheKey]*cacheEntry)}
	reply := benchResponsePacket(b, 0x1234, "api.tunnel.example.", "10.191.0.77", 60)
	srv.cacheStoreReply("api.tunnel.example", dnsmessage.TypeA, reply, 60)
	pkt := benchQueryPacket(b, 0x1234, "api.tunnel.example.")
	sc := &queryScratch{}
	if _, ok := srv.tryFastQuery(pkt, &queryScratch{}); !ok {
		b.Fatal("tryFastQuery warm-up: expected cache hit")
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		out, ok := srv.tryFastQuery(pkt, sc)
		if !ok {
			b.Fatal("tryFastQuery: expected cache hit")
		}
		benchDNSSink += len(out)
	}
}

func BenchmarkAuthoritativeLocalLookup(b *testing.B) {
	srv := &AuthoritativeServer{
		suffix:  normalizeSuffix("woobeat"),
		records: normalizeRecords("woobeat", map[string]netip.Addr{"alice": netip.MustParseAddr("10.191.0.5")}),
	}
	pkt := benchQueryPacket(b, 0x1234, "alice.woobeat.")
	src := netip.MustParseAddr("10.191.0.2")
	sc := &queryScratch{}
	if len(srv.handleQueryBuf(pkt, src, &queryScratch{})) == 0 {
		b.Fatal("handleQueryBuf warm-up: empty reply")
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		out := srv.handleQueryBuf(pkt, src, sc)
		if len(out) == 0 {
			b.Fatal("handleQueryBuf: empty reply")
		}
		benchDNSSink += len(out)
	}
}
