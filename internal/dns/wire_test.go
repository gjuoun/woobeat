package dns

import (
	"net/netip"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

func buildTestQuery(t *testing.T, id uint16, name string, qtype dnsmessage.Type) []byte {
	t.Helper()
	msg := dnsmessage.Message{
		Header: dnsmessage.Header{ID: id, RecursionDesired: true},
		Questions: []dnsmessage.Question{{
			Name:  dnsmessage.MustNewName(name),
			Type:  qtype,
			Class: dnsmessage.ClassINET,
		}},
	}
	b, err := msg.Pack()
	if err != nil {
		t.Fatalf("Pack query: %v", err)
	}
	return b
}

func buildTestResponse(t *testing.T, id uint16, name string, ips []netip.Addr, ttl uint32) []byte {
	t.Helper()
	qname := dnsmessage.MustNewName(name)
	msg := dnsmessage.Message{
		Header: dnsmessage.Header{ID: id, Response: true, RecursionDesired: true, RecursionAvailable: true},
		Questions: []dnsmessage.Question{{
			Name:  qname,
			Type:  dnsmessage.TypeA,
			Class: dnsmessage.ClassINET,
		}},
	}
	for _, ip := range ips {
		if ip.Is4() {
			msg.Answers = append(msg.Answers, dnsmessage.Resource{
				Header: dnsmessage.ResourceHeader{Name: qname, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: ttl},
				Body:   &dnsmessage.AResource{A: ip.As4()},
			})
		} else {
			msg.Answers = append(msg.Answers, dnsmessage.Resource{
				Header: dnsmessage.ResourceHeader{Name: qname, Type: dnsmessage.TypeAAAA, Class: dnsmessage.ClassINET, TTL: ttl},
				Body:   &dnsmessage.AAAAResource{AAAA: ip.As16()},
			})
		}
	}
	b, err := msg.Pack()
	if err != nil {
		t.Fatalf("Pack response: %v", err)
	}
	return b
}

// packQueryReplyIPs builds a reply echoing query's ID and question. When
// matchQT is true only answers matching the question QTYPE are emitted;
// otherwise every supplied address is emitted as its address family.
func packQueryReplyIPs(t *testing.T, query []byte, ips []netip.Addr, ttl uint32, matchQT bool) []byte {
	t.Helper()
	var p dnsmessage.Parser
	hdr, err := p.Start(query)
	if err != nil {
		t.Fatalf("parse query header: %v", err)
	}
	q, err := p.Question()
	if err != nil {
		t.Fatalf("parse query question: %v", err)
	}
	msg := dnsmessage.Message{
		Header: dnsmessage.Header{
			ID:                 hdr.ID,
			Response:           true,
			RecursionDesired:   hdr.RecursionDesired,
			RecursionAvailable: true,
		},
		Questions: []dnsmessage.Question{q},
	}
	for _, ip := range ips {
		a := ip.Unmap()
		switch {
		case a.Is4() && (!matchQT || q.Type == dnsmessage.TypeA):
			msg.Answers = append(msg.Answers, dnsmessage.Resource{
				Header: dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: ttl},
				Body:   &dnsmessage.AResource{A: a.As4()},
			})
		case a.Is6() && (!matchQT || q.Type == dnsmessage.TypeAAAA):
			msg.Answers = append(msg.Answers, dnsmessage.Resource{
				Header: dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeAAAA, Class: dnsmessage.ClassINET, TTL: ttl},
				Body:   &dnsmessage.AAAAResource{AAAA: a.As16()},
			})
		}
	}
	b, err := msg.Pack()
	if err != nil {
		t.Fatalf("Pack reply: %v", err)
	}
	return b
}

func TestParseQueryAndExtractAnswers(t *testing.T) {
	q := buildTestQuery(t, 0x1234, "API.Example.COM.", dnsmessage.TypeA)
	name, qtype, id, err := ParseQuery(q)
	if err != nil {
		t.Fatalf("ParseQuery: %v", err)
	}
	if name != "api.example.com" || qtype != dnsmessage.TypeA || id != 0x1234 {
		t.Errorf("got (%q, %v, 0x%x)", name, qtype, id)
	}

	resp := buildTestResponse(t, 0x1234, "api.example.com.", []netip.Addr{
		netip.MustParseAddr("10.191.0.50"),
		netip.MustParseAddr("fd00::50"),
	}, 120)
	ips, ttl, err := ExtractAnswerIPs(resp)
	if err != nil {
		t.Fatalf("ExtractAnswerIPs: %v", err)
	}
	if len(ips) != 2 || ips[0].String() != "10.191.0.50" || ips[1].String() != "fd00::50" || ttl != 120 {
		t.Errorf("got ips=%v ttl=%d", ips, ttl)
	}

	sf, err := BuildServFail(q)
	if err != nil {
		t.Fatalf("BuildServFail: %v", err)
	}
	var p dnsmessage.Parser
	hdr, err := p.Start(sf)
	if err != nil {
		t.Fatalf("parse servfail: %v", err)
	}
	if hdr.ID != 0x1234 || !hdr.Response || hdr.RCode != dnsmessage.RCodeServerFailure {
		t.Errorf("unexpected servfail header: %+v", hdr)
	}
}

func TestExtractAnswerIPsMixedAAAAUnmap(t *testing.T) {
	name := dnsmessage.MustNewName("mixed.example.")
	resp := dnsmessage.Message{
		Header: dnsmessage.Header{ID: 0x4321, Response: true},
		Questions: []dnsmessage.Question{{
			Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET,
		}},
		Answers: []dnsmessage.Resource{
			{
				Header: dnsmessage.ResourceHeader{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 120},
				Body:   &dnsmessage.AResource{A: netip.MustParseAddr("10.0.0.1").As4()},
			},
			{
				Header: dnsmessage.ResourceHeader{Name: name, Type: dnsmessage.TypeAAAA, Class: dnsmessage.ClassINET, TTL: 45},
				Body:   &dnsmessage.AAAAResource{AAAA: netip.MustParseAddr("fd00::1").As16()},
			},
			{
				// 4-in-6 AAAA must be unmapped to plain IPv4 and kept distinct.
				Header: dnsmessage.ResourceHeader{Name: name, Type: dnsmessage.TypeAAAA, Class: dnsmessage.ClassINET, TTL: 90},
				Body:   &dnsmessage.AAAAResource{AAAA: netip.MustParseAddr("::ffff:10.0.0.2").As16()},
			},
			{
				// Duplicate of the first A and second AAAA records (dedup).
				Header: dnsmessage.ResourceHeader{Name: name, Type: dnsmessage.TypeAAAA, Class: dnsmessage.ClassINET, TTL: 200},
				Body:   &dnsmessage.AAAAResource{AAAA: netip.MustParseAddr("fd00::1").As16()},
			},
		},
	}
	pkt, err := resp.Pack()
	if err != nil {
		t.Fatalf("Pack mixed response: %v", err)
	}
	ips, ttl, err := ExtractAnswerIPs(pkt)
	if err != nil {
		t.Fatalf("ExtractAnswerIPs: %v", err)
	}
	want := []string{"10.0.0.1", "fd00::1", "10.0.0.2"}
	if len(ips) != len(want) {
		t.Fatalf("ips = %v, want %v", ips, want)
	}
	for i, w := range want {
		if ips[i].String() != w {
			t.Errorf("ips[%d] = %v, want %s", i, ips[i], w)
		}
		if ips[i].Is4In6() {
			t.Errorf("ips[%d] = %v is still 4-in-6", i, ips[i])
		}
	}
	if ttl != 45 {
		t.Errorf("min TTL = %d, want 45", ttl)
	}
}
