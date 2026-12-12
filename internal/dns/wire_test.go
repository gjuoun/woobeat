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
