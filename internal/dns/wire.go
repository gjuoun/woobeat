// Package dns implements a lightweight split-DNS UDP/TCP forwarder that routes
// queries according to rules.Engine and invokes a pre-reply IPObserver hook so
// dynamic kernel sets/routes are populated before the client sends its first packet.
package dns

import (
	"fmt"
	"net/netip"
	"strings"

	"golang.org/x/net/dns/dnsmessage"
)

// ParseQuery parses a DNS query wire packet and returns the normalised
// lowercase QNAME (without trailing dot), QTYPE, and message ID.
func ParseQuery(pkt []byte) (qname string, qtype dnsmessage.Type, id uint16, err error) {
	var p dnsmessage.Parser
	hdr, err := p.Start(pkt)
	if err != nil {
		return "", 0, 0, fmt.Errorf("dns header: %w", err)
	}
	q, err := p.Question()
	if err != nil {
		return "", 0, hdr.ID, fmt.Errorf("dns question: %w", err)
	}
	name := strings.ToLower(strings.TrimSuffix(q.Name.String(), "."))
	return name, q.Type, hdr.ID, nil
}

// ExtractAnswerIPs parses a DNS response wire packet and returns all unique
// A/AAAA answer addresses together with the minimum answer TTL in seconds.
func ExtractAnswerIPs(pkt []byte) ([]netip.Addr, uint32, error) {
	var p dnsmessage.Parser
	if _, err := p.Start(pkt); err != nil {
		return nil, 0, fmt.Errorf("dns reply header: %w", err)
	}
	if err := p.SkipAllQuestions(); err != nil {
		return nil, 0, fmt.Errorf("dns reply questions: %w", err)
	}
	var (
		ips    []netip.Addr
		seen   = make(map[netip.Addr]struct{})
		minTTL uint32
		hasTTL bool
	)
	for {
		hdr, err := p.AnswerHeader()
		if err == dnsmessage.ErrSectionDone {
			break
		}
		if err != nil {
			return ips, minTTL, fmt.Errorf("dns answer header: %w", err)
		}
		switch hdr.Type {
		case dnsmessage.TypeA:
			r, err := p.AResource()
			if err != nil {
				return ips, minTTL, fmt.Errorf("dns A record: %w", err)
			}
			addr := netip.AddrFrom4(r.A)
			if _, dup := seen[addr]; !dup {
				seen[addr] = struct{}{}
				ips = append(ips, addr)
			}
			if !hasTTL || hdr.TTL < minTTL {
				minTTL = hdr.TTL
				hasTTL = true
			}
		case dnsmessage.TypeAAAA:
			r, err := p.AAAAResource()
			if err != nil {
				return ips, minTTL, fmt.Errorf("dns AAAA record: %w", err)
			}
			addr := netip.AddrFrom16(r.AAAA).Unmap()
			if _, dup := seen[addr]; !dup {
				seen[addr] = struct{}{}
				ips = append(ips, addr)
			}
			if !hasTTL || hdr.TTL < minTTL {
				minTTL = hdr.TTL
				hasTTL = true
			}
		default:
			if err := p.SkipAnswer(); err != nil {
				return ips, minTTL, fmt.Errorf("dns skip answer: %w", err)
			}
		}
	}
	return ips, minTTL, nil
}

// BuildServFail builds a minimal SERVFAIL response matching query's ID and question.
func BuildServFail(query []byte) ([]byte, error) {
	var p dnsmessage.Parser
	hdr, err := p.Start(query)
	if err != nil {
		return nil, err
	}
	resp := dnsmessage.Message{
		Header: dnsmessage.Header{
			ID:                 hdr.ID,
			Response:           true,
			RecursionDesired:   hdr.RecursionDesired,
			RecursionAvailable: true,
			RCode:              dnsmessage.RCodeServerFailure,
		},
	}
	if q, err := p.Question(); err == nil {
		resp.Questions = []dnsmessage.Question{q}
	}
	return resp.Pack()
}
