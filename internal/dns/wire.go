// Package dns implements a lightweight split-DNS UDP/TCP forwarder that routes
// queries according to rules.Engine and invokes a pre-reply IPObserver hook so
// dynamic kernel sets/routes are populated before the client sends its first packet.
package dns

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"golang.org/x/net/dns/dnsmessage"
)

// parsedQuery is the normalised result of ParseQuery, carried from the UDP
// fast path to the worker so a forwarded query is parsed once.
type parsedQuery struct {
	qname string
	qtype dnsmessage.Type
	qid   uint16
}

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
	_, ips, minTTL, err := extractAnswerIPs(pkt)
	return ips, minTTL, err
}

// extractAnswerIPs is ExtractAnswerIPs also returning the reply header RCode so
// the split-DNS miss path can share one parse between the observer and the
// cache decision instead of unpacking the reply twice.
func extractAnswerIPs(pkt []byte) (rcode dnsmessage.RCode, ips []netip.Addr, minTTL uint32, err error) {
	var p dnsmessage.Parser
	hdr, err := p.Start(pkt)
	if err != nil {
		return 0, nil, 0, fmt.Errorf("dns reply header: %w", err)
	}
	rcode = hdr.RCode
	if err := p.SkipAllQuestions(); err != nil {
		return rcode, nil, 0, fmt.Errorf("dns reply questions: %w", err)
	}
	var (
		seen   = make(map[netip.Addr]struct{})
		hasTTL bool
	)
	for {
		ahdr, err := p.AnswerHeader()
		if errors.Is(err, dnsmessage.ErrSectionDone) {
			break
		}
		if err != nil {
			return rcode, ips, minTTL, fmt.Errorf("dns answer header: %w", err)
		}
		switch ahdr.Type {
		case dnsmessage.TypeA:
			r, err := p.AResource()
			if err != nil {
				return rcode, ips, minTTL, fmt.Errorf("dns A record: %w", err)
			}
			addr := netip.AddrFrom4(r.A)
			if _, dup := seen[addr]; !dup {
				seen[addr] = struct{}{}
				ips = append(ips, addr)
			}
			if !hasTTL || ahdr.TTL < minTTL {
				minTTL = ahdr.TTL
				hasTTL = true
			}
		case dnsmessage.TypeAAAA:
			r, err := p.AAAAResource()
			if err != nil {
				return rcode, ips, minTTL, fmt.Errorf("dns AAAA record: %w", err)
			}
			addr := netip.AddrFrom16(r.AAAA).Unmap()
			if _, dup := seen[addr]; !dup {
				seen[addr] = struct{}{}
				ips = append(ips, addr)
			}
			if !hasTTL || ahdr.TTL < minTTL {
				minTTL = ahdr.TTL
				hasTTL = true
			}
		default:
			if err := p.SkipAnswer(); err != nil {
				return rcode, ips, minTTL, fmt.Errorf("dns skip answer: %w", err)
			}
		}
	}
	return rcode, ips, minTTL, nil
}

// isTruncated reports whether a DNS response carries the TC truncation bit.
func isTruncated(pkt []byte) bool {
	var p dnsmessage.Parser
	hdr, err := p.Start(pkt)
	return err == nil && hdr.Truncated
}

// newResponse parses query and returns a response skeleton echoing its ID,
// recursion flags and first question (when present).
func newResponse(query []byte, rcode dnsmessage.RCode) (dnsmessage.Message, error) {
	var p dnsmessage.Parser
	hdr, err := p.Start(query)
	if err != nil {
		return dnsmessage.Message{}, err
	}
	resp := dnsmessage.Message{
		Header: dnsmessage.Header{
			ID:                 hdr.ID,
			Response:           true,
			RecursionDesired:   hdr.RecursionDesired,
			RecursionAvailable: true,
			RCode:              rcode,
		},
	}
	if q, err := p.Question(); err == nil {
		resp.Questions = []dnsmessage.Question{q}
	}
	return resp, nil
}

// BuildServFail builds a minimal SERVFAIL response matching query's ID and question.
func BuildServFail(query []byte) ([]byte, error) {
	return buildServFailInto(query, nil)
}

func buildServFailInto(query, dst []byte) ([]byte, error) {
	resp, err := newResponse(query, dnsmessage.RCodeServerFailure)
	if err != nil {
		return nil, err
	}
	return packResponse(resp, dst)
}

// BuildAnswer builds an authoritative answer for query carrying addr with the
// given TTL. A/AAAA records are emitted according to the query QTYPE; a
// mismatched address family or unsupported QTYPE yields an empty NOERROR reply.
func BuildAnswer(query []byte, addr netip.Addr, ttl uint32) ([]byte, error) {
	return buildAnswerInto(query, addr, ttl, nil)
}

func buildAnswerInto(query []byte, addr netip.Addr, ttl uint32, dst []byte) ([]byte, error) {
	resp, err := newResponse(query, dnsmessage.RCodeSuccess)
	if err != nil {
		return nil, err
	}
	if len(resp.Questions) == 1 {
		q := resp.Questions[0]
		addr = addr.Unmap()
		switch {
		case q.Type == dnsmessage.TypeA && addr.Is4():
			resp.Answers = []dnsmessage.Resource{{
				Header: dnsmessage.ResourceHeader{
					Name:  q.Name,
					Type:  dnsmessage.TypeA,
					Class: dnsmessage.ClassINET,
					TTL:   ttl,
				},
				Body: &dnsmessage.AResource{A: addr.As4()},
			}}
		case q.Type == dnsmessage.TypeAAAA && addr.Is6():
			resp.Answers = []dnsmessage.Resource{{
				Header: dnsmessage.ResourceHeader{
					Name:  q.Name,
					Type:  dnsmessage.TypeAAAA,
					Class: dnsmessage.ClassINET,
					TTL:   ttl,
				},
				Body: &dnsmessage.AAAAResource{AAAA: addr.As16()},
			}}
		}
	}
	return packResponse(resp, dst)
}

// BuildNXDomain builds an NXDOMAIN response matching query's ID and question.
func BuildNXDomain(query []byte) ([]byte, error) {
	return buildNXDomainInto(query, nil)
}

func buildNXDomainInto(query, dst []byte) ([]byte, error) {
	resp, err := newResponse(query, dnsmessage.RCodeNameError)
	if err != nil {
		return nil, err
	}
	return packResponse(resp, dst)
}

// BuildNoData builds an empty NOERROR response matching query's ID and question.
func BuildNoData(query []byte) ([]byte, error) {
	return buildNoDataInto(query, nil)
}

func buildNoDataInto(query, dst []byte) ([]byte, error) {
	resp, err := newResponse(query, dnsmessage.RCodeSuccess)
	if err != nil {
		return nil, err
	}
	return packResponse(resp, dst)
}

// packResponse packs resp, reusing dst's capacity when provided. Public Build*
// helpers pass nil and keep using Message.Pack's baseline allocation shape.
func packResponse(resp dnsmessage.Message, dst []byte) ([]byte, error) {
	if dst == nil {
		return resp.Pack()
	}
	return resp.AppendPack(dst[:0])
}
