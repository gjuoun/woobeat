package config

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// Sentinel errors. Callers classify with errors.Is; messages stay
// field-specific so a bad key is never mistaken for a bad endpoint.
var (
	ErrInvalidKey       = errors.New("invalid key")
	ErrInvalidMTU       = errors.New("invalid MTU")
	ErrInvalidPort      = errors.New("invalid port")
	ErrInvalidKeepalive = errors.New("invalid persistent keepalive")
	ErrInvalidEndpoint  = errors.New("invalid endpoint")
	ErrInvalidPrefix    = errors.New("invalid prefix")
	ErrUnresolvedHost   = errors.New("unresolved host alias")
)

// Key is a 32-byte WireGuard key held in its wire form but rendered as the
// base64 text the config format writes.
type Key struct {
	raw [32]byte
}

// UnmarshalText decodes a base64 32-byte key.
func (k *Key) UnmarshalText(text []byte) error {
	s := strings.TrimSpace(string(text))
	raw, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return fmt.Errorf("%w: not base64: %w", ErrInvalidKey, err)
	}
	if len(raw) != 32 {
		return fmt.Errorf("%w: want 32 bytes, got %d", ErrInvalidKey, len(raw))
	}
	copy(k.raw[:], raw)
	return nil
}

// Bytes returns the raw key material.
func (k Key) Bytes() []byte {
	out := make([]byte, 32)
	copy(out, k.raw[:])
	return out
}

// String renders the key as base64.
func (k Key) String() string { return base64.StdEncoding.EncodeToString(k.raw[:]) }

// IsZero reports whether the key was never set.
func (k Key) IsZero() bool { return k.raw == [32]byte{} }

// MTURange is inclusive on both ends.
const (
	MTUMin = 1280
	MTUMax = 9000
)

// MTU is an Ethernet-style frame size. The zero value is invalid by design:
// a Config must be built through Parse or NewMTU, never assembled from
// literals, so "unset MTU" cannot silently reach the TUN layer.
type MTU int

// DefaultMTU is the WireGuard default when [Interface] omits MTU.
const DefaultMTU MTU = 1420

// NewMTU validates n against MTUMin..MTUMax.
func NewMTU(n int) (MTU, error) {
	if n < MTUMin || n > MTUMax {
		return 0, fmt.Errorf("%w: %d is outside %d-%d", ErrInvalidMTU, n, MTUMin, MTUMax)
	}
	return MTU(n), nil
}

// Int returns mtu as a plain int for OS APIs that take one.
func (m MTU) Int() int { return int(m) }

// Port is a UDP port. Zero is a legal value only where the docs say so
// (ListenPort: "let the kernel choose"); endpoint ports must be non-zero
// and are validated by ParseEndpoint.
type Port uint16

// ParsePort parses s as a decimal port in [min, 65535]. Port 0 is accepted
// only when allowZero is true.
func ParsePort(s string, allowZero bool) (Port, error) {
	n, err := strconv.Atoi(s)
	if err != nil {
		return 0, fmt.Errorf("%w: %q is not a number", ErrInvalidPort, s)
	}
	lo := 0
	if !allowZero {
		lo = 1
	}
	if n < lo || n > 65535 {
		return 0, fmt.Errorf("%w: %d is outside %d-65535", ErrInvalidPort, n, lo)
	}
	return Port(n), nil
}

// Uint16 returns p as a plain uint16.
func (p Port) Uint16() uint16 { return uint16(p) }

// Endpoint is a remote peer address: host (IP literal or DNS name) plus port.
// Storing the parts, not the "host:port" string, means a mistyped endpoint
// cannot be constructed at all.
type Endpoint struct {
	Host string
	Port Port
}

// ParseEndpoint parses "host:port" (IPv6 literals bracketed, per net.JoinHostPort).
func ParseEndpoint(s string) (Endpoint, error) {
	host, portStr, err := net.SplitHostPort(s)
	if err != nil {
		return Endpoint{}, fmt.Errorf("%w: %q is not host:port: %w", ErrInvalidEndpoint, s, err)
	}
	if host == "" {
		return Endpoint{}, fmt.Errorf("%w: %q has no host", ErrInvalidEndpoint, s)
	}
	p, err := ParsePort(portStr, false)
	if err != nil {
		return Endpoint{}, fmt.Errorf("%w: %w", ErrInvalidEndpoint, err)
	}
	return Endpoint{Host: host, Port: p}, nil
}

// Addr returns the "host:port" wire form wireguard-go's UAPI expects.
func (e Endpoint) Addr() string {
	return net.JoinHostPort(e.Host, strconv.Itoa(int(e.Port)))
}

// String renders Addr.
func (e Endpoint) String() string { return e.Addr() }

// IsZero reports whether no endpoint was set (only meaningful for the
// optional Peer.Endpoint).
func (e Endpoint) IsZero() bool { return e.Host == "" && e.Port == 0 }

// Keepalive is the peer persistent-keepalive interval in seconds.
type Keepalive uint16

// ParseKeepalive parses "off" or seconds in [0, 65535].
func ParseKeepalive(s string) (Keepalive, error) {
	if strings.EqualFold(s, "off") {
		return 0, nil
	}
	p, err := ParsePort(s, true)
	if err != nil {
		return 0, fmt.Errorf("%w: %w", ErrInvalidKeepalive, err)
	}
	return Keepalive(p), nil
}

// Seconds returns k as an int.
func (k Keepalive) Seconds() int { return int(k) }

// Uint16 returns k as a plain uint16.
func (k Keepalive) Uint16() uint16 { return uint16(k) }

// ProcessName is an OS process name for per-app routing ("chrome.exe",
// "Safari"). Empty is invalid; matchers must treat it via NewProcessName.
type ProcessName string

// NewProcessName validates and trims a process name.
func NewProcessName(s string) (ProcessName, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", errors.New("empty process name")
	}
	return ProcessName(s), nil
}

// String returns the name.
func (p ProcessName) String() string { return string(p) }

// PrefixList is a validated, masked, de-duplicated set of CIDRs. Peer and
// interface-config CIDRs are stored in this type after parsing, so the
// rest of the program can trust them without re-validation.
type PrefixList []netip.Prefix

// NewPrefixList validates and masks raw prefixes. An empty result is an
// error: "no routes" must be an explicit choice, not a parse accident.
func NewPrefixList(raw []netip.Prefix) (PrefixList, error) {
	if len(raw) == 0 {
		return nil, fmt.Errorf("%w: no CIDR given", ErrInvalidPrefix)
	}
	out := make(PrefixList, 0, len(raw))
	seen := make(map[netip.Prefix]struct{}, len(raw))
	for _, p := range raw {
		if !p.IsValid() {
			return nil, fmt.Errorf("%w: %q", ErrInvalidPrefix, p)
		}
		p = p.Masked()
		if p.Addr().Is4In6() {
			p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits())
		}
		if _, dup := seen[p]; dup {
			continue
		}
		seen[p] = struct{}{}
		out = append(out, p)
	}
	return out, nil
}

// NewAddressList validates interface address prefixes without masking host
// bits: an interface address like 10.191.0.2/24 must keep its host part,
// unlike AllowedIPs routes which are network addresses.
func NewAddressList(raw []netip.Prefix) (PrefixList, error) {
	if len(raw) == 0 {
		return nil, fmt.Errorf("%w: no address given", ErrInvalidPrefix)
	}
	out := make(PrefixList, 0, len(raw))
	seen := make(map[netip.Prefix]struct{}, len(raw))
	for _, p := range raw {
		if !p.IsValid() {
			return nil, fmt.Errorf("%w: %q", ErrInvalidPrefix, p)
		}
		if p.Addr().Is4In6() {
			p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits())
		}
		if _, dup := seen[p]; dup {
			continue
		}
		seen[p] = struct{}{}
		out = append(out, p)
	}
	return out, nil
}

// HostAlias remembers an allowed-ips entry that was a host name: the raw
// text exactly as written, plus the prefixes its parse-time resolution
// produced. The raw alias is kept so a future re-resolution loop can
// refresh the set without re-reading the file.
type HostAlias struct {
	Host     string
	Prefixes PrefixList
}

// Prefixes returns a copy of the underlying prefixes. The list is meant to
// be immutable after construction; returning a copy means a caller cannot
// mutate the stored prefixes through the returned slice, matching what
// rules.RuleSet.Prefixes already does.
func (l PrefixList) Prefixes() []netip.Prefix { return slices.Clone([]netip.Prefix(l)) }

// Len reports how many prefixes the list holds.
func (l PrefixList) Len() int { return len(l) }
