package config

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
)

// Sentinel errors. Callers classify with errors.Is; messages stay
// field-specific so a bad key is never mistaken for a bad endpoint.
var (
	ErrInvalidKey         = errors.New("invalid key")
	ErrInvalidMTU         = errors.New("invalid MTU")
	ErrInvalidPort        = errors.New("invalid port")
	ErrInvalidKeepalive   = errors.New("invalid persistent keepalive")
	ErrInvalidEndpoint    = errors.New("invalid endpoint")
	ErrInvalidPrefix      = errors.New("invalid prefix")
	ErrUnresolvedHost     = errors.New("unresolved host alias")
	ErrInvalidCarrier     = errors.New("invalid carrier")
	ErrInvalidRule        = errors.New("invalid rule")
	ErrInvalidAction      = errors.New("invalid action")
	ErrInvalidDomain      = errors.New("invalid domain")
	ErrInvalidProtocol    = errors.New("invalid protocol")
	ErrInvalidApp         = errors.New("invalid app")
	ErrInvalidDNS         = errors.New("invalid dns")
	ErrInvalidMode        = errors.New("invalid mode")
	ErrInvalidServer      = errors.New("invalid server config")
	ErrInvalidName        = errors.New("invalid peer name")
	ErrInvalidCoordinator = errors.New("invalid coordinator config")
	ErrInvalidCoord       = errors.New("invalid coord config")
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
	return Port(n), nil //nolint:gosec // G115: n is range-checked to 0..65535 above
}

// Uint16 returns p as a plain uint16.
func (p Port) Uint16() uint16 { return uint16(p) }

// Endpoint is a remote peer or DNS upstream address: host (IP literal or DNS
// name) plus port. Scheme is empty for plain UDP/TCP, "tls" for DNS-over-TLS,
// and "https" for DNS-over-HTTPS. URLPath carries the DoH request path.
// Storing the parts, not the "host:port" string, means a mistyped endpoint
// cannot be constructed at all.
type Endpoint struct {
	Host    string
	Port    Port
	Scheme  string
	URLPath string
}

// Supported upstream transport schemes. The empty scheme is plain UDP/TCP.
const (
	SchemeTLS   = "tls"
	SchemeHTTPS = "https"
)

// DefaultDoHPath is the request path used when a DoH endpoint omits one.
const DefaultDoHPath = "/dns-query"

// ParseEndpoint parses "host:port" (IPv6 literals bracketed, per net.JoinHostPort),
// "tls://host:port" or "https://host[:port][/path]".
func ParseEndpoint(s string) (Endpoint, error) {
	if strings.Contains(s, "://") {
		return parseSchemeEndpoint(s)
	}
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

func parseSchemeEndpoint(s string) (Endpoint, error) {
	u, err := url.Parse(s)
	if err != nil {
		return Endpoint{}, fmt.Errorf("%w: %q: %w", ErrInvalidEndpoint, s, err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != SchemeTLS && scheme != SchemeHTTPS {
		return Endpoint{}, fmt.Errorf("%w: %q has unsupported scheme %q (want tls or https)", ErrInvalidEndpoint, s, u.Scheme)
	}
	if u.User != nil || u.Opaque != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return Endpoint{}, fmt.Errorf("%w: %q has unsupported URL components", ErrInvalidEndpoint, s)
	}
	host := u.Hostname()
	if host == "" {
		return Endpoint{}, fmt.Errorf("%w: %q has no host", ErrInvalidEndpoint, s)
	}
	portStr := u.Port()
	var path string
	switch scheme {
	case SchemeTLS:
		if u.Path != "" && u.Path != "/" {
			return Endpoint{}, fmt.Errorf("%w: %q tls endpoint must not carry a path", ErrInvalidEndpoint, s)
		}
		if portStr == "" {
			return Endpoint{}, fmt.Errorf("%w: %q tls endpoint needs an explicit port", ErrInvalidEndpoint, s)
		}
	case SchemeHTTPS:
		if portStr == "" {
			portStr = "443"
		}
		path = u.Path
		if path == "" {
			path = DefaultDoHPath
		}
	}
	p, err := ParsePort(portStr, false)
	if err != nil {
		return Endpoint{}, fmt.Errorf("%w: %w", ErrInvalidEndpoint, err)
	}
	return Endpoint{Host: host, Port: p, Scheme: scheme, URLPath: path}, nil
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

// NewProcessName validates and trims a process name. Letters, digits,
// dot, underscore, hyphen and space are accepted; path separators, control
// characters and shell metacharacters are not.
func NewProcessName(s string) (ProcessName, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", fmt.Errorf("%w: empty process name", ErrInvalidApp)
	}
	for _, r := range s {
		if (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') &&
			r != '.' && r != '_' && r != '-' && r != ' ' {
			return "", fmt.Errorf("%w: %q has an invalid character %q", ErrInvalidApp, s, r)
		}
	}
	return ProcessName(s), nil
}

// String returns the name.
func (p ProcessName) String() string { return string(p) }

// Carrier selects which WireGuard implementation carries the data plane.
type Carrier string

// The three carrier values. Auto keeps today's behaviour: the platform
// default (userspace wireguard-go; Linux may pick kernel when available).
const (
	CarrierAuto      Carrier = "auto"
	CarrierKernel    Carrier = "kernel"
	CarrierUserspace Carrier = "userspace"
)

// ParseCarrier validates a carrier keyword (case-insensitive).
func ParseCarrier(s string) (Carrier, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "auto":
		return CarrierAuto, nil
	case "kernel":
		return CarrierKernel, nil
	case "userspace":
		return CarrierUserspace, nil
	}
	return "", fmt.Errorf("%w: %q (want auto, kernel or userspace)", ErrInvalidCarrier, s)
}

// String returns the carrier keyword.
func (c Carrier) String() string { return string(c) }

// Mode selects client or server behaviour for a config. The zero value is
// ModeClient so configs built before modes existed keep client semantics.
type Mode string

// The two config modes.
const (
	ModeClient Mode = "client"
	ModeServer Mode = "server"
)

// ParseMode validates a mode keyword (case-insensitive).
func ParseMode(s string) (Mode, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "client":
		return ModeClient, nil
	case "server":
		return ModeServer, nil
	}
	return "", fmt.Errorf("%w: %q (want client or server)", ErrInvalidMode, s)
}

// normalizePeerName trims and lower-cases a peer short name, then validates
// it as a single DNS label: letters, digits and hyphens, 1-63 characters,
// no leading or trailing hyphen.
func normalizePeerName(s string) (string, error) {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "" {
		return "", fmt.Errorf("%w: empty peer name", ErrInvalidName)
	}
	if len(s) > 63 {
		return "", fmt.Errorf("%w: %q longer than 63", ErrInvalidName, s)
	}
	for _, r := range s {
		if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' {
			return "", fmt.Errorf("%w: %q has an invalid character %q", ErrInvalidName, s, r)
		}
	}
	if strings.HasPrefix(s, "-") || strings.HasSuffix(s, "-") {
		return "", fmt.Errorf("%w: %q starts or ends with a hyphen", ErrInvalidName, s)
	}
	return s, nil
}

// normalizeDNSSuffix trims whitespace and a trailing dot, lower-cases the
// value, and validates it as dot-separated DNS labels: letters, digits and
// hyphens, no empty labels, each label 1-63 characters.
func normalizeDNSSuffix(s string) (string, error) {
	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.TrimSuffix(s, ".")
	if s == "" {
		return "", fmt.Errorf("%w: empty dns suffix", ErrInvalidDomain)
	}
	for _, label := range strings.Split(s, ".") {
		if label == "" {
			return "", fmt.Errorf("%w: %q has an empty label", ErrInvalidDomain, s)
		}
		if len(label) > 63 {
			return "", fmt.Errorf("%w: %q label longer than 63", ErrInvalidDomain, s)
		}
		for _, r := range label {
			if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' {
				return "", fmt.Errorf("%w: %q has an invalid character %q", ErrInvalidDomain, s, r)
			}
		}
	}
	return s, nil
}

// ServerConfig carries the fields only a server (egress node) config uses.
// It is nil in client mode.
type ServerConfig struct {
	// Egress is the outbound interface name masquerade applies to.
	Egress string
	// UpstreamDNS is where non-authoritative queries are forwarded.
	UpstreamDNS []Endpoint
	// DNSSuffix is the authoritative zone suffix (e.g. "woobeat").
	DNSSuffix string
	// PublicEndpoint is the WireGuard endpoint clients dial.
	PublicEndpoint string
	// Pool is the optional IPv4 address pool for coordinator-assigned nodes.
	Pool string
	// Coord holds the optional coordinator listener settings.
	Coord *CoordConfig
}

// CoordinatorConfig carries the fields a client coordinator config uses.
type CoordinatorConfig struct {
	URL                string
	Name               string
	BootstrapTokenFile string
	NodeTokenFile      string
	CacheFile          string
	TLSFingerprint     string
	// AdvertiseEndpoints opts in to reporting this node's candidate endpoints.
	AdvertiseEndpoints bool
	// DirectPeers opts in to establishing direct LAN connections to peers
	// whose endpoints the snapshot authorizes (server direct-peers).
	DirectPeers bool
}

// RelayPair is an unordered pair of normalized node names (A < B).
type RelayPair struct{ A, B string }

// CoordConfig carries the fields a server coordinator listener uses.
type CoordConfig struct {
	Listen              string
	BootstrapTokensFile string
	StateFile           string
	// AdminTokenFile optionally points at a file holding administrator
	// tokens (one per line) for the coordinator management endpoints.
	// Empty disables those endpoints (they respond 404).
	AdminTokenFile string
	// ExposeEndpoints opts in to including stored node endpoints in snapshots.
	ExposeEndpoints bool
	// DirectPeers authorizes clients to establish direct connections;
	// snapshots carry DirectPeers=true only when this is enabled.
	DirectPeers bool
	// RelayPairs is an unordered node-name pair whitelist for hub relay
	// between clients through this server. Empty (the default) disables
	// hub relay: no client-to-client forwarding is allowed.
	RelayPairs []RelayPair
}

// RuleAction is what a matched rule does with the traffic.
type RuleAction string

// The two rule actions.
const (
	ActionDirect RuleAction = "direct"
	ActionTunnel RuleAction = "tunnel"
)

// ParseRuleAction validates a rule action keyword (case-insensitive).
func ParseRuleAction(s string) (RuleAction, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "direct":
		return ActionDirect, nil
	case "tunnel":
		return ActionTunnel, nil
	}
	return "", fmt.Errorf("%w: %q (want direct or tunnel)", ErrInvalidAction, s)
}

// String returns the action keyword.
func (a RuleAction) String() string { return string(a) }

// DomainPattern is a lower-cased domain or a "*.suffix" wildcard. A
// wildcard matches the suffix and any sub-domain of it; it never matches a
// bare suffix-less name (that is what the exact form is for).
type DomainPattern struct {
	raw      string
	wildcard bool
}

// ParseDomainPattern validates and normalises a domain pattern: letters,
// digits, hyphens and dots only, no empty labels, an optional single
// leading "*." wildcard, and a trailing dot stripped.
func ParseDomainPattern(s string) (DomainPattern, error) {
	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.TrimSuffix(s, ".")
	if s == "" {
		return DomainPattern{}, fmt.Errorf("%w: empty domain", ErrInvalidDomain)
	}
	wild := false
	if strings.HasPrefix(s, "*.") {
		wild = true
		s = s[2:]
	}
	if s == "" {
		return DomainPattern{}, fmt.Errorf("%w: %q has no suffix after the wildcard", ErrInvalidDomain, s)
	}
	for _, label := range strings.Split(s, ".") {
		if label == "" {
			return DomainPattern{}, fmt.Errorf("%w: %q has an empty label", ErrInvalidDomain, s)
		}
		if len(label) > 63 {
			return DomainPattern{}, fmt.Errorf("%w: %q label longer than 63", ErrInvalidDomain, s)
		}
		for _, r := range label {
			if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' {
				return DomainPattern{}, fmt.Errorf("%w: %q has an invalid character %q", ErrInvalidDomain, s, r)
			}
		}
		if strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return DomainPattern{}, fmt.Errorf("%w: %q label starts or ends with a hyphen", ErrInvalidDomain, s)
		}
	}
	raw := s
	if wild {
		raw = "*." + s
	}
	return DomainPattern{raw: raw, wildcard: wild}, nil
}

// String returns the normalised pattern.
func (d DomainPattern) String() string { return d.raw }

// IsWildcard reports whether the pattern is a "*.suffix" form.
func (d DomainPattern) IsWildcard() bool { return d.wildcard }

// Suffix returns the domain suffix without the "*." prefix.
func (d DomainPattern) Suffix() string { return strings.TrimPrefix(d.raw, "*.") }

// Protocol is an L4 protocol a rule can match.
type Protocol string

// The two protocols rules can match.
const (
	ProtocolTCP Protocol = "tcp"
	ProtocolUDP Protocol = "udp"
)

// ParseProtocol validates a protocol keyword (case-insensitive).
func ParseProtocol(s string) (Protocol, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "tcp":
		return ProtocolTCP, nil
	case "udp":
		return ProtocolUDP, nil
	}
	return "", fmt.Errorf("%w: %q (want tcp or udp)", ErrInvalidProtocol, s)
}

// String returns the protocol keyword.
func (p Protocol) String() string { return string(p) }

// PortRange is an inclusive port range; Start == End for a single port.
type PortRange struct {
	Start Port
	End   Port
}

// ParsePortRange parses "80" or "8000-8080" into an inclusive range.
func ParsePortRange(s string) (PortRange, error) {
	lo, hi, hasDash := strings.Cut(s, "-")
	start, err := ParsePort(lo, false)
	if err != nil {
		return PortRange{}, fmt.Errorf("%w: %q is not a port or lo-hi range", ErrInvalidPort, s)
	}
	if !hasDash {
		return PortRange{Start: start, End: start}, nil
	}
	end, err := ParsePort(hi, false)
	if err != nil || end < start {
		return PortRange{}, fmt.Errorf("%w: %q is not a port or lo-hi range", ErrInvalidPort, s)
	}
	return PortRange{Start: start, End: end}, nil
}

// String renders the range as written.
func (p PortRange) String() string {
	if p.Start == p.End {
		return strconv.Itoa(int(p.Start))
	}
	return strconv.Itoa(int(p.Start)) + "-" + strconv.Itoa(int(p.End))
}

// DNSConfig is the split-DNS forwarder configuration.
type DNSConfig struct {
	// Listen is where the local forwarder answers queries.
	Listen Endpoint
	// TunnelUpstream answers names whose rule action is tunnel.
	TunnelUpstream []Endpoint
	// DirectUpstream answers names whose rule action is direct.
	DirectUpstream []Endpoint
	// Redirect installs an nftables NAT rule that captures port-53 traffic
	// that would otherwise bypass the forwarder.
	Redirect bool
	// LocalSuffix enables local authoritative answers under this suffix.
	LocalSuffix string
	// LocalRecords maps short names (or FQDNs) under LocalSuffix to addresses
	// answered locally without forwarding.
	LocalRecords map[string]netip.Addr
}

// RuleMatch is the "match" mapping of one rule. Every dimension is a list
// (OR inside a dimension); a rule with several dimensions ANDs them.
type RuleMatch struct {
	Domains         []DomainPattern
	DestinationCIDR PrefixList
	Apps            []ProcessName
	Ports           []PortRange
	Protocol        Protocol
}

// Rule is one first-match-wins entry of the top-level rules list.
type Rule struct {
	Match  RuleMatch
	Action RuleAction
}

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
		if p.Addr().Is4In6() {
			bits := p.Bits() - 96
			if bits < 0 || bits > 32 {
				return nil, fmt.Errorf("%w: %q", ErrInvalidPrefix, p)
			}
			p = netip.PrefixFrom(p.Addr().Unmap(), bits).Masked()
		} else {
			p = p.Masked()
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
			bits := p.Bits() - 96
			if bits < 0 || bits > 32 {
				return nil, fmt.Errorf("%w: %q", ErrInvalidPrefix, p)
			}
			p = netip.PrefixFrom(p.Addr().Unmap(), bits)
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
