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

type Key struct {
	raw [32]byte
}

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

func (k Key) Bytes() []byte {
	out := make([]byte, 32)
	copy(out, k.raw[:])
	return out
}

func (k Key) String() string { return base64.StdEncoding.EncodeToString(k.raw[:]) }

func (k Key) IsZero() bool { return k.raw == [32]byte{} }

const (
	MTUMin = 1280
	MTUMax = 9000
)

type MTU int

const DefaultMTU MTU = 1420

func NewMTU(n int) (MTU, error) {
	if n < MTUMin || n > MTUMax {
		return 0, fmt.Errorf("%w: %d is outside %d-%d", ErrInvalidMTU, n, MTUMin, MTUMax)
	}
	return MTU(n), nil
}

func (m MTU) Int() int { return int(m) }

type Port uint16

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

func (p Port) Uint16() uint16 { return uint16(p) }

type Endpoint struct {
	Host    string
	Port    Port
	Scheme  string
	URLPath string
}

const (
	SchemeTLS   = "tls"
	SchemeHTTPS = "https"
)

const DefaultDoHPath = "/dns-query"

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

func (e Endpoint) Addr() string {
	return net.JoinHostPort(e.Host, strconv.Itoa(int(e.Port)))
}

func (e Endpoint) String() string { return e.Addr() }

func (e Endpoint) IsZero() bool { return e.Host == "" && e.Port == 0 }

type Keepalive uint16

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

func (k Keepalive) Seconds() int { return int(k) }

func (k Keepalive) Uint16() uint16 { return uint16(k) }

type ProcessName string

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

func (p ProcessName) String() string { return string(p) }

type Carrier string

const (
	CarrierAuto      Carrier = "auto"
	CarrierKernel    Carrier = "kernel"
	CarrierUserspace Carrier = "userspace"
)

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

func (c Carrier) String() string { return string(c) }

type Mode string

const (
	ModeClient Mode = "client"
	ModeServer Mode = "server"
)

func ParseMode(s string) (Mode, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "client":
		return ModeClient, nil
	case "server":
		return ModeServer, nil
	}
	return "", fmt.Errorf("%w: %q (want client or server)", ErrInvalidMode, s)
}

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

type ServerConfig struct {
	Egress         string
	UpstreamDNS    []Endpoint
	DNSSuffix      string
	PublicEndpoint string
	Pool           string
	Coord          *CoordConfig
}

type CoordinatorConfig struct {
	URL                string
	Name               string
	BootstrapTokenFile string
	NodeTokenFile      string
	CacheFile          string
	TLSFingerprint     string
	AdvertiseEndpoints bool
	DirectPeers        bool
}

type RelayPair struct{ A, B string }

type CoordConfig struct {
	Listen              string
	BootstrapTokensFile string
	StateFile           string
	AdminTokenFile      string
	ExposeEndpoints     bool
	DirectPeers         bool
	RelayPairs          []RelayPair
}

type RuleAction string

const (
	ActionDirect RuleAction = "direct"
	ActionTunnel RuleAction = "tunnel"
)

func ParseRuleAction(s string) (RuleAction, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "direct":
		return ActionDirect, nil
	case "tunnel":
		return ActionTunnel, nil
	}
	return "", fmt.Errorf("%w: %q (want direct or tunnel)", ErrInvalidAction, s)
}

func (a RuleAction) String() string { return string(a) }

type DomainPattern struct {
	raw      string
	wildcard bool
}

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

func (d DomainPattern) String() string { return d.raw }

func (d DomainPattern) IsWildcard() bool { return d.wildcard }

func (d DomainPattern) Suffix() string { return strings.TrimPrefix(d.raw, "*.") }

type Protocol string

const (
	ProtocolTCP Protocol = "tcp"
	ProtocolUDP Protocol = "udp"
)

func ParseProtocol(s string) (Protocol, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "tcp":
		return ProtocolTCP, nil
	case "udp":
		return ProtocolUDP, nil
	}
	return "", fmt.Errorf("%w: %q (want tcp or udp)", ErrInvalidProtocol, s)
}

func (p Protocol) String() string { return string(p) }

type PortRange struct {
	Start Port
	End   Port
}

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

func (p PortRange) String() string {
	if p.Start == p.End {
		return strconv.Itoa(int(p.Start))
	}
	return strconv.Itoa(int(p.Start)) + "-" + strconv.Itoa(int(p.End))
}

type DNSConfig struct {
	Listen         Endpoint
	TunnelUpstream []Endpoint
	DirectUpstream []Endpoint
	Redirect       bool
	LocalSuffix    string
	LocalRecords   map[string]netip.Addr
}

type RuleMatch struct {
	Domains         []DomainPattern
	DestinationCIDR PrefixList
	Apps            []ProcessName
	Ports           []PortRange
	Protocol        Protocol
}

type Rule struct {
	Match  RuleMatch
	Action RuleAction
}

type PrefixList []netip.Prefix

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

type HostAlias struct {
	Host     string
	Prefixes PrefixList
}

func (l PrefixList) Prefixes() []netip.Prefix { return slices.Clone([]netip.Prefix(l)) }

func (l PrefixList) Len() int { return len(l) }
