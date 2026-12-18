package config

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// cmdTag marks a YAML scalar whose value is a shell command: at parse time
// the command runs under sh -c (no stdin, a fixed 30s timeout) and its
// stdout, with trailing whitespace trimmed, becomes the field value. Only
// the two secret fields accept it — everywhere else it is a hard error.
const cmdTag = "!command"

// errCommandScope explains the !command whitelist.
var errCommandScope = errors.New("!command is only allowed on interface.private-key and peers[].preshared-key")

// commandTimeout bounds each !command execution. It is a package var so
// tests can shorten it; the shipped value is a fixed 30s by design, not a
// user-configurable knob.
var commandTimeout = 30 * time.Second

// yamlSecret resolves val to a secret value: a plain scalar, or a !command
// scalar whose trimmed stdout becomes the value. Command stdout is never
// echoed — not in errors, not anywhere.
func yamlSecret(val *yaml.Node, path string) (value string, fromCommand bool, err error) {
	if val.Tag != cmdTag {
		if val.Kind != yaml.ScalarNode {
			return "", false, fieldErr(path, val.Line, errors.New("want a scalar"))
		}
		return val.Value, false, nil
	}
	if val.Kind != yaml.ScalarNode {
		return "", false, fieldErr(path, val.Line, errors.New("!command wants a scalar command string"))
	}
	out, err := runCommand(val.Value, path, val.Line)
	if err != nil {
		return "", false, err
	}
	return out, true, nil
}

// runCommand executes cmd via sh -c with no stdin and the fixed
// commandTimeout. On failure the error carries the exit status and a stderr
// summary; stdout is discarded, never reported.
func runCommand(cmd, path string, line int) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), commandTimeout)
	defer cancel()
	c := exec.CommandContext(ctx, "sh", "-c", cmd)
	var stdout, stderr bytes.Buffer
	c.Stdout = &stdout
	c.Stderr = &stderr
	runErr := c.Run()
	if ctx.Err() == context.DeadlineExceeded {
		return "", fieldErr(path, line, fmt.Errorf("!command timed out after %s", commandTimeout))
	}
	if runErr != nil {
		sum := strings.TrimSpace(stderr.String())
		if len(sum) > 160 {
			sum = sum[:160] + "..."
		}
		if sum == "" {
			return "", fieldErr(path, line, fmt.Errorf("!command failed: %w (no stderr output)", runErr))
		}
		return "", fieldErr(path, line, fmt.Errorf("!command failed: %w (stderr: %s)", runErr, sum))
	}
	return strings.TrimRight(stdout.String(), " \t\r\n"), nil
}

// resolveTimeout bounds all host-alias lookups of one parse, shared across
// aliases. A package var so tests can shorten it; the shipped value is a
// fixed 5s, not configurable.
var resolveTimeout = 5 * time.Second

// lookupIP resolves a host name to its addresses. A package var so tests
// swap in a stub instead of betting on the machine's resolver.
var lookupIP = func(ctx context.Context, host string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

// yamlAllowedIPs reads allowed-ips entries: CIDRs (anything containing "/")
// and host aliases (everything else). Aliases are resolved synchronously
// under ctx, expanded to one /32 (IPv6 /128) per address in Addr.Compare
// order, appended to the CIDR pool, and recorded with their raw text kept
// verbatim. A malformed slash-shaped entry is a prefix error, never treated
// as a host name.
func yamlAllowedIPs(ctx context.Context, val *yaml.Node, path string) ([]netip.Prefix, []HostAlias, error) {
	if err := rejectCommand(val, path); err != nil {
		return nil, nil, err
	}
	if val.Kind != yaml.SequenceNode {
		return nil, nil, fieldErr(path, val.Line, errors.New("want a list of CIDRs or host names"))
	}
	var (
		cidrs   []netip.Prefix
		aliases []HostAlias
	)
	for i, el := range val.Content {
		elPath := fmt.Sprintf("%s[%d]", path, i)
		if err := rejectCommand(el, elPath); err != nil {
			return nil, nil, err
		}
		if el.Kind != yaml.ScalarNode || el.Tag != "!!str" {
			return nil, nil, fieldErr(elPath, el.Line, errors.New("want a CIDR or a host name"))
		}
		s := el.Value
		if strings.Contains(s, "/") {
			p, err := netip.ParsePrefix(s)
			if err != nil {
				return nil, nil, fieldErr(elPath, el.Line, fmt.Errorf("%w: %q is not a CIDR (want address/prefix, e.g. 10.191.0.0/24)", ErrInvalidPrefix, s))
			}
			cidrs = append(cidrs, p)
			continue
		}
		ips, err := lookupIP(ctx, s)
		if err != nil || len(ips) == 0 {
			return nil, nil, fieldErr(elPath, el.Line, unresolvedHost(s, err))
		}
		addrs := make([]netip.Addr, 0, len(ips))
		for _, ip := range ips {
			addrs = append(addrs, ip.Unmap())
		}
		slices.SortFunc(addrs, netip.Addr.Compare)
		expanded := make([]netip.Prefix, 0, len(addrs))
		for _, a := range addrs {
			expanded = append(expanded, netip.PrefixFrom(a, a.BitLen()))
		}
		list, err := NewPrefixList(expanded)
		if err != nil {
			return nil, nil, fieldErr(elPath, el.Line, err)
		}
		cidrs = append(cidrs, list...)
		aliases = append(aliases, HostAlias{Host: s, Prefixes: list})
	}
	return cidrs, aliases, nil
}

// unresolvedHost classifies an alias lookup failure. The message never
// contains resolver output beyond the error summary.
func unresolvedHost(host string, err error) error {
	if err == nil {
		return fmt.Errorf("%w %q: the resolver returned no addresses", ErrUnresolvedHost, host)
	}
	return fmt.Errorf("%w %q: %v", ErrUnresolvedHost, host, err)
}

// rejectCommand reports a !command on a field outside the secret whitelist.
func rejectCommand(val *yaml.Node, path string) error {
	if val.Tag == cmdTag {
		return fieldErr(path, val.Line, errCommandScope)
	}
	return nil
}

// ParseYAML parses a YAML client configuration from r.
//
// The schema mirrors Config: an interface mapping (addresses, private-key,
// mtu, listen-port, dns) and a non-empty peers list (public-key,
// preshared-key, endpoint, allowed-ips, keepalive). Every value is routed
// through the package's validated constructors, and every error names the
// YAML path and line it came from, so errors.Is keeps classifying by the
// existing sentinels. Scalar types are strict: integer fields reject quoted
// numbers, and the library's raw "cannot unmarshal" wording never surfaces.
func ParseYAML(r io.Reader) (*Config, error) {
	data, err := io.ReadAll(r)
	if err != nil {
		return nil, err
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, err // yaml.v3 syntax errors already carry "line N"
	}
	root := &doc
	if root.Kind == yaml.DocumentNode && len(root.Content) > 0 {
		root = root.Content[0]
	}
	if root.Kind == 0 {
		return nil, errors.New("empty document: want interface and peers")
	}
	if root.Kind != yaml.MappingNode {
		return nil, fmt.Errorf("line %d: want a mapping at the document root", root.Line)
	}

	cfg := &Config{MTU: DefaultMTU, Carrier: CarrierAuto, Mode: ModeClient}
	// One shared deadline for every host-alias lookup this parse performs.
	ctx, cancel := context.WithTimeout(context.Background(), resolveTimeout)
	defer cancel()
	var haveInterface, havePeers, haveRules bool
	var dnsLine int
	err = walkMapping(root, "", func(key string, keyNode, val *yaml.Node) error {
		switch key {
		case "mode":
			s, err := yamlStr(val, "mode")
			if err != nil {
				return err
			}
			mode, err := ParseMode(s)
			if err != nil {
				return fieldErr("mode", val.Line, err)
			}
			cfg.Mode = mode
		case "server":
			return parseYAMLServer(cfg, val)
		case "coordinator":
			return parseYAMLCoordinator(cfg, val)
		case "interface":
			haveInterface = true
			if val.Kind != yaml.MappingNode {
				return fieldErr("interface", val.Line, errors.New("want a mapping"))
			}
			return parseYAMLInterface(cfg, val)
		case "peers":
			havePeers = true
			return parseYAMLPeers(ctx, cfg, val)
		case "dns":
			dnsLine = val.Line
			return parseYAMLTopDNS(cfg, val)
		case "rules":
			haveRules = true
			return parseYAMLRules(cfg, val)
		default:
			// Keep the client unknown-key wording unchanged.
			return fieldErr(key, keyNode.Line, unknownKeyErr(key, "interface, peers, dns, rules, coordinator, mode, server"))
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if !haveInterface {
		return nil, errors.New("interface: missing required section")
	}
	coordAllowsNoPeers := cfg.Coordinator != nil || (cfg.Server != nil && cfg.Server.Coord != nil)
	if !havePeers && !coordAllowsNoPeers {
		return nil, errors.New("peers: missing required section")
	}
	if havePeers && len(cfg.Peers) == 0 && !coordAllowsNoPeers {
		return nil, errors.New("peers: at least one peer is required")
	}
	if cfg.PrivateKey.IsZero() {
		return nil, fmt.Errorf("interface.private-key: %w: required", ErrInvalidKey)
	}
	if len(cfg.Addresses) > 0 || cfg.Coordinator == nil {
		addrs, err := NewAddressList(cfg.Addresses.Prefixes())
		if err != nil {
			return nil, fmt.Errorf("interface.addresses: %w", err)
		}
		cfg.Addresses = addrs
	}
	if err := validateYAMLMode(cfg, haveRules); err != nil {
		return nil, err
	}
	// A coordinator client may omit both upstreams: applySnapshotToConfig fills
	// tunnel-upstream from the snapshot. Static configs still need one.
	if cfg.DNS != nil && cfg.Coordinator == nil && len(cfg.DNS.TunnelUpstream) == 0 && len(cfg.DNS.DirectUpstream) == 0 {
		return nil, fieldErr("dns", dnsLine, fmt.Errorf("%w: at least one of tunnel-upstream or direct-upstream is required", ErrInvalidDNS))
	}
	for i, r := range cfg.Rules {
		if len(r.Match.Domains) == 0 {
			continue
		}
		if cfg.DNS == nil {
			return nil, fmt.Errorf("rules[%d].match.domain: %w: top-level dns section is required for domain rules", i, ErrInvalidDNS)
		}
		if r.Action == ActionTunnel && len(cfg.DNS.TunnelUpstream) == 0 {
			return nil, fmt.Errorf("dns.tunnel-upstream: %w: required by rules[%d] tunnel domain rule", ErrInvalidDNS, i)
		}
		if r.Action == ActionDirect && len(cfg.DNS.DirectUpstream) == 0 {
			return nil, fmt.Errorf("dns.direct-upstream: %w: required by rules[%d] direct domain rule", ErrInvalidDNS, i)
		}
	}
	return cfg, nil
}

// validateYAMLMode enforces the mode-specific shape after the whole document
// has been walked. Client mode keeps the original client validation; server
// mode requires the egress-node shape and passive, single-host peers.
func validateYAMLMode(cfg *Config, haveRules bool) error {
	if cfg.Coordinator != nil && cfg.Mode == ModeServer {
		return fmt.Errorf("coordinator: %w: coordinator is client-only", ErrInvalidCoordinator)
	}
	if cfg.Mode != ModeServer {
		if cfg.Coordinator != nil {
			if err := validateCoordinator(cfg.Coordinator); err != nil {
				return err
			}
		}
		if cfg.Server != nil {
			return fmt.Errorf("server: %w: section requires mode: server", ErrInvalidServer)
		}
		return nil
	}
	if cfg.Server == nil {
		return fmt.Errorf("server: %w: missing required section in server mode", ErrInvalidServer)
	}
	if strings.TrimSpace(cfg.Server.Egress) == "" {
		return fmt.Errorf("server.egress: %w: required in server mode", ErrInvalidServer)
	}
	if cfg.ListenPort == 0 {
		return fmt.Errorf("interface.listen-port: %w: required in server mode (must be a fixed non-zero port)", ErrInvalidPort)
	}
	if cfg.Carrier != CarrierKernel {
		return fmt.Errorf("interface.carrier: %w: server mode requires explicit carrier: kernel (got %q)", ErrInvalidCarrier, cfg.Carrier)
	}
	if haveRules {
		return fmt.Errorf("rules: %w: not allowed in server mode", ErrInvalidRule)
	}
	if cfg.DNS != nil {
		return fmt.Errorf("dns: %w: not allowed in server mode; use server.upstream-dns", ErrInvalidDNS)
	}
	if err := validateServerCoord(cfg.Server); err != nil {
		return err
	}
	seen := make(map[string]int, len(cfg.Peers))
	for i, p := range cfg.Peers {
		if p.Name == "" {
			return fmt.Errorf("peers[%d].name: %w: required in server mode", i, ErrInvalidName)
		}
		if first, dup := seen[p.Name]; dup {
			return fmt.Errorf("peers[%d].name: %w: duplicate peer name %q (first set at peers[%d])", i, ErrInvalidName, p.Name, first)
		}
		seen[p.Name] = i
		if !p.Endpoint.IsZero() {
			return fmt.Errorf("peers[%d].endpoint: %w: not allowed in server mode (peers are passive)", i, ErrInvalidEndpoint)
		}
		if len(p.AllowedIPs) != 1 || !isHostPrefix(p.AllowedIPs[0]) {
			return fmt.Errorf("peers[%d].allowed-ips: %w: server mode requires exactly one host prefix (/32 or /128)", i, ErrInvalidPrefix)
		}
	}
	return nil
}

// isHostPrefix reports whether p is a single host route after unmapping.
func isHostPrefix(p netip.Prefix) bool {
	if !p.IsValid() {
		return false
	}
	return p.Bits() == p.Addr().Unmap().BitLen()
}

func parseYAMLCoordinator(cfg *Config, m *yaml.Node) error {
	if err := rejectCommand(m, "coordinator"); err != nil {
		return err
	}
	if m.Kind != yaml.MappingNode {
		return fieldErr("coordinator", m.Line, errors.New("want a mapping"))
	}
	c := &CoordinatorConfig{}
	err := walkMapping(m, "coordinator", func(key string, keyNode, val *yaml.Node) error {
		path := "coordinator." + key
		switch key {
		case "url":
			s, err := yamlStr(val, path)
			if err != nil {
				return err
			}
			c.URL = strings.TrimSpace(s)
		case "name":
			s, err := yamlStr(val, path)
			if err != nil {
				return err
			}
			c.Name = s
		case "bootstrap-token-file":
			s, err := yamlStr(val, path)
			if err != nil {
				return err
			}
			c.BootstrapTokenFile = strings.TrimSpace(s)
		case "node-token-file":
			s, err := yamlStr(val, path)
			if err != nil {
				return err
			}
			c.NodeTokenFile = strings.TrimSpace(s)
		case "cache-file":
			s, err := yamlStr(val, path)
			if err != nil {
				return err
			}
			c.CacheFile = strings.TrimSpace(s)
		case "tls-fingerprint":
			s, err := yamlStr(val, path)
			if err != nil {
				return err
			}
			c.TLSFingerprint = strings.TrimSpace(s)
		case "advertise-endpoints":
			if err := rejectCommand(val, path); err != nil {
				return err
			}
			if val.Kind != yaml.ScalarNode || val.Tag != "!!bool" {
				return fieldErr(path, val.Line, fmt.Errorf("%w: want a boolean (true or false)", ErrInvalidCoordinator))
			}
			c.AdvertiseEndpoints = strings.EqualFold(val.Value, "true")
		case "direct-peers":
			if err := rejectCommand(val, path); err != nil {
				return err
			}
			if val.Kind != yaml.ScalarNode || val.Tag != "!!bool" {
				return fieldErr(path, val.Line, fmt.Errorf("%w: want a boolean (true or false)", ErrInvalidCoordinator))
			}
			c.DirectPeers = strings.EqualFold(val.Value, "true")
		default:
			return fieldErr(path, keyNode.Line, unknownKeyErr(key, "url, name, bootstrap-token-file, node-token-file, cache-file, tls-fingerprint, advertise-endpoints, direct-peers"))
		}
		return nil
	})
	if err != nil {
		return err
	}
	cfg.Coordinator = c
	return nil
}

func parseYAMLServerCoord(srv *ServerConfig, m *yaml.Node) error {
	if err := rejectCommand(m, "server.coord"); err != nil {
		return err
	}
	if m.Kind != yaml.MappingNode {
		return fieldErr("server.coord", m.Line, errors.New("want a mapping"))
	}
	cc := &CoordConfig{}
	err := walkMapping(m, "server.coord", func(key string, keyNode, val *yaml.Node) error {
		path := "server.coord." + key
		switch key {
		case "listen":
			s, err := yamlStr(val, path)
			if err != nil {
				return err
			}
			cc.Listen = strings.TrimSpace(s)
		case "bootstrap-tokens-file":
			s, err := yamlStr(val, path)
			if err != nil {
				return err
			}
			cc.BootstrapTokensFile = strings.TrimSpace(s)
		case "state-file":
			s, err := yamlStr(val, path)
			if err != nil {
				return err
			}
			cc.StateFile = strings.TrimSpace(s)
		case "admin-token-file":
			s, err := yamlStr(val, path)
			if err != nil {
				return err
			}
			cc.AdminTokenFile = strings.TrimSpace(s)
		case "expose-endpoints":
			if err := rejectCommand(val, path); err != nil {
				return err
			}
			if val.Kind != yaml.ScalarNode || val.Tag != "!!bool" {
				return fieldErr(path, val.Line, fmt.Errorf("%w: want a boolean (true or false)", ErrInvalidCoord))
			}
			cc.ExposeEndpoints = strings.EqualFold(val.Value, "true")
		case "direct-peers":
			if err := rejectCommand(val, path); err != nil {
				return err
			}
			if val.Kind != yaml.ScalarNode || val.Tag != "!!bool" {
				return fieldErr(path, val.Line, fmt.Errorf("%w: want a boolean (true or false)", ErrInvalidCoord))
			}
			cc.DirectPeers = strings.EqualFold(val.Value, "true")
		case "relay-pairs":
			pairs, err := yamlRelayPairs(val, path)
			if err != nil {
				return err
			}
			cc.RelayPairs = pairs
		default:
			return fieldErr(path, keyNode.Line, unknownKeyErr(key, "listen, bootstrap-tokens-file, state-file, admin-token-file, expose-endpoints, direct-peers, relay-pairs"))
		}
		return nil
	})
	if err != nil {
		return err
	}
	srv.Coord = cc
	return nil
}

// yamlRelayPairs reads server.coord.relay-pairs: a sequence of pairs, each
// pair a sequence of exactly two scalar string node names. Names are
// normalized, each pair is sorted lexicographically, self-pairs are
// rejected, and duplicates (after normalization) are dropped.
func yamlRelayPairs(val *yaml.Node, path string) ([]RelayPair, error) {
	if err := rejectCommand(val, path); err != nil {
		return nil, err
	}
	if val.Kind != yaml.SequenceNode {
		return nil, fieldErr(path, val.Line, fmt.Errorf("%w: want a list of node name pairs", ErrInvalidCoord))
	}
	var pairs []RelayPair
	seen := make(map[RelayPair]bool, len(val.Content))
	for i, el := range val.Content {
		elPath := fmt.Sprintf("%s[%d]", path, i)
		if err := rejectCommand(el, elPath); err != nil {
			return nil, err
		}
		if el.Kind != yaml.SequenceNode {
			return nil, fieldErr(elPath, el.Line, fmt.Errorf("%w: want a pair of node names", ErrInvalidCoord))
		}
		if len(el.Content) != 2 {
			return nil, fieldErr(elPath, el.Line, fmt.Errorf("%w: want a pair of exactly 2 node names, got %d", ErrInvalidCoord, len(el.Content)))
		}
		names := make([]string, 0, 2)
		for j, nameNode := range el.Content {
			namePath := fmt.Sprintf("%s[%d]", elPath, j)
			if err := rejectCommand(nameNode, namePath); err != nil {
				return nil, err
			}
			if nameNode.Kind != yaml.ScalarNode || nameNode.Tag != "!!str" {
				return nil, fieldErr(namePath, nameNode.Line, fmt.Errorf("%w: want a node name string", ErrInvalidCoord))
			}
			name, err := normalizePeerName(nameNode.Value)
			if err != nil {
				return nil, fieldErr(namePath, nameNode.Line, fmt.Errorf("%w: %w", ErrInvalidCoord, err))
			}
			names = append(names, name)
		}
		a, b := names[0], names[1]
		if a == b {
			return nil, fieldErr(elPath, el.Line, fmt.Errorf("%w: relay pair %q pairs a node with itself", ErrInvalidCoord, a))
		}
		if b < a {
			a, b = b, a
		}
		pair := RelayPair{A: a, B: b}
		if seen[pair] {
			continue
		}
		seen[pair] = true
		pairs = append(pairs, pair)
	}
	return pairs, nil
}

func validateCoordinator(c *CoordinatorConfig) error {
	if strings.TrimSpace(c.URL) == "" {
		return fmt.Errorf("coordinator.url: %w: required", ErrInvalidCoordinator)
	}
	u, err := url.Parse(c.URL)
	if err != nil {
		return fmt.Errorf("coordinator.url: %w: %q is not a valid URL: %w", ErrInvalidCoordinator, c.URL, err)
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		if u.Host == "" {
			return fmt.Errorf("coordinator.url: %w: %q has no host", ErrInvalidCoordinator, c.URL)
		}
		fp := strings.TrimSpace(c.TLSFingerprint)
		if fp == "" {
			return fmt.Errorf("coordinator.tls-fingerprint: %w: required for https", ErrInvalidCoordinator)
		}
		if !isHex64(fp) {
			return fmt.Errorf("coordinator.tls-fingerprint: %w: want 64 hex characters, got %q", ErrInvalidCoordinator, fp)
		}
		c.TLSFingerprint = fp
	case "http":
		if u.Host == "" {
			return fmt.Errorf("coordinator.url: %w: %q has no host", ErrInvalidCoordinator, c.URL)
		}
		host := strings.ToLower(u.Hostname())
		if host != "localhost" && host != "127.0.0.1" && host != "::1" {
			return fmt.Errorf("coordinator.url: %w: http is only allowed on loopback hosts (got %q)", ErrInvalidCoordinator, host)
		}
	default:
		return fmt.Errorf("coordinator.url: %w: unsupported scheme %q (want https or http)", ErrInvalidCoordinator, u.Scheme)
	}
	name, err := normalizePeerName(c.Name)
	if err != nil {
		return fmt.Errorf("coordinator.name: %w", err)
	}
	c.Name = name
	bt := strings.TrimSpace(c.BootstrapTokenFile)
	if bt == "" {
		return fmt.Errorf("coordinator.bootstrap-token-file: %w: required", ErrInvalidCoordinator)
	}
	c.BootstrapTokenFile = bt
	c.NodeTokenFile = strings.TrimSpace(c.NodeTokenFile)
	c.CacheFile = strings.TrimSpace(c.CacheFile)
	return nil
}

func isHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, r := range s {
		if !(r >= '0' && r <= '9') && !(r >= 'a' && r <= 'f') && !(r >= 'A' && r <= 'F') {
			return false
		}
	}
	return true
}

func validateServerCoord(srv *ServerConfig) error {
	cc := srv.Coord
	if cc == nil {
		return nil
	}
	listen := strings.TrimSpace(cc.Listen)
	if listen == "" {
		return fmt.Errorf("server.coord.listen: %w: required", ErrInvalidCoord)
	}
	host, portStr, err := net.SplitHostPort(listen)
	if err != nil {
		return fmt.Errorf("server.coord.listen: %w: %q is not host:port", ErrInvalidCoord, listen)
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return fmt.Errorf("server.coord.listen: %w: %q must be an IP literal (host names are not allowed)", ErrInvalidCoord, host)
	}
	addr = addr.Unmap()
	if addr.IsUnspecified() {
		return fmt.Errorf("server.coord.listen: %w: coord listen must bind an intranet interface address, not %s", ErrInvalidCoord, host)
	}
	if addr.IsMulticast() {
		return fmt.Errorf("server.coord.listen: %w: coord listen must bind an intranet interface address, not multicast address %s", ErrInvalidCoord, host)
	}
	// Intranet only: RFC1918/ULA via IsPrivate, plus link-local and
	// loopback (loopback is accepted for local debugging only). Public
	// and other global unicast addresses are rejected.
	if !addr.IsPrivate() && !addr.IsLoopback() && !addr.IsLinkLocalUnicast() {
		return fmt.Errorf("server.coord.listen: %w: %s is not an intranet address: coord listen must bind an RFC1918, IPv6 ULA, link-local or loopback (local debugging only) interface address, not a public/global address", ErrInvalidCoord, host)
	}
	if _, err := ParsePort(portStr, false); err != nil {
		return fmt.Errorf("server.coord.listen: %w", err)
	}
	cc.Listen = listen
	if strings.TrimSpace(cc.BootstrapTokensFile) == "" {
		return fmt.Errorf("server.coord.bootstrap-tokens-file: %w: required", ErrInvalidCoord)
	}
	cc.BootstrapTokensFile = strings.TrimSpace(cc.BootstrapTokensFile)
	if strings.TrimSpace(cc.StateFile) == "" {
		return fmt.Errorf("server.coord.state-file: %w: required", ErrInvalidCoord)
	}
	cc.StateFile = strings.TrimSpace(cc.StateFile)
	cc.AdminTokenFile = strings.TrimSpace(cc.AdminTokenFile)
	pe := strings.TrimSpace(srv.PublicEndpoint)
	if pe == "" {
		return fmt.Errorf("server.public-endpoint: %w: required when server.coord is set", ErrInvalidEndpoint)
	}
	if _, err := ParseEndpoint(pe); err != nil {
		return fmt.Errorf("server.public-endpoint: %w", err)
	}
	srv.PublicEndpoint = pe
	pool := strings.TrimSpace(srv.Pool)
	if pool != "" {
		p, err := netip.ParsePrefix(pool)
		if err != nil {
			return fmt.Errorf("server.pool: %w: %q is not a CIDR", ErrInvalidPrefix, pool)
		}
		if p.Addr().Is4In6() {
			return fmt.Errorf("server.pool: %w: %q must be IPv4 or IPv6 (not IPv4-mapped)", ErrInvalidPrefix, pool)
		}
		if p != p.Masked() {
			return fmt.Errorf("server.pool: %w: %q must be masked", ErrInvalidPrefix, pool)
		}
		srv.Pool = pool
	}
	return nil
}

func parseYAMLServer(cfg *Config, m *yaml.Node) error {
	if err := rejectCommand(m, "server"); err != nil {
		return err
	}
	if m.Kind != yaml.MappingNode {
		return fieldErr("server", m.Line, errors.New("want a mapping"))
	}
	srv := &ServerConfig{DNSSuffix: "woobeat"}
	err := walkMapping(m, "server", func(key string, keyNode, val *yaml.Node) error {
		path := "server." + key
		switch key {
		case "egress":
			s, err := yamlStr(val, path)
			if err != nil {
				return err
			}
			srv.Egress = strings.TrimSpace(s)
		case "upstream-dns":
			eps, err := yamlEndpoints(val, path)
			if err != nil {
				return err
			}
			srv.UpstreamDNS = eps
		case "dns-suffix":
			s, err := yamlStr(val, path)
			if err != nil {
				return err
			}
			suffix, err := normalizeDNSSuffix(s)
			if err != nil {
				return fieldErr(path, val.Line, err)
			}
			srv.DNSSuffix = suffix
		case "public-endpoint":
			s, err := yamlStr(val, path)
			if err != nil {
				return err
			}
			srv.PublicEndpoint = strings.TrimSpace(s)
		case "pool":
			s, err := yamlStr(val, path)
			if err != nil {
				return err
			}
			srv.Pool = strings.TrimSpace(s)
		case "coord":
			if err := parseYAMLServerCoord(srv, val); err != nil {
				return err
			}
		default:
			return fieldErr(path, keyNode.Line, unknownKeyErr(key, "egress, upstream-dns, dns-suffix, public-endpoint, pool, coord"))
		}
		return nil
	})
	if err != nil {
		return err
	}
	cfg.Server = srv
	return nil
}

func parseYAMLInterface(cfg *Config, m *yaml.Node) error {
	return walkMapping(m, "interface", func(key string, keyNode, val *yaml.Node) error {
		path := "interface." + key
		switch key {
		case "addresses":
			addrs, err := yamlCIDRs(val, path)
			if err != nil {
				return err
			}
			cfg.Addresses = append(cfg.Addresses, addrs...)
		case "private-key":
			s, fromCmd, err := yamlSecret(val, path)
			if err != nil {
				return err
			}
			var k Key
			if err := k.UnmarshalText([]byte(s)); err != nil {
				if fromCmd {
					err = fmt.Errorf("!command output: %w", err)
				}
				return fieldErr(path, val.Line, err)
			}
			cfg.PrivateKey = k
		case "mtu":
			s, err := yamlIntScalar(val, path)
			if err != nil {
				return err
			}
			n, err := strconv.Atoi(s)
			if err != nil {
				return fieldErr(path, val.Line, fmt.Errorf("want an integer: %w", err))
			}
			mtu, err := NewMTU(n)
			if err != nil {
				return fieldErr(path, val.Line, err)
			}
			cfg.MTU = mtu
		case "listen-port":
			s, err := yamlIntScalar(val, path)
			if err != nil {
				return err
			}
			p, err := ParsePort(s, true)
			if err != nil {
				return fieldErr(path, val.Line, err)
			}
			cfg.ListenPort = p
		case "carrier":
			s, err := yamlStr(val, path)
			if err != nil {
				return err
			}
			c, err := ParseCarrier(s)
			if err != nil {
				return fieldErr(path, val.Line, err)
			}
			cfg.Carrier = c
		case "dns":
			return parseYAMLDNS(cfg, val, path)
		default:
			return fieldErr(path, keyNode.Line, unknownKeyErr(key, "addresses, private-key, mtu, listen-port, carrier, dns"))
		}
		return nil
	})
}

func parseYAMLPeers(ctx context.Context, cfg *Config, seq *yaml.Node) error {
	if seq.Kind != yaml.SequenceNode {
		return fieldErr("peers", seq.Line, errors.New("want a list of peers"))
	}
	for i, el := range seq.Content {
		path := "peers[" + strconv.Itoa(i) + "]"
		if el.Kind != yaml.MappingNode {
			return fieldErr(path, el.Line, errors.New("want a mapping"))
		}
		p := Peer{}
		var (
			allowed []netip.Prefix
			aliases []HostAlias
		)
		err := walkMapping(el, path, func(key string, keyNode, val *yaml.Node) error {
			field := path + "." + key
			switch key {
			case "name":
				s, err := yamlStr(val, field)
				if err != nil {
					return err
				}
				name, err := normalizePeerName(s)
				if err != nil {
					return fieldErr(field, val.Line, err)
				}
				p.Name = name
			case "public-key":
				s, err := yamlStr(val, field)
				if err != nil {
					return err
				}
				var k Key
				if err := k.UnmarshalText([]byte(s)); err != nil {
					return fieldErr(field, val.Line, err)
				}
				p.PublicKey = k
			case "preshared-key":
				s, fromCmd, err := yamlSecret(val, field)
				if err != nil {
					return err
				}
				var k Key
				if err := k.UnmarshalText([]byte(s)); err != nil {
					if fromCmd {
						err = fmt.Errorf("!command output: %w", err)
					}
					return fieldErr(field, val.Line, err)
				}
				p.PresharedKey = &k
			case "endpoint":
				s, err := yamlStr(val, field)
				if err != nil {
					return err
				}
				ep, err := ParseEndpoint(s)
				if err != nil {
					return fieldErr(field, val.Line, err)
				}
				p.Endpoint = ep
			case "allowed-ips":
				cidrs, als, err := yamlAllowedIPs(ctx, val, field)
				if err != nil {
					return err
				}
				allowed = append(allowed, cidrs...)
				aliases = als
			case "keepalive":
				ka, err := yamlKeepalive(val, field)
				if err != nil {
					return err
				}
				p.PersistentKeepalive = ka
			default:
				return fieldErr(field, keyNode.Line, unknownKeyErr(key, "public-key, preshared-key, endpoint, allowed-ips, keepalive"))
			}
			return nil
		})
		if err != nil {
			return err
		}
		if p.PublicKey.IsZero() {
			return fmt.Errorf("%s.public-key: %w: required", path, ErrInvalidKey)
		}
		list, err := NewPrefixList(allowed)
		if err != nil {
			return fmt.Errorf("%s.allowed-ips: %w", path, err)
		}
		p.AllowedIPs = list
		p.Aliases = aliases
		cfg.Peers = append(cfg.Peers, p)
	}
	return nil
}

func parseYAMLTopDNS(cfg *Config, m *yaml.Node) error {
	if err := rejectCommand(m, "dns"); err != nil {
		return err
	}
	if m.Kind != yaml.MappingNode {
		return fieldErr("dns", m.Line, fmt.Errorf("%w: want a mapping", ErrInvalidDNS))
	}
	d := &DNSConfig{}
	err := walkMapping(m, "dns", func(key string, keyNode, val *yaml.Node) error {
		path := "dns." + key
		switch key {
		case "listen":
			s, err := yamlStr(val, path)
			if err != nil {
				return err
			}
			ep, err := ParseEndpoint(s)
			if err != nil {
				return fieldErr(path, val.Line, fmt.Errorf("%w: %w", ErrInvalidDNS, err))
			}
			d.Listen = ep
		case "tunnel-upstream":
			eps, err := yamlEndpoints(val, path)
			if err != nil {
				return err
			}
			d.TunnelUpstream = eps
		case "direct-upstream":
			eps, err := yamlEndpoints(val, path)
			if err != nil {
				return err
			}
			d.DirectUpstream = eps
		case "redirect":
			if err := rejectCommand(val, path); err != nil {
				return err
			}
			if val.Kind != yaml.ScalarNode || val.Tag != "!!bool" {
				return fieldErr(path, val.Line, fmt.Errorf("%w: want a boolean (true or false)", ErrInvalidDNS))
			}
			d.Redirect = strings.EqualFold(val.Value, "true")
		case "local-suffix":
			s, err := yamlStr(val, path)
			if err != nil {
				return err
			}
			d.LocalSuffix = strings.TrimSpace(s)
		case "local-records":
			records, err := yamlLocalRecords(val, path)
			if err != nil {
				return err
			}
			d.LocalRecords = records
		default:
			return fieldErr(path, keyNode.Line, unknownKeyErr(key, "listen, tunnel-upstream, direct-upstream, redirect, local-suffix, local-records"))
		}
		return nil
	})
	if err != nil {
		return err
	}
	if d.Listen.IsZero() {
		return fieldErr("dns.listen", m.Line, fmt.Errorf("%w: required", ErrInvalidDNS))
	}
	cfg.DNS = d
	return nil
}

func yamlLocalRecords(val *yaml.Node, path string) (map[string]netip.Addr, error) {
	if err := rejectCommand(val, path); err != nil {
		return nil, err
	}
	if val.Kind != yaml.MappingNode {
		return nil, fieldErr(path, val.Line, fmt.Errorf("%w: want a mapping of name to IP address", ErrInvalidDNS))
	}
	out := make(map[string]netip.Addr, len(val.Content)/2)
	err := walkMapping(val, path, func(key string, keyNode, keyVal *yaml.Node) error {
		field := joinPath(path, key)
		if key == "" || key != strings.ToLower(key) || key != strings.TrimSpace(key) {
			return fieldErr(field, keyNode.Line, fmt.Errorf("%w: local record name %q must be non-empty lowercase", ErrInvalidDNS, key))
		}
		s, err := yamlStr(keyVal, field)
		if err != nil {
			return err
		}
		addr, err := netip.ParseAddr(s)
		if err != nil {
			return fieldErr(field, keyVal.Line, fmt.Errorf("%w: %q is not an IP address", ErrInvalidDNS, s))
		}
		out[key] = addr.Unmap()
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func yamlEndpoints(val *yaml.Node, path string) ([]Endpoint, error) {
	if err := rejectCommand(val, path); err != nil {
		return nil, err
	}
	if val.Kind != yaml.SequenceNode {
		return nil, fieldErr(path, val.Line, fmt.Errorf("%w: want a list of host:port endpoints", ErrInvalidDNS))
	}
	if len(val.Content) == 0 {
		return nil, fieldErr(path, val.Line, fmt.Errorf("%w: list must not be empty", ErrInvalidDNS))
	}
	out := make([]Endpoint, 0, len(val.Content))
	for i, el := range val.Content {
		elPath := fmt.Sprintf("%s[%d]", path, i)
		s, err := yamlStr(el, elPath)
		if err != nil {
			return nil, err
		}
		ep, err := ParseEndpoint(s)
		if err != nil {
			return nil, fieldErr(elPath, el.Line, fmt.Errorf("%w: %w", ErrInvalidDNS, err))
		}
		out = append(out, ep)
	}
	return out, nil
}

func parseYAMLRules(cfg *Config, seq *yaml.Node) error {
	if err := rejectCommand(seq, "rules"); err != nil {
		return err
	}
	if seq.Kind != yaml.SequenceNode {
		return fieldErr("rules", seq.Line, fmt.Errorf("%w: want a list of rules", ErrInvalidRule))
	}
	for i, el := range seq.Content {
		path := "rules[" + strconv.Itoa(i) + "]"
		if err := rejectCommand(el, path); err != nil {
			return err
		}
		if el.Kind != yaml.MappingNode {
			return fieldErr(path, el.Line, fmt.Errorf("%w: want a mapping", ErrInvalidRule))
		}
		var (
			r          Rule
			haveMatch  bool
			haveAction bool
			matchLine  int
		)
		err := walkMapping(el, path, func(key string, keyNode, val *yaml.Node) error {
			field := path + "." + key
			switch key {
			case "match":
				haveMatch = true
				matchLine = val.Line
				m, err := parseYAMLRuleMatch(val, field)
				if err != nil {
					return err
				}
				r.Match = m
			case "action":
				haveAction = true
				s, err := yamlStr(val, field)
				if err != nil {
					return err
				}
				act, err := ParseRuleAction(s)
				if err != nil {
					return fieldErr(field, val.Line, err)
				}
				r.Action = act
			default:
				return fieldErr(field, keyNode.Line, unknownKeyErr(key, "match, action"))
			}
			return nil
		})
		if err != nil {
			return err
		}
		if !haveMatch {
			return fieldErr(path+".match", el.Line, fmt.Errorf("%w: required", ErrInvalidRule))
		}
		if len(r.Match.Domains) == 0 && len(r.Match.DestinationCIDR) == 0 && len(r.Match.Apps) == 0 && len(r.Match.Ports) == 0 && r.Match.Protocol == "" {
			return fieldErr(path+".match", matchLine, fmt.Errorf("%w: must specify at least one match dimension", ErrInvalidRule))
		}
		if !haveAction {
			return fieldErr(path+".action", el.Line, fmt.Errorf("%w: required", ErrInvalidAction))
		}
		cfg.Rules = append(cfg.Rules, r)
	}
	return nil
}

func parseYAMLRuleMatch(m *yaml.Node, path string) (RuleMatch, error) {
	if err := rejectCommand(m, path); err != nil {
		return RuleMatch{}, err
	}
	if m.Kind != yaml.MappingNode {
		return RuleMatch{}, fieldErr(path, m.Line, fmt.Errorf("%w: want a mapping", ErrInvalidRule))
	}
	var out RuleMatch
	err := walkMapping(m, path, func(key string, keyNode, val *yaml.Node) error {
		field := path + "." + key
		switch key {
		case "domain":
			if err := rejectCommand(val, field); err != nil {
				return err
			}
			if val.Kind != yaml.SequenceNode || len(val.Content) == 0 {
				return fieldErr(field, val.Line, fmt.Errorf("%w: want a non-empty list of domain patterns", ErrInvalidDomain))
			}
			for i, el := range val.Content {
				elPath := fmt.Sprintf("%s[%d]", field, i)
				s, err := yamlStr(el, elPath)
				if err != nil {
					return err
				}
				dp, err := ParseDomainPattern(s)
				if err != nil {
					return fieldErr(elPath, el.Line, err)
				}
				out.Domains = append(out.Domains, dp)
			}
		case "destination-cidr":
			cidrs, err := yamlCIDRs(val, field)
			if err != nil {
				return err
			}
			list, err := NewPrefixList(cidrs)
			if err != nil {
				return fieldErr(field, val.Line, err)
			}
			out.DestinationCIDR = list
		case "app":
			if err := rejectCommand(val, field); err != nil {
				return err
			}
			if val.Kind != yaml.SequenceNode || len(val.Content) == 0 {
				return fieldErr(field, val.Line, fmt.Errorf("%w: want a non-empty list of process names", ErrInvalidApp))
			}
			for i, el := range val.Content {
				elPath := fmt.Sprintf("%s[%d]", field, i)
				s, err := yamlStr(el, elPath)
				if err != nil {
					return err
				}
				pn, err := NewProcessName(s)
				if err != nil {
					return fieldErr(elPath, el.Line, err)
				}
				out.Apps = append(out.Apps, pn)
			}
		case "port":
			if err := rejectCommand(val, field); err != nil {
				return err
			}
			if val.Kind != yaml.SequenceNode || len(val.Content) == 0 {
				return fieldErr(field, val.Line, fmt.Errorf("%w: want a non-empty list of ports or port ranges", ErrInvalidPort))
			}
			for i, el := range val.Content {
				elPath := fmt.Sprintf("%s[%d]", field, i)
				if err := rejectCommand(el, elPath); err != nil {
					return err
				}
				if el.Kind != yaml.ScalarNode {
					return fieldErr(elPath, el.Line, fmt.Errorf("%w: want an integer port or \"lo-hi\" range", ErrInvalidPort))
				}
				switch el.Tag {
				case "!!int":
					p, err := ParsePort(el.Value, false)
					if err != nil {
						return fieldErr(elPath, el.Line, err)
					}
					out.Ports = append(out.Ports, PortRange{Start: p, End: p})
				case "!!str":
					if !strings.Contains(el.Value, "-") {
						return fieldErr(elPath, el.Line, fmt.Errorf("%w: %q (use an integer for a single port or \"lo-hi\" for a range)", ErrInvalidPort, el.Value))
					}
					pr, err := ParsePortRange(el.Value)
					if err != nil {
						return fieldErr(elPath, el.Line, err)
					}
					out.Ports = append(out.Ports, pr)
				default:
					return fieldErr(elPath, el.Line, fmt.Errorf("%w: want an integer port or \"lo-hi\" range", ErrInvalidPort))
				}
			}
		case "protocol":
			s, err := yamlStr(val, field)
			if err != nil {
				return err
			}
			proto, err := ParseProtocol(s)
			if err != nil {
				return fieldErr(field, val.Line, err)
			}
			out.Protocol = proto
		default:
			return fieldErr(field, keyNode.Line, unknownKeyErr(key, "domain, destination-cidr, app, port, protocol"))
		}
		return nil
	})
	if err != nil {
		return RuleMatch{}, err
	}
	return out, nil
}

// fieldErr prefixes err with the YAML path and the line the value came from.
func fieldErr(path string, line int, err error) error {
	if path == "" {
		return fmt.Errorf("line %d: %w", line, err)
	}
	if line <= 0 {
		return fmt.Errorf("%s: %w", path, err)
	}
	return fmt.Errorf("%s (line %d): %w", path, line, err)
}

// unknownKeyErr names the offending key and the legal alternatives.
func unknownKeyErr(key, valid string) error {
	return fmt.Errorf("unknown key %q: valid keys are %s", key, valid)
}

// walkMapping iterates a YAML mapping in document order. yaml.v3 keeps
// duplicate keys in the Node tree without complaint, so duplicates are
// rejected here — explicitly, not last-wins.
func walkMapping(m *yaml.Node, path string, fn func(key string, keyNode, val *yaml.Node) error) error {
	if len(m.Content)%2 != 0 {
		return fmt.Errorf("line %d: malformed mapping (odd number of entries)", m.Line)
	}
	seen := make(map[string]int, len(m.Content)/2)
	for i := 0; i < len(m.Content); i += 2 {
		keyNode, valNode := m.Content[i], m.Content[i+1]
		if keyNode.Kind != yaml.ScalarNode {
			return fieldErr(path, keyNode.Line, errors.New("want a scalar key"))
		}
		key := keyNode.Value
		if first, dup := seen[key]; dup {
			return fieldErr(joinPath(path, key), keyNode.Line,
				fmt.Errorf("duplicate key %q (first set at line %d)", key, first))
		}
		seen[key] = keyNode.Line
		if err := fn(key, keyNode, valNode); err != nil {
			return err
		}
	}
	return nil
}

func joinPath(parent, key string) string {
	if parent == "" {
		return key
	}
	return parent + "." + key
}

// yamlStr returns the text of a scalar node; the field's constructor
// validates it. !command is rejected here: only the two secret fields run
// commands.
func yamlStr(val *yaml.Node, path string) (string, error) {
	if err := rejectCommand(val, path); err != nil {
		return "", err
	}
	if val.Kind != yaml.ScalarNode {
		return "", fieldErr(path, val.Line, errors.New("want a scalar"))
	}
	return val.Value, nil
}

// yamlIntScalar returns the text of an !!int scalar. Quoted numbers (tag
// !!str) and every other tag are rejected: the strict-scalar decision.
func yamlIntScalar(val *yaml.Node, path string) (string, error) {
	if err := rejectCommand(val, path); err != nil {
		return "", err
	}
	if val.Kind != yaml.ScalarNode {
		return "", fieldErr(path, val.Line, errors.New("want an integer"))
	}
	if val.Tag != "!!int" {
		return "", fieldErr(path, val.Line, errors.New("want an integer (a quoted or non-integer value is rejected)"))
	}
	return val.Value, nil
}

// yamlKeepalive parses an integer or the literal "off"; anything else —
// including a quoted number — is a type error.
func yamlKeepalive(val *yaml.Node, path string) (Keepalive, error) {
	if err := rejectCommand(val, path); err != nil {
		return 0, err
	}
	if val.Kind != yaml.ScalarNode {
		return 0, fieldErr(path, val.Line, errors.New(`want an integer or "off"`))
	}
	if val.Tag == "!!int" {
		ka, err := ParseKeepalive(val.Value)
		if err != nil {
			return 0, fieldErr(path, val.Line, err)
		}
		return ka, nil
	}
	if val.Tag == "!!str" && strings.EqualFold(val.Value, "off") {
		return 0, nil
	}
	return 0, fieldErr(path, val.Line, errors.New(`want an integer or "off" (quoted numbers are rejected)`))
}

// parseYAMLDNS records one warning per dns entry. dns is accepted (scalar or
// scalar list) and never acted on, matching the old conf parser's stance.
func parseYAMLDNS(cfg *Config, val *yaml.Node, path string) error {
	switch val.Kind {
	case yaml.ScalarNode:
		if err := rejectCommand(val, path); err != nil {
			return err
		}
		cfg.Warnings = append(cfg.Warnings, dnsWarning(val.Value))
	case yaml.SequenceNode:
		for i, el := range val.Content {
			elPath := fmt.Sprintf("%s[%d]", path, i)
			if err := rejectCommand(el, elPath); err != nil {
				return err
			}
			if el.Kind != yaml.ScalarNode {
				return fieldErr(elPath, el.Line, errors.New("want a scalar or a list of scalars"))
			}
			cfg.Warnings = append(cfg.Warnings, dnsWarning(el.Value))
		}
	default:
		return fieldErr(path, val.Line, errors.New("want a scalar or a list of scalars"))
	}
	return nil
}

func dnsWarning(v string) string {
	return "ignoring dns: " + v + ": DNS is not configured by labctl, so queries may leak outside the tunnel"
}

// yamlCIDRs reads a list of CIDR text elements for addresses/allowed-ips.
func yamlCIDRs(val *yaml.Node, path string) ([]netip.Prefix, error) {
	if err := rejectCommand(val, path); err != nil {
		return nil, err
	}
	if val.Kind != yaml.SequenceNode {
		return nil, fieldErr(path, val.Line, errors.New("want a list of CIDRs"))
	}
	out := make([]netip.Prefix, 0, len(val.Content))
	for i, el := range val.Content {
		elPath := fmt.Sprintf("%s[%d]", path, i)
		if err := rejectCommand(el, elPath); err != nil {
			return nil, err
		}
		if el.Kind != yaml.ScalarNode || el.Tag != "!!str" {
			return nil, fieldErr(elPath, el.Line, errors.New("want a CIDR"))
		}
		p, err := netip.ParsePrefix(el.Value)
		if err != nil {
			return nil, fieldErr(elPath, el.Line, fmt.Errorf("%w: %q is not a CIDR (want address/prefix, e.g. 10.191.0.0/24)", ErrInvalidPrefix, el.Value))
		}
		out = append(out, p)
	}
	return out, nil
}
