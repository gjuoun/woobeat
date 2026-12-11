// Package config parses wg-quick style client configuration files.
//
// The supported surface is deliberately the interoperable subset:
//
//	[Interface] Address, PrivateKey, MTU (DNS is accepted but ignored)
//	[Peer]      PublicKey, PresharedKey, Endpoint, AllowedIPs, PersistentKeepalive
//
// Every rejected value comes back as an error naming the field it came from, so
// a bad key is never mistaken for a bad endpoint.
package config

import (
	"bufio"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
)

// DefaultMTU is the WireGuard default used when [Interface] omits MTU.
const DefaultMTU = 1420

// Key is a 32-byte WireGuard key held in its wire form but rendered as the
// base64 text wg-quick uses.
type Key struct {
	raw [32]byte
}

// UnmarshalText decodes a base64 32-byte key.
func (k *Key) UnmarshalText(text []byte) error {
	s := strings.TrimSpace(string(text))
	raw, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return fmt.Errorf("not base64: %w", err)
	}
	if len(raw) != 32 {
		return fmt.Errorf("want 32 bytes, got %d", len(raw))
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

// Peer is one [Peer] section.
type Peer struct {
	PublicKey           Key
	PresharedKey        Key
	HasPresharedKey     bool
	Endpoint            string
	AllowedIPs          []netip.Prefix
	PersistentKeepalive int
}

// Config is a parsed client configuration.
type Config struct {
	Addresses  []netip.Prefix
	PrivateKey Key
	MTU        int
	// ListenPort is the UDP port the device binds; 0 lets the kernel choose.
	ListenPort int
	Peers      []Peer
	// Warnings are non-fatal remarks (today: an ignored DNS line).
	Warnings []string
}

// ParseFile parses path and prints warnings to stderr.
func ParseFile(path string) (*Config, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	cfg, err := Parse(f)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	for _, w := range cfg.Warnings {
		fmt.Fprintf(os.Stderr, "config: %s: %s\n", path, w)
	}
	return cfg, nil
}

// Parse reads a wg-quick style configuration.
func Parse(r io.Reader) (*Config, error) {
	cfg := &Config{MTU: DefaultMTU}
	section := ""
	peerIdx := -1
	lineNo := 0
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		lineNo++
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			switch strings.ToLower(strings.Trim(line, "[]")) {
			case "interface":
				section = "interface"
				peerIdx = -1
			case "peer":
				section = "peer"
				cfg.Peers = append(cfg.Peers, Peer{})
				peerIdx = len(cfg.Peers) - 1
			default:
				return nil, fmt.Errorf("line %d: unknown section %q", lineNo, line)
			}
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			return nil, fmt.Errorf("line %d: want key = value, got %q", lineNo, line)
		}
		key = strings.TrimSpace(key)
		value = strings.TrimSpace(value)
		switch section {
		case "interface":
			if err := parseInterfaceField(cfg, key, value); err != nil {
				return nil, fmt.Errorf("line %d: %w", lineNo, err)
			}
		case "peer":
			if err := parsePeerField(&cfg.Peers[peerIdx], newPeerFieldName(peerIdx, key), key, value); err != nil {
				return nil, fmt.Errorf("line %d: %w", lineNo, err)
			}
		default:
			return nil, fmt.Errorf("line %d: %s = %s appears before any section", lineNo, key, value)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if cfg.PrivateKey.IsZero() {
		return nil, fmt.Errorf("interface.PrivateKey: missing")
	}
	if len(cfg.Addresses) == 0 {
		return nil, fmt.Errorf("interface.Address: missing")
	}
	for i, p := range cfg.Peers {
		if p.PublicKey.IsZero() {
			return nil, fmt.Errorf("peer[%d].PublicKey: missing", i)
		}
	}
	return cfg, nil
}

func newPeerFieldName(idx int, field string) string {
	return "peer[" + strconv.Itoa(idx) + "]." + field
}

func parseInterfaceField(cfg *Config, key, value string) error {
	switch key {
	case "Address":
		addrs, err := parsePrefixes(value)
		if err != nil {
			return fmt.Errorf("interface.Address: %w", err)
		}
		cfg.Addresses = append(cfg.Addresses, addrs...)
	case "PrivateKey":
		var k Key
		if err := k.UnmarshalText([]byte(value)); err != nil {
			return fmt.Errorf("interface.PrivateKey: %w", err)
		}
		cfg.PrivateKey = k
	case "ListenPort":
		n, err := strconv.Atoi(value)
		if err != nil {
			return fmt.Errorf("interface.ListenPort: %q is not a number", value)
		}
		if n < 0 || n > 65535 {
			return fmt.Errorf("interface.ListenPort: %d is outside 0-65535", n)
		}
		cfg.ListenPort = n
	case "MTU":
		mtu, err := strconv.Atoi(value)
		if err != nil {
			return fmt.Errorf("interface.MTU: %q is not a number", value)
		}
		if mtu < 1280 || mtu > 9100 {
			return fmt.Errorf("interface.MTU: %d is outside 1280-9100", mtu)
		}
		cfg.MTU = mtu
	case "DNS":
		cfg.Warnings = append(cfg.Warnings,
			"ignoring DNS = "+value+": DNS handling is out of scope this round, so queries may leak outside the tunnel")
	case "Table", "PreUp", "PostUp", "PreDown", "PostDown", "SaveConfig", "FwMark":
		cfg.Warnings = append(cfg.Warnings,
			"ignoring "+key+" = "+value+": wg-quick scripting is not executed by labctl")
	default:
		return fmt.Errorf("interface.%s: unknown key", key)
	}
	return nil
}

func parsePeerField(p *Peer, field, key, value string) error {
	switch key {
	case "PublicKey":
		var k Key
		if err := k.UnmarshalText([]byte(value)); err != nil {
			return fmt.Errorf("%s: %w", field, err)
		}
		p.PublicKey = k
	case "PresharedKey":
		var k Key
		if err := k.UnmarshalText([]byte(value)); err != nil {
			return fmt.Errorf("%s: %w", field, err)
		}
		p.PresharedKey = k
		p.HasPresharedKey = true
	case "Endpoint":
		if err := validateEndpoint(value); err != nil {
			return fmt.Errorf("%s: %w", field, err)
		}
		p.Endpoint = value
	case "AllowedIPs":
		prefixes, err := parsePrefixes(value)
		if err != nil {
			return fmt.Errorf("%s: %w", field, err)
		}
		for _, prefix := range prefixes {
			p.AllowedIPs = append(p.AllowedIPs, prefix.Masked())
		}
	case "PersistentKeepalive":
		if strings.EqualFold(value, "off") {
			p.PersistentKeepalive = 0
			return nil
		}
		n, err := strconv.Atoi(value)
		if err != nil {
			return fmt.Errorf("%s: %q is not a number", field, value)
		}
		if n < 0 || n > 65535 {
			return fmt.Errorf("%s: %d is outside 0-65535", field, n)
		}
		p.PersistentKeepalive = n
	default:
		return fmt.Errorf("%s: unknown key", field)
	}
	return nil
}

func parsePrefixes(value string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, part := range strings.Split(value, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		p, err := netip.ParsePrefix(part)
		if err != nil {
			return nil, fmt.Errorf("%q is not a CIDR (want address/prefix, e.g. 10.191.0.0/24)", part)
		}
		out = append(out, p)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no CIDR given")
	}
	return out, nil
}

func validateEndpoint(value string) error {
	host, port, err := net.SplitHostPort(value)
	if err != nil {
		return fmt.Errorf("%q is not host:port: %w", value, err)
	}
	if host == "" {
		return fmt.Errorf("%q has no host", value)
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return fmt.Errorf("%q has a bad port %q", value, port)
	}
	return nil
}
