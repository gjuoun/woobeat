package coord

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

var (
	ErrPoolExhausted = errors.New("coord: address pool exhausted")
	ErrUnauthorized  = errors.New("coord: unauthorized")
	ErrCorruptState  = errors.New("coord: corrupt state")
	ErrInvalidName   = errors.New("coord: invalid name")
	ErrNodeNotFound  = errors.New("coord: node not found")
)

type Node struct {
	Name              string   `json:"name"`
	PublicKey         string   `json:"public_key"`
	AllowedIP         string   `json:"allowed_ip"`
	Endpoints         []string `json:"endpoints,omitempty"`
	ObservedEndpoints []string `json:"observed_endpoints,omitempty"`
}

type ServerInfo struct {
	PublicKey  string `json:"public_key"`
	Endpoint   string `json:"endpoint"`
	TunnelAddr string `json:"tunnel_addr"`
	Pool       string `json:"pool"`
	DNSSuffix  string `json:"dns_suffix"`
}

type Snapshot struct {
	Version     int64             `json:"version"`
	Server      ServerInfo        `json:"server"`
	Peers       []Node            `json:"peers"`
	DNS         map[string]string `json:"dns"`
	DirectPeers bool              `json:"direct_peers,omitempty"`
}

type RegisterResponse struct {
	Name      string   `json:"name"`
	AllowedIP string   `json:"allowed_ip"`
	NodeToken string   `json:"node_token,omitempty"`
	Created   bool     `json:"created"`
	Snapshot  Snapshot `json:"snapshot"`
}

type RegistryConfig struct {
	Pool            netip.Prefix
	ServerAddr      netip.Addr
	ServerPublicKey string
	ServerEndpoint  string
	DNSSuffix       string
	StatePath       string
	ExposeEndpoints bool
	DirectPeers     bool
}

func NormalizeName(s string) (string, error) {
	name := strings.ToLower(strings.TrimSpace(s))
	if len(name) < 1 || len(name) > 63 {
		return "", fmt.Errorf("%w: %q must be 1-63 characters", ErrInvalidName, s)
	}
	if name[0] == '-' || name[len(name)-1] == '-' {
		return "", fmt.Errorf("%w: %q must not start or end with '-'", ErrInvalidName, s)
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' {
			continue
		}
		return "", fmt.Errorf("%w: %q contains invalid character %q", ErrInvalidName, s, c)
	}
	return name, nil
}
