package coord

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

// Sentinel errors returned by the registry.
var (
	ErrPoolExhausted = errors.New("coord: address pool exhausted")
	ErrUnauthorized  = errors.New("coord: unauthorized")
	ErrCorruptState  = errors.New("coord: corrupt state")
	ErrInvalidName   = errors.New("coord: invalid name")
	ErrNodeNotFound  = errors.New("coord: node not found")
)

// Node is a registered peer in the coordination snapshot.
type Node struct {
	Name      string   `json:"name"`
	PublicKey string   `json:"public_key"`
	AllowedIP string   `json:"allowed_ip"`
	Endpoints []string `json:"endpoints,omitempty"`
	// ObservedEndpoints are the server-observed endpoints for this node
	// (the source addresses the server's WireGuard device learned for the
	// node's socket via roaming). They are populated only when both
	// ExposeEndpoints and DirectPeers are enabled, alongside the merged
	// Endpoints union, so direct-peer clients can rank srv-observed
	// candidates above other advertised ones. Admin views never carry it.
	ObservedEndpoints []string `json:"observed_endpoints,omitempty"`
}

// ServerInfo describes the coordination server in a snapshot.
type ServerInfo struct {
	PublicKey  string `json:"public_key"`
	Endpoint   string `json:"endpoint"`
	TunnelAddr string `json:"tunnel_addr"`
	Pool       string `json:"pool"`
	DNSSuffix  string `json:"dns_suffix"`
}

// Snapshot is the versioned full state served to authenticated nodes.
type Snapshot struct {
	Version int64             `json:"version"`
	Server  ServerInfo        `json:"server"`
	Peers   []Node            `json:"peers"`
	DNS     map[string]string `json:"dns"`
	// DirectPeers reports the server's direct-connection authorization.
	// Clients must not use peer endpoints unless this is true.
	DirectPeers bool `json:"direct_peers,omitempty"`
}

// RegisterResponse is returned by a successful (or idempotent) registration.
type RegisterResponse struct {
	Name      string   `json:"name"`
	AllowedIP string   `json:"allowed_ip"`
	NodeToken string   `json:"node_token,omitempty"`
	Created   bool     `json:"created"`
	Snapshot  Snapshot `json:"snapshot"`
}

// RegistryConfig configures a Registry.
type RegistryConfig struct {
	Pool            netip.Prefix
	ServerAddr      netip.Addr
	ServerPublicKey string
	ServerEndpoint  string
	DNSSuffix       string
	StatePath       string
	// ExposeEndpoints controls whether stored node endpoint candidates appear
	// in snapshots. Endpoints are always persisted; when false they are
	// omitted from every snapshot.
	ExposeEndpoints bool
	// DirectPeers is copied into every snapshot as the client-facing
	// authorization flag for direct connections.
	DirectPeers bool
}

// NormalizeName lowercases and trims s, then validates it as a DNS label:
// 1-63 characters of [a-z0-9-], not starting or ending with a hyphen.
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
