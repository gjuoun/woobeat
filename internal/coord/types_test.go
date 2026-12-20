package coord

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestNormalizeName(t *testing.T) {
	tests := []struct {
		in   string
		want string
		ok   bool
	}{
		{"Alice", "alice", true},
		{"  Bob  ", "bob", true},
		{"a", "a", true},
		{"a-b", "a-b", true},
		{"a--b", "a--b", true},
		{"1node", "1node", true},
		{strings.Repeat("a", 63), strings.Repeat("a", 63), true},
		{"", "", false},
		{"   ", "", false},
		{"-alice", "", false},
		{"alice-", "", false},
		{"-", "", false},
		{"a_b", "", false},
		{"a.b", "", false},
		{"a b", "", false},
		{"nodoé", "", false},
		{strings.Repeat("a", 64), "", false},
	}
	for _, tt := range tests {
		got, err := NormalizeName(tt.in)
		if tt.ok {
			if err != nil {
				t.Errorf("NormalizeName(%q) error = %v", tt.in, err)
				continue
			}
			if got != tt.want {
				t.Errorf("NormalizeName(%q) = %q, want %q", tt.in, got, tt.want)
			}
			continue
		}
		if !errors.Is(err, ErrInvalidName) {
			t.Errorf("NormalizeName(%q) error = %v, want ErrInvalidName", tt.in, err)
		}
	}
}

func TestJSONShapes(t *testing.T) {
	// Contract JSON field names must remain stable across lanes.
	snap := Snapshot{
		Version: 3,
		Server: ServerInfo{
			PublicKey: "srv-pub", Endpoint: "vpn.example:51820",
			TunnelAddr: "10.0.0.1", Pool: "10.0.0.0/24", DNSSuffix: "woobeat",
		},
		Peers: []Node{{Name: "alice", PublicKey: "pub-a", AllowedIP: "10.0.0.2"}},
		DNS:   map[string]string{"alice": "10.0.0.2"},
	}
	resp := RegisterResponse{
		Name: "alice", AllowedIP: "10.0.0.2", NodeToken: "tok",
		Created: true, Snapshot: snap,
	}
	data, err := json.Marshal(resp)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	for _, key := range []string{"name", "allowed_ip", "node_token", "created", "snapshot"} {
		if _, ok := decoded[key]; !ok {
			t.Errorf("RegisterResponse missing JSON key %q", key)
		}
	}
	snapMap, ok := decoded["snapshot"].(map[string]any)
	if !ok {
		t.Fatalf("snapshot is %T, want map", decoded["snapshot"])
	}
	for _, key := range []string{"version", "server", "peers", "dns"} {
		if _, ok := snapMap[key]; !ok {
			t.Errorf("Snapshot missing JSON key %q", key)
		}
	}
	serverMap, ok := snapMap["server"].(map[string]any)
	if !ok {
		t.Fatalf("server is %T, want map", snapMap["server"])
	}
	for _, key := range []string{"public_key", "endpoint", "tunnel_addr", "pool", "dns_suffix"} {
		if _, ok := serverMap[key]; !ok {
			t.Errorf("ServerInfo missing JSON key %q", key)
		}
	}
	peers, ok := snapMap["peers"].([]any)
	if !ok || len(peers) == 0 {
		t.Fatalf("peers is %T, want non-empty array", snapMap["peers"])
	}
	peerMap, ok := peers[0].(map[string]any)
	if !ok {
		t.Fatalf("peer is %T, want map", peers[0])
	}
	for _, key := range []string{"name", "public_key", "allowed_ip"} {
		if _, ok := peerMap[key]; !ok {
			t.Errorf("Node missing JSON key %q", key)
		}
	}

	// node_token is omitted when empty.
	data, err = json.Marshal(RegisterResponse{Name: "x", AllowedIP: "10.0.0.2"})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if strings.Contains(string(data), "node_token") {
		t.Errorf("empty node_token should be omitted: %s", data)
	}
}
