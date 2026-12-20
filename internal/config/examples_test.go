package config

import (
	"os"
	"strings"
	"testing"
)

func TestServerExampleCoordBlockParses(t *testing.T) {
	data, err := os.ReadFile("../../configs/server.yaml.example")
	if err != nil {
		t.Fatalf("read server.yaml.example: %v", err)
	}
	var src strings.Builder
	inBlock := false
	sawBlock := false
	for _, line := range strings.Split(string(data), "\n") {
		switch strings.TrimSpace(line) {
		case "# coord-example-begin":
			inBlock = true
			sawBlock = true
			continue
		case "# coord-example-end":
			inBlock = false
			continue
		}
		if inBlock {
			line = strings.TrimPrefix(line, "# ")
		}
		src.WriteString(line)
		src.WriteString("\n")
	}
	if !sawBlock {
		t.Fatal("server.yaml.example has no coord-example-begin marker")
	}
	cfg, err := ParseYAML(strings.NewReader(src.String()))
	if err != nil {
		t.Fatalf("ParseYAML(server.yaml.example with coord block uncommented): %v", err)
	}
	if cfg.Server == nil || cfg.Server.Coord == nil {
		t.Fatal("Server.Coord = nil, want coord block parsed")
	}
	if got := cfg.Server.PublicEndpoint; got != "203.0.113.10:51820" {
		t.Errorf("Server.PublicEndpoint = %q, want 203.0.113.10:51820", got)
	}
	if got := cfg.Server.Pool; got != "10.191.0.0/24" {
		t.Errorf("Server.Pool = %q, want 10.191.0.0/24", got)
	}
	cc := cfg.Server.Coord
	if cc.Listen != "192.168.1.10:8443" {
		t.Errorf("Coord.Listen = %q, want 192.168.1.10:8443", cc.Listen)
	}
	if cc.BootstrapTokensFile != "/etc/woobeat/bootstrap.tokens" {
		t.Errorf("Coord.BootstrapTokensFile = %q", cc.BootstrapTokensFile)
	}
	if cc.StateFile != "/var/lib/woobeat/coord-state.json" {
		t.Errorf("Coord.StateFile = %q", cc.StateFile)
	}
	if cc.AdminTokenFile != "/etc/woobeat/admin.token" {
		t.Errorf("Coord.AdminTokenFile = %q", cc.AdminTokenFile)
	}
	if cc.DirectPeers {
		t.Error("Coord.DirectPeers = true, want false (opt-in)")
	}
	if len(cc.RelayPairs) != 1 || cc.RelayPairs[0] != (RelayPair{A: "alice", B: "bob"}) {
		t.Errorf("Coord.RelayPairs = %v, want [{alice bob}]", cc.RelayPairs)
	}
}

func TestCoordinatorExampleParses(t *testing.T) {
	cfg, err := LoadFile("../../configs/coordinator.yaml.example")
	if err != nil {
		t.Fatalf("LoadFile(coordinator.yaml.example): %v", err)
	}
	if cfg.Coordinator == nil {
		t.Fatal("Coordinator = nil, want the coordinator section to be parsed")
	}
	c := cfg.Coordinator
	if c.URL != "https://192.168.1.10:8443" {
		t.Errorf("Coordinator.URL = %q, want https://192.168.1.10:8443", c.URL)
	}
	if c.Name != "laptop" {
		t.Errorf("Coordinator.Name = %q, want laptop", c.Name)
	}
	if c.TLSFingerprint != strings.Repeat("0", 64) {
		t.Errorf("Coordinator.TLSFingerprint = %q, want the 64-zero placeholder", c.TLSFingerprint)
	}
	if c.BootstrapTokenFile != "/etc/woobeat/bootstrap.token" || c.NodeTokenFile != "/etc/woobeat/node.token" || c.CacheFile != "/etc/woobeat/snapshot.json" {
		t.Errorf("token/cache files = %q/%q/%q", c.BootstrapTokenFile, c.NodeTokenFile, c.CacheFile)
	}
	if c.DirectPeers {
		t.Error("Coordinator.DirectPeers = true, want false (opt-in)")
	}
}

func TestParseYAMLServerCoordIPv6Pool(t *testing.T) {
	src := strings.Replace(serverCoordYAML("192.168.1.10:8443", ""), "pool: 10.191.0.0/24", "pool: fd00:191::/64", 1)
	cfg := mustParseYAML(t, src)
	if cfg.Server == nil || cfg.Server.Coord == nil {
		t.Fatal("Server.Coord = nil")
	}
	if cfg.Server.Pool != "fd00:191::/64" {
		t.Errorf("Server.Pool = %q, want fd00:191::/64", cfg.Server.Pool)
	}
	if cfg.Server.PublicEndpoint != "vpn.example.com:51820" {
		t.Errorf("Server.PublicEndpoint = %q", cfg.Server.PublicEndpoint)
	}
}
