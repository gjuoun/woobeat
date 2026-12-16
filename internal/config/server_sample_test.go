package config

import "testing"

// TestServerSampleParsesAsServer parses the shipped server sample and
// pins the server-mode shape: mode, a fixed listen port, the kernel
// carrier, the egress section, and passive (endpoint-less) peers.
func TestServerSampleParsesAsServer(t *testing.T) {
	cfg, err := LoadFile("../../configs/server.yaml.example")
	if err != nil {
		t.Fatalf("LoadFile(server.yaml.example): %v", err)
	}
	if !cfg.IsServer() {
		t.Errorf("mode = %q, want %q", cfg.Mode, ModeServer)
	}
	if cfg.ListenPort == 0 {
		t.Errorf("interface.listen-port = 0, want a fixed non-zero port")
	}
	if cfg.Carrier != CarrierKernel {
		t.Errorf("interface.carrier = %q, want %q", cfg.Carrier, CarrierKernel)
	}
	if cfg.Server == nil {
		t.Fatal("server = nil, want the server section to be parsed")
	}
	if cfg.Server.Egress == "" {
		t.Errorf("server.egress = %q, want a non-empty egress interface", cfg.Server.Egress)
	}
	if len(cfg.Peers) != 2 {
		t.Fatalf("len(peers) = %d, want 2", len(cfg.Peers))
	}
	for i, peer := range cfg.Peers {
		if !peer.Endpoint.IsZero() {
			t.Errorf("peers[%d].endpoint = %v, want zero value (passive peer)", i, peer.Endpoint)
		}
	}
}
