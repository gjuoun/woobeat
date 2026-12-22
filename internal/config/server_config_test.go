package config

import (
	"errors"
	"strings"
	"testing"
)

func baseServerYAML(modeLine, interfaceExtra, serverSection, peersSection string) string {
	return modeLine +
		"interface:\n" +
		"  addresses: [10.191.0.1/24]\n" +
		"  private-key: " + yPriv + "\n" +
		"  listen-port: 51820\n" +
		interfaceExtra +
		serverSection +
		peersSection
}

const serverCarrier = "  carrier: kernel\n"

func defaultServerSection() string {
	return "server:\n" +
		"  egress: eth0\n" +
		"  upstream-dns: [1.1.1.1:53]\n"
}

func defaultServerPeers() string {
	return "peers:\n" +
		"  - name: alice\n" +
		"    public-key: " + yPeer + "\n" +
		"    allowed-ips: [10.191.0.2/32]\n"
}

func TestParseYAMLServerHappy(t *testing.T) {
	src := "mode: Server\n" +
		"interface:\n" +
		"  addresses: [10.191.0.1/24]\n" +
		"  private-key: " + yPriv + "\n" +
		"  listen-port: 51820\n" +
		"  carrier: kernel\n" +
		"server:\n" +
		"  egress: eth0\n" +
		"  upstream-dns: [1.1.1.1:53, \"[2606:4700:4700::1111]:53\"]\n" +
		"peers:\n" +
		"  - name: \" Alice \"\n" +
		"    public-key: " + yPeer + "\n" +
		"    allowed-ips: [10.191.0.2/32]\n" +
		"  - name: bob\n" +
		"    public-key: " + yPeer + "\n" +
		"    allowed-ips: [fd00::2/128]\n"

	cfg := mustParseYAML(t, src)
	if cfg.Mode != ModeServer || !cfg.IsServer() {
		t.Fatalf("Mode = %q, IsServer = %v, want server", cfg.Mode, cfg.IsServer())
	}
	if cfg.Carrier != CarrierKernel {
		t.Errorf("Carrier = %q, want kernel", cfg.Carrier)
	}
	if cfg.ListenPort != Port(51820) {
		t.Errorf("ListenPort = %d, want 51820", cfg.ListenPort)
	}
	if cfg.Server == nil {
		t.Fatal("Server = nil, want a server config")
	}
	if cfg.Server.Egress != "eth0" {
		t.Errorf("Server.Egress = %q, want eth0", cfg.Server.Egress)
	}
	if len(cfg.Server.UpstreamDNS) != 2 || cfg.Server.UpstreamDNS[0].String() != "1.1.1.1:53" || cfg.Server.UpstreamDNS[1].String() != "[2606:4700:4700::1111]:53" {
		t.Errorf("Server.UpstreamDNS = %v, want [1.1.1.1:53 [2606:4700:4700::1111]:53]", cfg.Server.UpstreamDNS)
	}
	if cfg.Server.DNSSuffix != "woobeat" {
		t.Errorf("Server.DNSSuffix = %q, want default woobeat", cfg.Server.DNSSuffix)
	}
	if len(cfg.Peers) != 2 {
		t.Fatalf("len(Peers) = %d, want 2", len(cfg.Peers))
	}
	if cfg.Peers[0].Name != "alice" {
		t.Errorf("Peers[0].Name = %q, want normalized alice", cfg.Peers[0].Name)
	}
	if cfg.Peers[1].Name != "bob" {
		t.Errorf("Peers[1].Name = %q, want bob", cfg.Peers[1].Name)
	}
	if !cfg.Peers[0].Endpoint.IsZero() {
		t.Errorf("Peers[0].Endpoint = %v, want zero", cfg.Peers[0].Endpoint)
	}
}

func TestParseYAMLServerDNSSuffix(t *testing.T) {
	src := baseServerYAML("mode: server\n", serverCarrier, "server:\n  egress: eth0\n  dns-suffix: Corp.Example.\n", defaultServerPeers())
	cfg := mustParseYAML(t, src)
	if cfg.Server.DNSSuffix != "corp.example" {
		t.Errorf("Server.DNSSuffix = %q, want corp.example", cfg.Server.DNSSuffix)
	}
}

func TestParseYAMLClientDefaultsToClientMode(t *testing.T) {
	src := "interface:\n" +
		"  addresses: [10.191.0.2/24]\n" +
		"  private-key: " + yPriv + "\n" +
		"peers:\n" +
		"  - public-key: " + yPeer + "\n" +
		"    allowed-ips: [10.191.0.0/24]\n"
	cfg := mustParseYAML(t, src)
	if cfg.Mode != ModeClient || cfg.IsServer() {
		t.Errorf("Mode = %q, IsServer = %v, want client", cfg.Mode, cfg.IsServer())
	}
	if cfg.Server != nil {
		t.Errorf("Server = %+v, want nil", cfg.Server)
	}
}

func TestParseYAMLClientPeerNameOptionalButValidated(t *testing.T) {
	src := "interface:\n" +
		"  addresses: [10.191.0.2/24]\n" +
		"  private-key: " + yPriv + "\n" +
		"peers:\n" +
		"  - name: Lab-1\n" +
		"    public-key: " + yPeer + "\n" +
		"    allowed-ips: [10.191.0.0/24]\n"
	cfg := mustParseYAML(t, src)
	if cfg.Peers[0].Name != "lab-1" {
		t.Errorf("Name = %q, want lab-1", cfg.Peers[0].Name)
	}

	bad := "interface:\n" +
		"  addresses: [10.191.0.2/24]\n" +
		"  private-key: " + yPriv + "\n" +
		"peers:\n" +
		"  - name: -bad-\n" +
		"    public-key: " + yPeer + "\n" +
		"    allowed-ips: [10.191.0.0/24]\n"
	_, err := ParseYAML(strings.NewReader(bad))
	if err == nil || !strings.Contains(err.Error(), "peers[0].name") {
		t.Fatalf("err = %v, want peers[0].name error", err)
	}
	if !errors.Is(err, ErrInvalidName) {
		t.Errorf("err = %v, want errors.Is(err, ErrInvalidName)", err)
	}
}

func TestParseYAMLServerCarrier(t *testing.T) {
	cases := []struct {
		name        string
		carrierLine string
		want        Carrier
		wantErr     bool
	}{
		{name: "kernel", carrierLine: "  carrier: kernel\n", want: CarrierKernel},
		{name: "userspace", carrierLine: "  carrier: userspace\n", want: CarrierUserspace},
		{name: "auto", carrierLine: "  carrier: auto\n", wantErr: true},
		{name: "omitted", carrierLine: "", wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			src := baseServerYAML("mode: server\n", tc.carrierLine, defaultServerSection(), defaultServerPeers())
			cfg, err := ParseYAML(strings.NewReader(src))
			if tc.wantErr {
				if err == nil {
					t.Fatalf("ParseYAML succeeded, want ErrInvalidCarrier")
				}
				if !errors.Is(err, ErrInvalidCarrier) {
					t.Fatalf("err = %v, want errors.Is(err, ErrInvalidCarrier)", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("ParseYAML: %v", err)
			}
			if cfg.Carrier != tc.want {
				t.Errorf("Carrier = %q, want %q", cfg.Carrier, tc.want)
			}
		})
	}
}

func TestParseYAMLServerRejects(t *testing.T) {
	cases := []struct {
		name     string
		src      string
		sentinel error
		wantPath string
		wantText string
	}{
		{
			name: "endpoint in server mode",
			src: baseServerYAML("mode: server\n", serverCarrier, defaultServerSection(),
				"peers:\n  - name: alice\n    public-key: "+yPeer+"\n    endpoint: 127.0.0.1:51820\n    allowed-ips: [10.191.0.2/32]\n"),
			sentinel: ErrInvalidEndpoint,
			wantPath: "peers[0].endpoint",
		},
		{
			name: "missing listen-port in server mode",
			src: "mode: server\n" +
				"interface:\n" +
				"  addresses: [10.191.0.1/24]\n" +
				"  private-key: " + yPriv + "\n" +
				"  carrier: kernel\n" +
				defaultServerSection() + defaultServerPeers(),
			sentinel: ErrInvalidPort,
			wantPath: "interface.listen-port",
		},
		{
			name:     "carrier auto in server mode",
			src:      baseServerYAML("mode: server\n", "", defaultServerSection(), defaultServerPeers()),
			sentinel: ErrInvalidCarrier,
			wantPath: "interface.carrier",
			wantText: "kernel",
		},
		{
			name: "rules in server mode",
			src: baseServerYAML("mode: server\n", serverCarrier, defaultServerSection(), defaultServerPeers()) +
				"rules:\n  - match:\n      destination-cidr: [198.18.77.0/24]\n    action: direct\n",
			sentinel: ErrInvalidRule,
			wantPath: "rules",
			wantText: "not allowed in server mode",
		},
		{
			name: "peer without name in server mode",
			src: baseServerYAML("mode: server\n", serverCarrier, defaultServerSection(),
				"peers:\n  - public-key: "+yPeer+"\n    allowed-ips: [10.191.0.2/32]\n"),
			sentinel: ErrInvalidName,
			wantPath: "peers[0].name",
		},
		{
			name: "allowed-ips /24 in server mode",
			src: baseServerYAML("mode: server\n", serverCarrier, defaultServerSection(),
				"peers:\n  - name: alice\n    public-key: "+yPeer+"\n    allowed-ips: [10.191.0.0/24]\n"),
			sentinel: ErrInvalidPrefix,
			wantPath: "peers[0].allowed-ips",
		},
		{
			name: "duplicate peer name in server mode",
			src: baseServerYAML("mode: server\n", serverCarrier, defaultServerSection(),
				"peers:\n"+
					"  - name: alice\n    public-key: "+yPeer+"\n    allowed-ips: [10.191.0.2/32]\n"+
					"  - name: ALICE\n    public-key: "+yPeer+"\n    allowed-ips: [10.191.0.3/32]\n"),
			sentinel: ErrInvalidName,
			wantPath: "peers[1].name",
			wantText: "duplicate",
		},
		{
			name:     "invalid mode value",
			src:      baseServerYAML("mode: hub\n", "", defaultServerSection(), defaultServerPeers()),
			sentinel: ErrInvalidMode,
			wantPath: "mode",
		},
		{
			name:     "server section in client mode",
			src:      baseServerYAML("", "", defaultServerSection(), defaultServerPeers()),
			sentinel: ErrInvalidServer,
			wantPath: "server",
		},
		{
			name:     "missing server section in server mode",
			src:      baseServerYAML("mode: server\n", serverCarrier, "", defaultServerPeers()),
			sentinel: ErrInvalidServer,
			wantPath: "server",
		},
		{
			name:     "empty egress in server mode",
			src:      baseServerYAML("mode: server\n", serverCarrier, "server:\n  egress: \" \"\n", defaultServerPeers()),
			sentinel: ErrInvalidServer,
			wantPath: "server.egress",
		},
		{
			name:     "dns section in server mode",
			src:      baseServerYAML("mode: server\n", serverCarrier, defaultServerSection(), defaultServerPeers()) + "dns:\n  listen: 10.191.0.1:53\n  direct-upstream: [1.1.1.1:53]\n",
			sentinel: ErrInvalidDNS,
			wantPath: "dns",
			wantText: "server.upstream-dns",
		},
		{
			name:     "bad dns suffix in server mode",
			src:      baseServerYAML("mode: server\n", serverCarrier, "server:\n  egress: eth0\n  dns-suffix: bad_label\n", defaultServerPeers()),
			sentinel: ErrInvalidDomain,
			wantPath: "server.dns-suffix",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseYAML(strings.NewReader(tc.src))
			if err == nil {
				t.Fatal("ParseYAML succeeded, want an error")
			}
			if tc.sentinel != nil && !errors.Is(err, tc.sentinel) {
				t.Errorf("err = %v, want errors.Is(err, %v)", err, tc.sentinel)
			}
			if !strings.Contains(err.Error(), tc.wantPath) {
				t.Errorf("err = %q, want it to name %s", err.Error(), tc.wantPath)
			}
			if tc.wantText != "" && !strings.Contains(err.Error(), tc.wantText) {
				t.Errorf("err = %q, want it to contain %q", err.Error(), tc.wantText)
			}
		})
	}
}
