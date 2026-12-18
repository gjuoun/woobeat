package config

import (
	"errors"
	"strings"
	"testing"
)

const coordFP = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func clientCoordYAML(coordExtra string) string {
	return "coordinator:\n" +
		"  url: https://vpn.example.com/coord\n" +
		"  name: laptop\n" +
		"  bootstrap-token-file: /etc/woobeat/bootstrap.token\n" +
		"  node-token-file: /etc/woobeat/node.token\n" +
		"  cache-file: /var/lib/woobeat/client-snapshot.json\n" +
		"  tls-fingerprint: " + coordFP + "\n" +
		coordExtra +
		"interface:\n" +
		"  private-key: " + yPriv + "\n"
}

func serverCoordYAML(listen, extra string) string {
	return "mode: server\n" +
		"interface:\n" +
		"  addresses: [10.191.0.1/24]\n" +
		"  private-key: " + yPriv + "\n" +
		"  listen-port: 51820\n" +
		"  carrier: kernel\n" +
		"server:\n" +
		"  egress: eth0\n" +
		"  upstream-dns: [1.1.1.1:53]\n" +
		"  public-endpoint: vpn.example.com:51820\n" +
		"  pool: 10.191.0.0/24\n" +
		"  coord:\n" +
		"    listen: " + listen + "\n" +
		"    bootstrap-tokens-file: /etc/woobeat/bootstrap-tokens\n" +
		"    state-file: /var/lib/woobeat/coord.json\n" +
		extra
}

func TestParseYAMLCoordinatorClientHappy(t *testing.T) {
	src := "coordinator:\n" +
		"  url: https://vpn.example.com/coord\n" +
		"  name: \" Laptop \"\n" +
		"  bootstrap-token-file: /etc/woobeat/bootstrap.token\n" +
		"  node-token-file: /etc/woobeat/node.token\n" +
		"  cache-file: /var/lib/woobeat/client-snapshot.json\n" +
		"  tls-fingerprint: " + coordFP + "\n" +
		"interface:\n" +
		"  private-key: " + yPriv + "\n"
	cfg := mustParseYAML(t, src)
	if cfg.Coordinator == nil {
		t.Fatal("Coordinator = nil, want a coordinator config")
	}
	c := cfg.Coordinator
	if c.URL != "https://vpn.example.com/coord" {
		t.Errorf("URL = %q", c.URL)
	}
	if c.Name != "laptop" {
		t.Errorf("Name = %q, want normalized laptop", c.Name)
	}
	if c.BootstrapTokenFile != "/etc/woobeat/bootstrap.token" {
		t.Errorf("BootstrapTokenFile = %q", c.BootstrapTokenFile)
	}
	if c.NodeTokenFile != "/etc/woobeat/node.token" {
		t.Errorf("NodeTokenFile = %q", c.NodeTokenFile)
	}
	if c.CacheFile != "/var/lib/woobeat/client-snapshot.json" {
		t.Errorf("CacheFile = %q", c.CacheFile)
	}
	if c.TLSFingerprint != coordFP {
		t.Errorf("TLSFingerprint = %q", c.TLSFingerprint)
	}
	if len(cfg.Addresses) != 0 || len(cfg.Peers) != 0 {
		t.Errorf("Addresses/Peers = %v/%v, want both omitted", cfg.Addresses, cfg.Peers)
	}
}

func TestParseYAMLCoordinatorRejects(t *testing.T) {
	baseClient := func(coord string) string {
		return coord + "interface:\n  private-key: " + yPriv + "\n"
	}
	cases := []struct {
		name     string
		src      string
		wantText string
	}{
		{
			name: "https without fingerprint",
			src: baseClient("coordinator:\n" +
				"  url: https://vpn.example.com/coord\n" +
				"  name: laptop\n" +
				"  bootstrap-token-file: /etc/woobeat/bootstrap.token\n"),
			wantText: "tls-fingerprint",
		},
		{
			name: "https bad fingerprint",
			src: baseClient("coordinator:\n" +
				"  url: https://vpn.example.com/coord\n" +
				"  name: laptop\n" +
				"  bootstrap-token-file: /etc/woobeat/bootstrap.token\n" +
				"  tls-fingerprint: abcdef\n"),
			wantText: "tls-fingerprint",
		},
		{
			name: "http non loopback",
			src: baseClient("coordinator:\n" +
				"  url: http://vpn.example.com/coord\n" +
				"  name: laptop\n" +
				"  bootstrap-token-file: /etc/woobeat/bootstrap.token\n"),
			wantText: "loopback",
		},
		{
			name: "invalid name",
			src: baseClient("coordinator:\n" +
				"  url: http://localhost:9128\n" +
				"  name: bad_name!\n" +
				"  bootstrap-token-file: /etc/woobeat/bootstrap.token\n"),
			wantText: "invalid peer name",
		},
		{
			name: "missing url",
			src: baseClient("coordinator:\n" +
				"  name: laptop\n" +
				"  bootstrap-token-file: /etc/woobeat/bootstrap.token\n"),
			wantText: "coordinator.url",
		},
		{
			name: "unsupported scheme",
			src: baseClient("coordinator:\n" +
				"  url: ftp://vpn.example.com/coord\n" +
				"  name: laptop\n" +
				"  bootstrap-token-file: /etc/woobeat/bootstrap.token\n"),
			wantText: "scheme",
		},
		{
			name: "missing bootstrap token file",
			src: baseClient("coordinator:\n" +
				"  url: http://127.0.0.1:9128\n" +
				"  name: laptop\n"),
			wantText: "bootstrap-token-file",
		},
		{
			name: "coordinator in server mode",
			src: "mode: server\n" +
				"interface:\n" +
				"  addresses: [10.191.0.1/24]\n" +
				"  private-key: " + yPriv + "\n" +
				"  listen-port: 51820\n" +
				"  carrier: kernel\n" +
				"server:\n" +
				"  egress: eth0\n" +
				"  upstream-dns: [1.1.1.1:53]\n" +
				"peers:\n" +
				"  - name: alice\n" +
				"    public-key: " + yPeer + "\n" +
				"    allowed-ips: [10.191.0.2/32]\n" +
				"coordinator:\n" +
				"  url: http://127.0.0.1:9128\n" +
				"  name: laptop\n" +
				"  bootstrap-token-file: /etc/woobeat/bootstrap.token\n",
			wantText: "client-only",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseYAML(strings.NewReader(tc.src))
			if err == nil {
				t.Fatalf("ParseYAML succeeded, want error containing %q", tc.wantText)
			}
			if !strings.Contains(err.Error(), tc.wantText) {
				t.Errorf("err = %q, want it to contain %q", err.Error(), tc.wantText)
			}
		})
	}
}

func TestParseYAMLCoordinatorHTTPLoopback(t *testing.T) {
	for _, u := range []string{"http://localhost:9128", "http://127.0.0.1:9128", "http://[::1]:9128"} {
		t.Run(u, func(t *testing.T) {
			src := "coordinator:\n" +
				"  url: " + u + "\n" +
				"  name: laptop\n" +
				"  bootstrap-token-file: /etc/woobeat/bootstrap.token\n" +
				"interface:\n" +
				"  private-key: " + yPriv + "\n"
			cfg := mustParseYAML(t, src)
			if cfg.Coordinator == nil || cfg.Coordinator.URL != u {
				t.Fatalf("Coordinator = %+v, want URL %q", cfg.Coordinator, u)
			}
		})
	}
}

func TestParseYAMLCoordinatorAllowsOmittedAddressesAndPeers(t *testing.T) {
	src := "coordinator:\n" +
		"  url: http://localhost:9128\n" +
		"  name: laptop\n" +
		"  bootstrap-token-file: /etc/woobeat/bootstrap.token\n" +
		"interface:\n" +
		"  private-key: " + yPriv + "\n"
	cfg := mustParseYAML(t, src)
	if cfg.Coordinator == nil {
		t.Fatal("Coordinator = nil")
	}
	if len(cfg.Addresses) != 0 {
		t.Errorf("Addresses = %v, want omitted", cfg.Addresses)
	}
	if len(cfg.Peers) != 0 {
		t.Errorf("Peers = %v, want omitted", cfg.Peers)
	}
}

func TestParseYAMLServerCoordHappy(t *testing.T) {
	src := serverCoordYAML("192.168.1.10:8443", "")
	cfg := mustParseYAML(t, src)
	if cfg.Server == nil || cfg.Server.Coord == nil {
		t.Fatal("Server.Coord = nil, want a coord config")
	}
	if cfg.Server.PublicEndpoint != "vpn.example.com:51820" {
		t.Errorf("PublicEndpoint = %q", cfg.Server.PublicEndpoint)
	}
	if cfg.Server.Pool != "10.191.0.0/24" {
		t.Errorf("Pool = %q", cfg.Server.Pool)
	}
	cc := cfg.Server.Coord
	if cc.Listen != "192.168.1.10:8443" {
		t.Errorf("Listen = %q", cc.Listen)
	}
	if cc.BootstrapTokensFile != "/etc/woobeat/bootstrap-tokens" {
		t.Errorf("BootstrapTokensFile = %q", cc.BootstrapTokensFile)
	}
	if cc.StateFile != "/var/lib/woobeat/coord.json" {
		t.Errorf("StateFile = %q", cc.StateFile)
	}
	if len(cfg.Peers) != 0 {
		t.Errorf("Peers = %v, want empty", cfg.Peers)
	}
}

func TestParseYAMLServerCoordAllowsEmptyPeersList(t *testing.T) {
	src := serverCoordYAML("192.168.1.10:8443", "peers: []\n")
	cfg := mustParseYAML(t, src)
	if cfg.Server == nil || cfg.Server.Coord == nil {
		t.Fatal("Server.Coord = nil")
	}
	if len(cfg.Peers) != 0 {
		t.Errorf("Peers = %v, want empty", cfg.Peers)
	}
}

func TestParseYAMLServerCoordRejects(t *testing.T) {
	cases := []struct {
		name     string
		src      string
		wantText string
	}{
		{
			name:     "unspecified listen",
			src:      serverCoordYAML("0.0.0.0:8443", ""),
			wantText: "intranet",
		},
		{
			name:     "unspecified ipv6 listen",
			src:      serverCoordYAML("\"[::]:8443\"", ""),
			wantText: "intranet",
		},
		{
			name:     "hostname listen",
			src:      serverCoordYAML("coord.internal:8443", ""),
			wantText: "IP literal",
		},
		{
			name: "missing bootstrap tokens file",
			src: "mode: server\n" +
				"interface:\n" +
				"  addresses: [10.191.0.1/24]\n" +
				"  private-key: " + yPriv + "\n" +
				"  listen-port: 51820\n" +
				"  carrier: kernel\n" +
				"server:\n" +
				"  egress: eth0\n" +
				"  upstream-dns: [1.1.1.1:53]\n" +
				"  public-endpoint: vpn.example.com:51820\n" +
				"  coord:\n" +
				"    listen: 192.168.1.10:8443\n" +
				"    state-file: /var/lib/woobeat/coord.json\n",
			wantText: "bootstrap-tokens-file",
		},
		{
			name: "missing public endpoint",
			src: "mode: server\n" +
				"interface:\n" +
				"  addresses: [10.191.0.1/24]\n" +
				"  private-key: " + yPriv + "\n" +
				"  listen-port: 51820\n" +
				"  carrier: kernel\n" +
				"server:\n" +
				"  egress: eth0\n" +
				"  upstream-dns: [1.1.1.1:53]\n" +
				"  coord:\n" +
				"    listen: 192.168.1.10:8443\n" +
				"    bootstrap-tokens-file: /etc/woobeat/bootstrap-tokens\n" +
				"    state-file: /var/lib/woobeat/coord.json\n",
			wantText: "public-endpoint",
		},
		{
			name: "missing state file",
			src: "mode: server\n" +
				"interface:\n" +
				"  addresses: [10.191.0.1/24]\n" +
				"  private-key: " + yPriv + "\n" +
				"  listen-port: 51820\n" +
				"  carrier: kernel\n" +
				"server:\n" +
				"  egress: eth0\n" +
				"  upstream-dns: [1.1.1.1:53]\n" +
				"  public-endpoint: vpn.example.com:51820\n" +
				"  coord:\n" +
				"    listen: 192.168.1.10:8443\n" +
				"    bootstrap-tokens-file: /etc/woobeat/bootstrap-tokens\n",
			wantText: "state-file",
		},
		{
			name:     "unmasked pool",
			src:      strings.Replace(serverCoordYAML("192.168.1.10:8443", ""), "pool: 10.191.0.0/24", "pool: 10.191.0.1/24", 1),
			wantText: "masked",
		},
		{
			name:     "4in6 pool",
			src:      strings.Replace(serverCoordYAML("192.168.1.10:8443", ""), "pool: 10.191.0.0/24", "pool: ::ffff:10.191.0.0/120", 1),
			wantText: "IPv4-mapped",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseYAML(strings.NewReader(tc.src))
			if err == nil {
				t.Fatalf("ParseYAML succeeded, want error containing %q", tc.wantText)
			}
			if !strings.Contains(err.Error(), tc.wantText) {
				t.Errorf("err = %q, want it to contain %q", err.Error(), tc.wantText)
			}
		})
	}
}

func TestParseYAMLServerWithoutCoordRegression(t *testing.T) {
	src := "mode: server\n" +
		"interface:\n" +
		"  addresses: [10.191.0.1/24]\n" +
		"  private-key: " + yPriv + "\n" +
		"  listen-port: 51820\n" +
		"  carrier: kernel\n" +
		"server:\n" +
		"  egress: eth0\n" +
		"  upstream-dns: [1.1.1.1:53]\n" +
		"peers:\n" +
		"  - name: alice\n" +
		"    public-key: " + yPeer + "\n" +
		"    allowed-ips: [10.191.0.2/32]\n"
	cfg := mustParseYAML(t, src)
	if cfg.Server == nil || cfg.Server.Coord != nil {
		t.Fatalf("Server = %+v, want nil Coord", cfg.Server)
	}
}

func TestParseYAMLCoordinatorDNSWithoutUpstreamAllowed(t *testing.T) {
	src := clientCoordYAML("") + "dns:\n  listen: 127.0.0.53:53\n"
	cfg := mustParseYAML(t, src)
	if cfg.DNS == nil {
		t.Fatal("DNS = nil, want parsed dns section")
	}
	if len(cfg.DNS.TunnelUpstream) != 0 || len(cfg.DNS.DirectUpstream) != 0 {
		t.Errorf("upstreams = %v / %v, want empty until the snapshot fills them", cfg.DNS.TunnelUpstream, cfg.DNS.DirectUpstream)
	}
}

func TestParseYAMLStaticDNSWithoutUpstreamRejected(t *testing.T) {
	src := "interface:\n" +
		"  addresses: [10.191.0.2/24]\n" +
		"  private-key: " + yPriv + "\n" +
		"peers:\n" +
		"  - name: alice\n" +
		"    public-key: " + yPeer + "\n" +
		"    endpoint: vpn.example.com:51820\n" +
		"    allowed-ips: [10.191.0.0/24]\n" +
		"dns:\n" +
		"  listen: 127.0.0.53:53\n"
	_, err := ParseYAML(strings.NewReader(src))
	if err == nil {
		t.Fatal("ParseYAML succeeded, want error for dns without upstream in static config")
	}
	if !errors.Is(err, ErrInvalidDNS) || !strings.Contains(err.Error(), "at least one of tunnel-upstream or direct-upstream") {
		t.Errorf("err = %v, want ErrInvalidDNS about missing upstream", err)
	}
}

func TestParseYAMLEndpointOptInSwitches(t *testing.T) {
	cfg := mustParseYAML(t, clientCoordYAML(""))
	if cfg.Coordinator == nil {
		t.Fatal("Coordinator = nil")
	}
	if cfg.Coordinator.AdvertiseEndpoints {
		t.Error("AdvertiseEndpoints default = true, want false")
	}
	cfg = mustParseYAML(t, clientCoordYAML("  advertise-endpoints: true\n"))
	if !cfg.Coordinator.AdvertiseEndpoints {
		t.Error("AdvertiseEndpoints = false, want true")
	}
	cfg = mustParseYAML(t, clientCoordYAML("  advertise-endpoints: false\n"))
	if cfg.Coordinator.AdvertiseEndpoints {
		t.Error("AdvertiseEndpoints explicit false = true")
	}

	srv := mustParseYAML(t, serverCoordYAML("192.168.1.10:8443", ""))
	if srv.Server == nil || srv.Server.Coord == nil {
		t.Fatal("Server.Coord = nil")
	}
	if srv.Server.Coord.ExposeEndpoints {
		t.Error("ExposeEndpoints default = true, want false")
	}
	srv = mustParseYAML(t, serverCoordYAML("192.168.1.10:8443", "    expose-endpoints: true\n"))
	if !srv.Server.Coord.ExposeEndpoints {
		t.Error("ExposeEndpoints = false, want true")
	}
	srv = mustParseYAML(t, serverCoordYAML("192.168.1.10:8443", "    expose-endpoints: false\n"))
	if srv.Server.Coord.ExposeEndpoints {
		t.Error("ExposeEndpoints explicit false = true")
	}
}

func TestParseYAMLEndpointOptInRejectsNonBool(t *testing.T) {
	cases := []struct {
		name string
		src  string
	}{
		{"advertise", clientCoordYAML("  advertise-endpoints: yes\n")},
		{"expose", serverCoordYAML("192.168.1.10:8443", "    expose-endpoints: 1\n")},
	}
	for _, tt := range cases {
		if _, err := ParseYAML(strings.NewReader(tt.src)); err == nil {
			t.Errorf("%s: ParseYAML accepted non-boolean switch", tt.name)
		}
	}
}

func TestParseYAMLServerCoordAdminTokenFile(t *testing.T) {
	// Default: empty (admin endpoints disabled).
	cfg := mustParseYAML(t, serverCoordYAML("192.168.1.10:8443", ""))
	if cfg.Server == nil || cfg.Server.Coord == nil {
		t.Fatal("Server.Coord = nil")
	}
	if cfg.Server.Coord.AdminTokenFile != "" {
		t.Errorf("AdminTokenFile = %q, want empty by default", cfg.Server.Coord.AdminTokenFile)
	}

	// Explicit path.
	cfg = mustParseYAML(t, serverCoordYAML("192.168.1.10:8443", "    admin-token-file: /etc/woobeat/admin.token\n"))
	if cfg.Server.Coord.AdminTokenFile != "/etc/woobeat/admin.token" {
		t.Errorf("AdminTokenFile = %q, want /etc/woobeat/admin.token", cfg.Server.Coord.AdminTokenFile)
	}
}

func TestParseYAMLServerCoordAdminTokenFileRejectsNonString(t *testing.T) {
	for _, extra := range []string{
		"    admin-token-file: [a, b]\n",
		"    admin-token-file:\n      nested: map\n",
	} {
		src := serverCoordYAML("192.168.1.10:8443", extra)
		if _, err := ParseYAML(strings.NewReader(src)); err == nil {
			t.Errorf("ParseYAML accepted non-string admin-token-file %q", extra)
		}
	}
}
