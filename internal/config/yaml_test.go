package config

import (
	"errors"
	"strings"
	"testing"
	"time"
)

// Keys for the YAML tests, named apart from the wg-quick era constants in
// config_test.go so the two files never share a symbol.
const (
	yPriv = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk="
	yPeer = "HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw="
	yPSK  = "FpCyhws9cxwWoV4xELtfJvjJN+zQVRPISllRWgeopVE="
)

func mustParseYAML(t *testing.T, src string) *Config {
	t.Helper()
	cfg, err := ParseYAML(strings.NewReader(src))
	if err != nil {
		t.Fatalf("ParseYAML: %v", err)
	}
	return cfg
}

func TestParseYAMLHappy(t *testing.T) {
	t.Run("all fields", func(t *testing.T) {
		cfg := mustParseYAML(t, "interface:\n"+
			"  addresses: [10.191.0.2/24, 198.18.77.2/32]\n"+
			"  private-key: "+yPriv+"\n"+
			"  mtu: 1408\n"+
			"  listen-port: 51820\n"+
			"  dns: 10.191.0.1\n"+
			"peers:\n"+
			"  - public-key: "+yPeer+"\n"+
			"    preshared-key: "+yPSK+"\n"+
			"    endpoint: 127.0.0.1:55120\n"+
			"    allowed-ips: [10.191.0.0/24, 0.0.0.0/0]\n"+
			"    keepalive: 25\n")

		if got, want := len(cfg.Addresses), 2; got != want {
			t.Fatalf("len(Addresses) = %d, want %d", got, want)
		}
		if cfg.Addresses[0].String() != "10.191.0.2/24" {
			t.Errorf("Addresses[0] = %v, want 10.191.0.2/24", cfg.Addresses[0])
		}
		if cfg.PrivateKey.String() != yPriv {
			t.Errorf("PrivateKey = %q, want %q", cfg.PrivateKey.String(), yPriv)
		}
		if cfg.MTU != MTU(1408) {
			t.Errorf("MTU = %d, want 1408", cfg.MTU)
		}
		if cfg.ListenPort != Port(51820) {
			t.Errorf("ListenPort = %d, want 51820", cfg.ListenPort)
		}
		if len(cfg.Warnings) != 1 || !strings.Contains(cfg.Warnings[0], "ignoring dns") {
			t.Errorf("Warnings = %v, want one ignoring-dns warning", cfg.Warnings)
		}
		if len(cfg.Peers) != 1 {
			t.Fatalf("len(Peers) = %d, want 1", len(cfg.Peers))
		}
		p := cfg.Peers[0]
		if p.PublicKey.String() != yPeer {
			t.Errorf("PublicKey = %q, want %q", p.PublicKey.String(), yPeer)
		}
		if p.PresharedKey == nil || p.PresharedKey.String() != yPSK {
			t.Errorf("PresharedKey = %v, want %q", p.PresharedKey, yPSK)
		}
		if p.Endpoint.String() != "127.0.0.1:55120" {
			t.Errorf("Endpoint = %q, want 127.0.0.1:55120", p.Endpoint)
		}
		if len(p.AllowedIPs) != 2 || p.AllowedIPs[1].String() != "0.0.0.0/0" {
			t.Errorf("AllowedIPs = %v, want [10.191.0.0/24 0.0.0.0/0]", p.AllowedIPs)
		}
		if p.PersistentKeepalive != Keepalive(25) {
			t.Errorf("PersistentKeepalive = %d, want 25", p.PersistentKeepalive)
		}
	})

	t.Run("optional keys omitted default to zero or unset", func(t *testing.T) {
		cfg := mustParseYAML(t, "interface:\n"+
			"  addresses: [10.191.0.2/24]\n"+
			"  private-key: "+yPriv+"\n"+
			"peers:\n"+
			"  - public-key: "+yPeer+"\n"+
			"    allowed-ips: [10.191.0.0/24]\n")

		if cfg.MTU != DefaultMTU {
			t.Errorf("MTU = %d, want DefaultMTU (%d)", cfg.MTU, DefaultMTU)
		}
		if cfg.ListenPort != 0 {
			t.Errorf("ListenPort = %d, want 0 (kernel chooses)", cfg.ListenPort)
		}
		if len(cfg.Warnings) != 0 {
			t.Errorf("Warnings = %v, want none", cfg.Warnings)
		}
		p := cfg.Peers[0]
		if p.PresharedKey != nil {
			t.Errorf("PresharedKey = %v, want nil", p.PresharedKey)
		}
		if !p.Endpoint.IsZero() {
			t.Errorf("Endpoint = %q, want zero (roaming peer)", p.Endpoint)
		}
		if p.PersistentKeepalive != 0 {
			t.Errorf("PersistentKeepalive = %d, want 0", p.PersistentKeepalive)
		}
	})

	t.Run("keepalive off", func(t *testing.T) {
		cfg := mustParseYAML(t, "interface:\n"+
			"  addresses: [10.191.0.2/24]\n"+
			"  private-key: "+yPriv+"\n"+
			"peers:\n"+
			"  - public-key: "+yPeer+"\n"+
			"    allowed-ips: [10.191.0.0/24]\n"+
			"    keepalive: off\n")
		if cfg.Peers[0].PersistentKeepalive != 0 {
			t.Errorf("PersistentKeepalive = %d, want 0 for off", cfg.Peers[0].PersistentKeepalive)
		}
	})

	t.Run("dns as a list warns once per entry", func(t *testing.T) {
		cfg := mustParseYAML(t, "interface:\n"+
			"  addresses: [10.191.0.2/24]\n"+
			"  private-key: "+yPriv+"\n"+
			"  dns: [10.191.0.1, 2606:4700::53]\n"+
			"peers:\n"+
			"  - public-key: "+yPeer+"\n"+
			"    allowed-ips: [10.191.0.0/24]\n")
		if len(cfg.Warnings) != 2 {
			t.Fatalf("len(Warnings) = %d, want 2: %v", len(cfg.Warnings), cfg.Warnings)
		}
		if !strings.Contains(cfg.Warnings[0], "10.191.0.1") {
			t.Errorf("Warnings[0] = %q, want it to name 10.191.0.1", cfg.Warnings[0])
		}
	})
}

func TestParseYAMLRejects(t *testing.T) {
	cases := []struct {
		name     string
		src      string
		sentinel error
		wantPath string
		wantText string
	}{
		{
			name:     "bad interface private key",
			src:      "interface:\n  addresses: [10.191.0.2/24]\n  private-key: zzz-not-a-key\npeers:\n  - public-key: " + yPeer + "\n    allowed-ips: [10.191.0.0/24]\n",
			sentinel: ErrInvalidKey,
			wantPath: "interface.private-key",
		},
		{
			name:     "bad peer public key",
			src:      "interface:\n  addresses: [10.191.0.2/24]\n  private-key: " + yPriv + "\npeers:\n  - public-key: zzz-not-a-key\n    allowed-ips: [10.191.0.0/24]\n",
			sentinel: ErrInvalidKey,
			wantPath: "peers[0].public-key",
		},
		{
			name:     "bad preshared key",
			src:      "interface:\n  addresses: [10.191.0.2/24]\n  private-key: " + yPriv + "\npeers:\n  - public-key: " + yPeer + "\n    preshared-key: zzz-not-a-key\n    allowed-ips: [10.191.0.0/24]\n",
			sentinel: ErrInvalidKey,
			wantPath: "peers[0].preshared-key",
		},
		{
			name:     "endpoint without port",
			src:      "interface:\n  addresses: [10.191.0.2/24]\n  private-key: " + yPriv + "\npeers:\n  - public-key: " + yPeer + "\n    endpoint: 127.0.0.1\n    allowed-ips: [10.191.0.0/24]\n",
			sentinel: ErrInvalidEndpoint,
			wantPath: "peers[0].endpoint",
			wantText: "(line",
		},
		{
			name:     "endpoint with port zero",
			src:      "interface:\n  addresses: [10.191.0.2/24]\n  private-key: " + yPriv + "\npeers:\n  - public-key: " + yPeer + "\n    endpoint: 127.0.0.1:0\n    allowed-ips: [10.191.0.0/24]\n",
			sentinel: ErrInvalidEndpoint,
			wantPath: "peers[0].endpoint",
		},
		{
			name:     "bad allowed-ips cidr",
			src:      "interface:\n  addresses: [10.191.0.2/24]\n  private-key: " + yPriv + "\npeers:\n  - public-key: " + yPeer + "\n    allowed-ips: [10.0.0.0/33]\n",
			sentinel: ErrInvalidPrefix,
			wantPath: "peers[0].allowed-ips",
		},
		{
			name:     "bad interface address cidr",
			src:      "interface:\n  addresses: [10.191.0.2/33]\n  private-key: " + yPriv + "\npeers:\n  - public-key: " + yPeer + "\n    allowed-ips: [10.191.0.0/24]\n",
			sentinel: ErrInvalidPrefix,
			wantPath: "interface.addresses",
		},
		{
			name:     "mtu out of range",
			src:      "interface:\n  addresses: [10.191.0.2/24]\n  private-key: " + yPriv + "\n  mtu: 9001\npeers:\n  - public-key: " + yPeer + "\n    allowed-ips: [10.191.0.0/24]\n",
			sentinel: ErrInvalidMTU,
			wantPath: "interface.mtu",
		},
		{
			name:     "keepalive negative",
			src:      "interface:\n  addresses: [10.191.0.2/24]\n  private-key: " + yPriv + "\npeers:\n  - public-key: " + yPeer + "\n    allowed-ips: [10.191.0.0/24]\n    keepalive: -1\n",
			sentinel: ErrInvalidKeepalive,
			wantPath: "peers[0].keepalive",
		},
		{
			name:     "listen-port out of range",
			src:      "interface:\n  addresses: [10.191.0.2/24]\n  private-key: " + yPriv + "\n  listen-port: 70000\npeers:\n  - public-key: " + yPeer + "\n    allowed-ips: [10.191.0.0/24]\n",
			sentinel: ErrInvalidPort,
			wantPath: "interface.listen-port",
		},
		{
			name:     "quoted mtu is rejected",
			src:      "interface:\n  addresses: [10.191.0.2/24]\n  private-key: " + yPriv + "\n  mtu: \"1420\"\npeers:\n  - public-key: " + yPeer + "\n    allowed-ips: [10.191.0.0/24]\n",
			wantPath: "interface.mtu",
			wantText: "want an integer",
		},
		{
			name:     "quoted keepalive is rejected",
			src:      "interface:\n  addresses: [10.191.0.2/24]\n  private-key: " + yPriv + "\npeers:\n  - public-key: " + yPeer + "\n    allowed-ips: [10.191.0.0/24]\n    keepalive: \"25\"\n",
			wantPath: "peers[0].keepalive",
			wantText: `integer or "off"`,
		},
		{
			name:     "allowed-ips as a scalar is rejected",
			src:      "interface:\n  addresses: [10.191.0.2/24]\n  private-key: " + yPriv + "\npeers:\n  - public-key: " + yPeer + "\n    allowed-ips: 10.0.0.0/8\n",
			wantPath: "peers[0].allowed-ips",
			wantText: "want a list",
		},
		{
			name:     "addresses as a scalar is rejected",
			src:      "interface:\n  addresses: 10.191.0.2/24\n  private-key: " + yPriv + "\npeers:\n  - public-key: " + yPeer + "\n    allowed-ips: [10.191.0.0/24]\n",
			wantPath: "interface.addresses",
			wantText: "want a list",
		},
		{
			name:     "dns wants scalars",
			src:      "interface:\n  addresses: [10.191.0.2/24]\n  private-key: " + yPriv + "\n  dns: [{a: b}]\npeers:\n  - public-key: " + yPeer + "\n    allowed-ips: [10.191.0.0/24]\n",
			wantPath: "interface.dns",
			wantText: "want a scalar or a list of scalars",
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

func TestParseYAMLDuplicateKey(t *testing.T) {
	cases := []struct{ name, src, wantPath string }{
		{
			name:     "duplicate interface key",
			src:      "interface:\n  addresses: [10.191.0.2/24]\n  private-key: " + yPriv + "\n  mtu: 1408\n  mtu: 1500\npeers:\n  - public-key: " + yPeer + "\n    allowed-ips: [10.191.0.0/24]\n",
			wantPath: "interface.mtu",
		},
		{
			name:     "duplicate peer key",
			src:      "interface:\n  addresses: [10.191.0.2/24]\n  private-key: " + yPriv + "\npeers:\n  - public-key: " + yPeer + "\n    endpoint: 127.0.0.1:55120\n    endpoint: 127.0.0.1:55121\n    allowed-ips: [10.191.0.0/24]\n",
			wantPath: "peers[0].endpoint",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseYAML(strings.NewReader(tc.src))
			if err == nil {
				t.Fatal("ParseYAML succeeded, want a duplicate-key error")
			}
			if !strings.Contains(err.Error(), "duplicate key") {
				t.Errorf("err = %q, want it to say duplicate key", err.Error())
			}
			if !strings.Contains(err.Error(), tc.wantPath) {
				t.Errorf("err = %q, want it to name %s", err.Error(), tc.wantPath)
			}
			if !strings.Contains(err.Error(), "first set at line") {
				t.Errorf("err = %q, want it to name the first occurrence line", err.Error())
			}
		})
	}
}

func TestParseYAMLUnknownKey(t *testing.T) {
	cases := []struct{ name, src, wantPath, wantValid string }{
		{
			name:      "unknown interface key",
			src:       "interface:\n  addresses: [10.191.0.2/24]\n  private-key: " + yPriv + "\n  tun-name: utun9\npeers:\n  - public-key: " + yPeer + "\n    allowed-ips: [10.191.0.0/24]\n",
			wantPath:  "interface.tun-name",
			wantValid: "valid keys are addresses, private-key, mtu, listen-port, dns",
		},
		{
			name:      "unknown peer key",
			src:       "interface:\n  addresses: [10.191.0.2/24]\n  private-key: " + yPriv + "\npeers:\n  - public-key: " + yPeer + "\n    nickname: lab\n    allowed-ips: [10.191.0.0/24]\n",
			wantPath:  "peers[0].nickname",
			wantValid: "valid keys are public-key, preshared-key, endpoint, allowed-ips, keepalive",
		},
		{
			name:      "unknown top-level key",
			src:       "interface:\n  addresses: [10.191.0.2/24]\n  private-key: " + yPriv + "\npeer:\n  - public-key: " + yPeer + "\npeers:\n  - public-key: " + yPeer + "\n    allowed-ips: [10.191.0.0/24]\n",
			wantPath:  "peer",
			wantValid: "valid keys are interface, peers",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseYAML(strings.NewReader(tc.src))
			if err == nil {
				t.Fatal("ParseYAML succeeded, want an unknown-key error")
			}
			if !strings.Contains(err.Error(), "unknown key") {
				t.Errorf("err = %q, want it to say unknown key", err.Error())
			}
			if !strings.Contains(err.Error(), tc.wantPath) {
				t.Errorf("err = %q, want it to name %s", err.Error(), tc.wantPath)
			}
			if !strings.Contains(err.Error(), tc.wantValid) {
				t.Errorf("err = %q, want it to list %q", err.Error(), tc.wantValid)
			}
		})
	}
}

func TestParseYAMLStructErrors(t *testing.T) {
	cases := []struct {
		name     string
		src      string
		sentinel error
		wantText string
	}{
		{
			name:     "missing interface",
			src:      "peers:\n  - public-key: " + yPeer + "\n    allowed-ips: [10.191.0.0/24]\n",
			wantText: "interface: missing required section",
		},
		{
			name:     "missing peers",
			src:      "interface:\n  addresses: [10.191.0.2/24]\n  private-key: " + yPriv + "\n",
			wantText: "peers: missing required section",
		},
		{
			name:     "empty peers list",
			src:      "interface:\n  addresses: [10.191.0.2/24]\n  private-key: " + yPriv + "\npeers: []\n",
			wantText: "peers: at least one peer is required",
		},
		{
			name:     "missing private-key",
			src:      "interface:\n  addresses: [10.191.0.2/24]\npeers:\n  - public-key: " + yPeer + "\n    allowed-ips: [10.191.0.0/24]\n",
			sentinel: ErrInvalidKey,
			wantText: "interface.private-key",
		},
		{
			name:     "missing addresses",
			src:      "interface:\n  private-key: " + yPriv + "\npeers:\n  - public-key: " + yPeer + "\n    allowed-ips: [10.191.0.0/24]\n",
			sentinel: ErrInvalidPrefix,
			wantText: "interface.addresses",
		},
		{
			name:     "missing public-key",
			src:      "interface:\n  addresses: [10.191.0.2/24]\n  private-key: " + yPriv + "\npeers:\n  - allowed-ips: [10.191.0.0/24]\n",
			sentinel: ErrInvalidKey,
			wantText: "peers[0].public-key",
		},
		{
			name:     "missing allowed-ips",
			src:      "interface:\n  addresses: [10.191.0.2/24]\n  private-key: " + yPriv + "\npeers:\n  - public-key: " + yPeer + "\n",
			sentinel: ErrInvalidPrefix,
			wantText: "peers[0].allowed-ips",
		},
		{
			name:     "interface not a mapping",
			src:      "interface: 5\npeers:\n  - public-key: " + yPeer + "\n    allowed-ips: [10.191.0.0/24]\n",
			wantText: "want a mapping",
		},
		{
			name:     "peers not a list",
			src:      "interface:\n  addresses: [10.191.0.2/24]\n  private-key: " + yPriv + "\npeers: 5\n",
			wantText: "want a list of peers",
		},
		{
			name:     "root not a mapping",
			src:      "just a string\n",
			wantText: "want a mapping at the document root",
		},
		{
			name:     "empty document",
			src:      "",
			wantText: "empty document",
		},
		{
			name:     "yaml syntax error passes through with a line",
			src:      "interface:\n  mtu: [unclosed\n",
			wantText: "yaml: line",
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
			if !strings.Contains(err.Error(), tc.wantText) {
				t.Errorf("err = %q, want it to contain %q", err.Error(), tc.wantText)
			}
		})
	}
}

func TestParseYAMLCommandInjectsKey(t *testing.T) {
	t.Run("printf without trailing newline", func(t *testing.T) {
		src := "interface:\n  addresses: [10.191.0.2/24]\n  private-key: !command \"printf %s " + yPriv + "\"\npeers:\n  - public-key: " + yPeer + "\n    allowed-ips: [10.191.0.0/24]\n"
		cfg := mustParseYAML(t, src)
		if cfg.PrivateKey.String() != yPriv {
			t.Errorf("PrivateKey = %q, want the command output", cfg.PrivateKey.String())
		}
	})
	t.Run("echo output has its trailing newline trimmed", func(t *testing.T) {
		src := "interface:\n  addresses: [10.191.0.2/24]\n  private-key: !command \"echo " + yPriv + "\"\npeers:\n  - public-key: " + yPeer + "\n    allowed-ips: [10.191.0.0/24]\n"
		cfg := mustParseYAML(t, src)
		if cfg.PrivateKey.String() != yPriv {
			t.Errorf("PrivateKey = %q, want the trimmed command output", cfg.PrivateKey.String())
		}
	})
	t.Run("preshared-key is on the whitelist too", func(t *testing.T) {
		src := "interface:\n  addresses: [10.191.0.2/24]\n  private-key: " + yPriv + "\npeers:\n  - public-key: " + yPeer + "\n    preshared-key: !command \"echo " + yPSK + "\"\n    allowed-ips: [10.191.0.0/24]\n"
		cfg := mustParseYAML(t, src)
		p := cfg.Peers[0]
		if p.PresharedKey == nil || p.PresharedKey.String() != yPSK {
			t.Errorf("PresharedKey = %v, want the command output", p.PresharedKey)
		}
	})
}

func TestParseYAMLCommandFails(t *testing.T) {
	src := "interface:\n  addresses: [10.191.0.2/24]\n  private-key: !command \"printf leak-canary; printf boom-det >&2; exit 7\"\npeers:\n  - public-key: " + yPeer + "\n    allowed-ips: [10.191.0.0/24]\n"
	_, err := ParseYAML(strings.NewReader(src))
	if err == nil {
		t.Fatal("ParseYAML succeeded, want the command failure to surface")
	}
	if !strings.Contains(err.Error(), "exit status 7") {
		t.Errorf("err = %q, want it to carry the exit status", err.Error())
	}
	if !strings.Contains(err.Error(), "boom-det") {
		t.Errorf("err = %q, want it to carry a stderr summary", err.Error())
	}
	if strings.Contains(err.Error(), "leak-canary") {
		t.Errorf("err = %q, leaked command stdout", err.Error())
	}
}

func TestParseYAMLCommandBadOutput(t *testing.T) {
	src := "interface:\n  addresses: [10.191.0.2/24]\n  private-key: !command \"printf nope-not-a-key\"\npeers:\n  - public-key: " + yPeer + "\n    allowed-ips: [10.191.0.0/24]\n"
	_, err := ParseYAML(strings.NewReader(src))
	if err == nil {
		t.Fatal("ParseYAML succeeded, want an invalid-key error")
	}
	if !strings.Contains(err.Error(), "!command output") {
		t.Errorf("err = %q, want it to say the !command output is invalid", err.Error())
	}
	if !errors.Is(err, ErrInvalidKey) {
		t.Errorf("err = %v, want errors.Is(err, ErrInvalidKey)", err)
	}
	if strings.Contains(err.Error(), "nope-not-a-key") {
		t.Errorf("err = %q, echoed the command stdout", err.Error())
	}
}

func TestParseYAMLCommandOffWhitelist(t *testing.T) {
	cases := []struct{ name, src, wantPath string }{
		{
			name:     "endpoint",
			src:      "interface:\n  addresses: [10.191.0.2/24]\n  private-key: " + yPriv + "\npeers:\n  - public-key: " + yPeer + "\n    endpoint: !command \"printf 127.0.0.1:55120\"\n    allowed-ips: [10.191.0.0/24]\n",
			wantPath: "peers[0].endpoint",
		},
		{
			name:     "mtu",
			src:      "interface:\n  addresses: [10.191.0.2/24]\n  private-key: " + yPriv + "\n  mtu: !command \"printf 1420\"\npeers:\n  - public-key: " + yPeer + "\n    allowed-ips: [10.191.0.0/24]\n",
			wantPath: "interface.mtu",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseYAML(strings.NewReader(tc.src))
			if err == nil {
				t.Fatal("ParseYAML succeeded, want an off-whitelist error")
			}
			if !strings.Contains(err.Error(), "only allowed on") {
				t.Errorf("err = %q, want it to say !command is only allowed on the secret fields", err.Error())
			}
			if !strings.Contains(err.Error(), tc.wantPath) {
				t.Errorf("err = %q, want it to name %s", err.Error(), tc.wantPath)
			}
		})
	}
}

func TestParseYAMLCommandTimeout(t *testing.T) {
	old := commandTimeout
	commandTimeout = 150 * time.Millisecond
	t.Cleanup(func() { commandTimeout = old })

	src := "interface:\n  addresses: [10.191.0.2/24]\n  private-key: !command \"sleep 2\"\npeers:\n  - public-key: " + yPeer + "\n    allowed-ips: [10.191.0.0/24]\n"
	_, err := ParseYAML(strings.NewReader(src))
	if err == nil {
		t.Fatal("ParseYAML succeeded, want a timeout error")
	}
	if !strings.Contains(err.Error(), "timed out") {
		t.Errorf("err = %q, want it to say the command timed out", err.Error())
	}
}
