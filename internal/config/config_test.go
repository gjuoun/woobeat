package config

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
)

// Three 32-byte keys, base64 as wg-quick writes them.
const (
	privKey  = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk="
	peerKey  = "HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw="
	pskKey   = "FpCyhws9cxwWoV4xELtfJvjJN+zQVRPISllRWgeopVE="
	notAKey  = "notbase64!!"
	shortKey = "AAAA"
)

func TestParseHappyPath(t *testing.T) {
	src := `# a comment
[Interface]
Address = 10.191.0.2/24, 198.18.77.2/32
PrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=
MTU = 1408
DNS = 10.191.0.1

[Peer]
PublicKey = HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw=
PresharedKey = FpCyhws9cxwWoV4xELtfJvjJN+zQVRPISllRWgeopVE=
Endpoint = 127.0.0.1:55120
AllowedIPs = 10.191.0.0/24, 0.0.0.0/0
PersistentKeepalive = 25
`

	cfg, err := Parse(strings.NewReader(src))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if len(cfg.Addresses) != 2 {
		t.Fatalf("Addresses = %v, want 2 entries", cfg.Addresses)
	}
	if want := netip.MustParsePrefix("10.191.0.2/24"); cfg.Addresses[0] != want {
		t.Errorf("Addresses[0] = %v, want %v", cfg.Addresses[0], want)
	}
	if cfg.PrivateKey.String() != "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=" {
		t.Errorf("PrivateKey = %q", cfg.PrivateKey.String())
	}
	if cfg.MTU != MTU(1408) {
		t.Errorf("MTU = %d, want 1408", cfg.MTU)
	}
	if cfg.ListenPort != 0 {
		t.Errorf("ListenPort = %d, want 0 (unset)", cfg.ListenPort)
	}
	if len(cfg.Peers) != 1 {
		t.Fatalf("Peers = %d, want 1", len(cfg.Peers))
	}
	p := cfg.Peers[0]
	if p.PublicKey.String() != "HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw=" {
		t.Errorf("PublicKey = %q", p.PublicKey.String())
	}
	if p.PresharedKey == nil || p.PresharedKey.String() != "FpCyhws9cxwWoV4xELtfJvjJN+zQVRPISllRWgeopVE=" {
		t.Errorf("PresharedKey = %v", p.PresharedKey)
	}
	if p.Endpoint.String() != "127.0.0.1:55120" {
		t.Errorf("Endpoint = %q", p.Endpoint)
	}
	if len(p.AllowedIPs) != 2 || p.AllowedIPs.Prefixes()[1] != netip.MustParsePrefix("0.0.0.0/0") {
		t.Errorf("AllowedIPs = %v", p.AllowedIPs)
	}
	if p.PersistentKeepalive != Keepalive(25) {
		t.Errorf("PersistentKeepalive = %d, want 25", p.PersistentKeepalive)
	}
	if len(cfg.Warnings) != 1 || !strings.Contains(cfg.Warnings[0], "DNS") {
		t.Errorf("Warnings = %v, want one DNS warning", cfg.Warnings)
	}
}

func TestParseAccumulatesRepeatedAllowedIPs(t *testing.T) {
	src := `[Interface]
Address = 10.191.0.2/24
PrivateKey = ` + privKey + `

[Peer]
PublicKey = ` + peerKey + `
Endpoint = 127.0.0.1:51820
AllowedIPs = 10.0.0.0/8
AllowedIPs = 192.168.0.0/16
`
	cfg, err := Parse(strings.NewReader(src))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	got := cfg.Peers[0].AllowedIPs.Prefixes()
	want := []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("192.168.0.0/16"),
	}
	if !slices.Equal(got, want) {
		t.Errorf("AllowedIPs = %v, want the union of both lines %v", got, want)
	}
}

func TestParseMultiplePeers(t *testing.T) {
	src := `[Interface]
Address = 10.191.0.2/24
PrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=

[Peer]
PublicKey = HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw=
Endpoint = [2606:4700::1]:51820
AllowedIPs = 10.0.0.0/8

[Peer]
PublicKey = FpCyhws9cxwWoV4xELtfJvjJN+zQVRPISllRWgeopVE=
Endpoint = vpn.example.com:51820
AllowedIPs = 192.168.0.0/16
`
	cfg, err := Parse(strings.NewReader(src))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if len(cfg.Peers) != 2 {
		t.Fatalf("Peers = %d, want 2", len(cfg.Peers))
	}
	if cfg.Peers[0].Endpoint.String() != "[2606:4700::1]:51820" {
		t.Errorf("ipv6 endpoint = %q", cfg.Peers[0].Endpoint)
	}
	if cfg.Peers[1].PresharedKey != nil {
		t.Error("peer 2 should not have a preshared key")
	}
	if len(cfg.Warnings) != 0 {
		t.Errorf("Warnings = %v, want none", cfg.Warnings)
	}
}

func TestParseNegatives(t *testing.T) {
	cases := []struct {
		name string
		src  string
		want string
	}{
		{
			name: "bad private key",
			src:  "[Interface]\nAddress = 10.191.0.2/24\nPrivateKey = " + notAKey + "\n",
			want: "interface.PrivateKey",
		},
		{
			name: "short private key",
			src:  "[Interface]\nAddress = 10.191.0.2/24\nPrivateKey = " + shortKey + "\n",
			want: "interface.PrivateKey",
		},
		{
			name: "bad address cidr",
			src:  "[Interface]\nAddress = 10.191.0.2\nPrivateKey = " + privKey + "\n",
			want: "interface.Address",
		},
		{
			name: "bad listen port",
			src:  "[Interface]\nAddress = 10.191.0.2/24\nPrivateKey = " + privKey + "\nListenPort = 99999\n",
			want: "interface.ListenPort",
		},
		{
			name: "bad mtu",
			src:  "[Interface]\nAddress = 10.191.0.2/24\nPrivateKey = " + privKey + "\nMTU = big\n",
			want: "interface.MTU",
		},
		{
			name: "bad public key",
			src:  "[Interface]\nAddress = 10.191.0.2/24\nPrivateKey = " + privKey + "\n[Peer]\nPublicKey = " + notAKey + "\nEndpoint = 1.2.3.4:51820\nAllowedIPs = 10.0.0.0/8\n",
			want: "peer[0].PublicKey",
		},
		{
			name: "bad endpoint",
			src:  "[Interface]\nAddress = 10.191.0.2/24\nPrivateKey = " + privKey + "\n[Peer]\nPublicKey = " + peerKey + "\nEndpoint = 127.0.0.1\nAllowedIPs = 10.0.0.0/8\n",
			want: "peer[0].Endpoint",
		},
		{
			name: "bad allowed ips",
			src:  "[Interface]\nAddress = 10.191.0.2/24\nPrivateKey = " + privKey + "\n[Peer]\nPublicKey = " + peerKey + "\nEndpoint = 127.0.0.1:51820\nAllowedIPs = 10.0.0.0\n",
			want: "peer[0].AllowedIPs",
		},
		{
			name: "bad keepalive",
			src:  "[Interface]\nAddress = 10.191.0.2/24\nPrivateKey = " + privKey + "\n[Peer]\nPublicKey = " + peerKey + "\nEndpoint = 127.0.0.1:51820\nAllowedIPs = 10.0.0.0/8\nPersistentKeepalive = often\n",
			want: "peer[0].PersistentKeepalive",
		},
		{
			name: "unknown section",
			src:  "[Nonsense]\nfoo = bar\n",
			want: "section",
		},
		{
			name: "unknown interface key",
			src:  "[Interface]\nAddress = 10.191.0.2/24\nPrivateKey = " + privKey + "\nBogus = 1\n",
			want: "interface.Bogus",
		},
		{
			name: "missing peer public key",
			src:  "[Interface]\nAddress = 10.191.0.2/24\nPrivateKey = " + privKey + "\n[Peer]\nEndpoint = 127.0.0.1:51820\nAllowedIPs = 10.0.0.0/8\n",
			want: "peer[0].PublicKey",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse(strings.NewReader(tc.src))
			if err == nil {
				t.Fatalf("Parse(%s) = nil error, want error mentioning %q", tc.name, tc.want)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %q, want it to mention %q", err, tc.want)
			}
		})
	}
}

func TestKeyStringRoundTripsBase64(t *testing.T) {
	var k Key
	if err := k.UnmarshalText([]byte(privKey)); err != nil {
		t.Fatalf("UnmarshalText: %v", err)
	}
	if got := k.String(); got != privKey {
		t.Errorf("String() = %q, want %q", got, privKey)
	}
	if raw := k.Bytes(); len(raw) != 32 {
		t.Errorf("Bytes() len = %d, want 32", len(raw))
	}
}
