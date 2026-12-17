package wg

import (
	"encoding/hex"
	"strings"
	"testing"

	"net/netip"

	"woobeat/internal/config"
)

func TestUAPIFromConfigTextMatchesWireFormat(t *testing.T) {
	priv, _ := genKey(t)
	pub1, _ := genKey(t)
	pub2, _ := genKey(t)
	psk, _ := genKey(t)

	conf := &config.Config{
		PrivateKey: priv,
		ListenPort: config.Port(51820),
		Peers: []config.Peer{
			{
				PublicKey:           pub1,
				PresharedKey:        &psk,
				Endpoint:            config.Endpoint{Host: "192.0.2.10", Port: config.Port(51820)},
				AllowedIPs:          mustPrefixListMulti(t, "10.191.0.0/24", "fd00::/64"),
				PersistentKeepalive: config.Keepalive(25),
			},
			{
				PublicKey:  pub2,
				Endpoint:   config.Endpoint{Host: "2001:db8::1", Port: config.Port(443)},
				AllowedIPs: mustPrefixList(t, "10.20.0.0/24"),
			},
		},
	}
	want := "private_key=" + hex.EncodeToString(priv.Bytes()) + "\n" +
		"listen_port=51820\n" +
		"replace_peers=true\n" +
		"public_key=" + hex.EncodeToString(pub1.Bytes()) + "\n" +
		"preshared_key=" + hex.EncodeToString(psk.Bytes()) + "\n" +
		"endpoint=192.0.2.10:51820\n" +
		"persistent_keepalive_interval=25\n" +
		"replace_allowed_ips=true\n" +
		"allowed_ip=10.191.0.0/24\n" +
		"allowed_ip=fd00::/64\n" +
		"public_key=" + hex.EncodeToString(pub2.Bytes()) + "\n" +
		"endpoint=[2001:db8::1]:443\n" +
		"replace_allowed_ips=true\n" +
		"allowed_ip=10.20.0.0/24\n"
	got := UAPIFromConfig(conf)
	if got != want {
		t.Fatalf("UAPIFromConfig mismatch\n got:\n%s\nwant:\n%s", got, want)
	}
}

func TestUAPIFromConfigOmitsZeroListenPort(t *testing.T) {
	priv, _ := genKey(t)
	got := UAPIFromConfig(&config.Config{PrivateKey: priv})
	if strings.Contains(got, "listen_port=") {
		t.Fatalf("UAPIFromConfig unexpectedly emitted listen_port:\n%s", got)
	}
	if !strings.Contains(got, "replace_peers=true\n") {
		t.Fatalf("UAPIFromConfig missing replace_peers:\n%s", got)
	}
}

func TestAllowedIPsPreallocatedOrder(t *testing.T) {
	conf := &config.Config{Peers: []config.Peer{
		{AllowedIPs: mustPrefixListMulti(t, "10.20.0.0/24", "fd00::/64")},
		{AllowedIPs: mustPrefixList(t, "10.191.0.0/24")},
	}}
	got := AllowedIPs(conf)
	want := []netip.Prefix{
		netip.MustParsePrefix("10.20.0.0/24"),
		netip.MustParsePrefix("fd00::/64"),
		netip.MustParsePrefix("10.191.0.0/24"),
	}
	if len(got) != len(want) {
		t.Fatalf("AllowedIPs len = %d, want %d", len(got), len(want))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("AllowedIPs[%d] = %v, want %v", i, got[i], want[i])
		}
	}
	if AllowedIPs(&config.Config{}) != nil {
		t.Fatalf("AllowedIPs(empty) should be nil")
	}
}

func l3UAPIBenchConf() *config.Config {
	psk := config.Key{}
	peers := make([]config.Peer, 4)
	for i := range peers {
		peers[i] = config.Peer{
			PresharedKey: &psk,
			Endpoint:     config.Endpoint{Host: "192.0.2.10", Port: config.Port(51820)},
			AllowedIPs: config.PrefixList{
				netip.MustParsePrefix("10.191.0.0/24"),
				netip.MustParsePrefix("fd00::/64"),
			},
			PersistentKeepalive: config.Keepalive(25),
		}
	}
	return &config.Config{
		ListenPort: config.Port(51820),
		Peers:      peers,
	}
}

func BenchmarkUAPIFromConfig(b *testing.B) {
	conf := l3UAPIBenchConf()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = UAPIFromConfig(conf)
	}
}

func BenchmarkUAPIPeerUpdates(b *testing.B) {
	conf := l3UAPIBenchConf()
	existing := []string{"00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = uapiPeerUpdates(existing, conf.Peers)
	}
}
