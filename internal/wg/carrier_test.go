package wg

import (
	"errors"
	"net/netip"
	"runtime"
	"strings"
	"testing"
	"time"

	"woobeat/internal/config"
)

func TestWgctrlConfigFromConfig(t *testing.T) {
	priv, _ := genKey(t)
	_, peerPub := genKey(t)
	psk, _ := genKey(t)

	conf := &config.Config{
		Addresses:  mustAddressList(t, "10.191.0.2/24"),
		PrivateKey: priv,
		MTU:        config.DefaultMTU,
		ListenPort: 51821,
		Carrier:    config.CarrierKernel,
		Peers: []config.Peer{{
			PublicKey:           peerPub,
			PresharedKey:        &psk,
			Endpoint:            config.Endpoint{Host: "192.168.99.2", Port: 51820},
			AllowedIPs:          mustPrefixListMulti(t, "10.191.0.0/24", "0.0.0.0/0"),
			PersistentKeepalive: 25,
		}},
	}

	wgCfg, err := wgctrlConfigFromConfig(conf, FirewallMarkDirect)
	if err != nil {
		t.Fatalf("wgctrlConfigFromConfig: %v", err)
	}
	if wgCfg.PrivateKey == nil || wgCfg.PrivateKey.String() != priv.String() {
		t.Errorf("PrivateKey = %v, want %s", wgCfg.PrivateKey, priv.String())
	}
	if wgCfg.ListenPort == nil || *wgCfg.ListenPort != 51821 {
		t.Errorf("ListenPort = %v, want 51821", wgCfg.ListenPort)
	}
	if wgCfg.FirewallMark == nil || *wgCfg.FirewallMark != FirewallMarkDirect {
		t.Errorf("FirewallMark = %v, want 0x%x", wgCfg.FirewallMark, FirewallMarkDirect)
	}
	if !wgCfg.ReplacePeers || len(wgCfg.Peers) != 1 {
		t.Fatalf("Peers = %+v, want 1 with ReplacePeers", wgCfg.Peers)
	}
	p := wgCfg.Peers[0]
	if p.PublicKey.String() != peerPub.String() {
		t.Errorf("Peer PublicKey = %s, want %s", p.PublicKey, peerPub)
	}
	if p.PresharedKey == nil || p.PresharedKey.String() != psk.String() {
		t.Errorf("Peer PresharedKey = %v, want %s", p.PresharedKey, psk)
	}
	if p.Endpoint == nil || p.Endpoint.String() != "192.168.99.2:51820" {
		t.Errorf("Peer Endpoint = %v, want 192.168.99.2:51820", p.Endpoint)
	}
	if p.PersistentKeepaliveInterval == nil || *p.PersistentKeepaliveInterval != 25*time.Second {
		t.Errorf("Keepalive = %v, want 25s", p.PersistentKeepaliveInterval)
	}
	if !p.ReplaceAllowedIPs || len(p.AllowedIPs) != 2 {
		t.Fatalf("AllowedIPs = %v, want 2", p.AllowedIPs)
	}
	if p.AllowedIPs[0].String() != "10.191.0.0/24" || p.AllowedIPs[1].String() != "0.0.0.0/0" {
		t.Errorf("AllowedIPs = %v", p.AllowedIPs)
	}
}

func TestCanonicalPrefixesNormalizes4In6(t *testing.T) {
	got := canonicalPrefixes([]netip.Prefix{
		netip.MustParsePrefix("::ffff:10.0.0.0/120"),
		netip.MustParsePrefix("10.0.0.0/24"),
		netip.MustParsePrefix("::ffff:10.0.0.0/95"),
	})
	if want := netip.MustParsePrefix("10.0.0.0/24"); len(got) != 1 || got[0] != want {
		t.Errorf("canonicalPrefixes = %v, want [%v]", got, want)
	}
	nets := prefixesToIPNets([]netip.Prefix{netip.MustParsePrefix("::ffff:10.0.0.0/120")})
	if len(nets) != 1 || nets[0].String() != "10.0.0.0/24" {
		t.Errorf("prefixesToIPNets = %v, want [10.0.0.0/24]", nets)
	}
}

func TestDarwinRejectsKernelCarrier(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("darwin-only check")
	}
	priv, _ := genKey(t)
	_, peerPub := genKey(t)
	conf := &config.Config{
		Addresses:  mustAddressList(t, "10.191.0.2/24"),
		PrivateKey: priv,
		MTU:        config.DefaultMTU,
		Carrier:    config.CarrierKernel,
		Peers: []config.Peer{{
			PublicKey:  peerPub,
			AllowedIPs: mustPrefixList(t, "10.191.0.0/24"),
		}},
	}
	err := validateDarwinCarrier(conf)
	if !errors.Is(err, ErrUnsupportedCarrier) {
		t.Errorf("validateDarwinCarrier(kernel) = %v, want ErrUnsupportedCarrier", err)
	}
	if err != nil && !strings.Contains(err.Error(), "darwin") {
		t.Errorf("err = %q, want mention of darwin", err.Error())
	}
}

func mustPrefixListMulti(t *testing.T, cidrs ...string) config.PrefixList {
	t.Helper()
	var ps []netip.Prefix
	for _, c := range cidrs {
		ps = append(ps, netip.MustParsePrefix(c))
	}
	l, err := config.NewPrefixList(ps)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func mustAddressList(t *testing.T, cidrs ...string) config.PrefixList {
	t.Helper()
	var ps []netip.Prefix
	for _, c := range cidrs {
		ps = append(ps, netip.MustParsePrefix(c))
	}
	l, err := config.NewAddressList(ps)
	if err != nil {
		t.Fatal(err)
	}
	return l
}
