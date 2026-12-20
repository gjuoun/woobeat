//go:build linux

package wg

import (
	"testing"

	"woobeat/internal/config"
)

func TestKernelCarrierConfigRoundtripLinux(t *testing.T) {
	priv, _ := genKey(t)
	_, peerPub := genKey(t)
	conf := &config.Config{
		Addresses:  mustAddressList(t, "10.191.0.2/24"),
		PrivateKey: priv,
		MTU:        config.DefaultMTU,
		Carrier:    config.CarrierKernel,
		Peers: []config.Peer{{
			PublicKey:           peerPub,
			Endpoint:            config.Endpoint{Host: "192.168.99.2", Port: 51820},
			AllowedIPs:          mustPrefixList(t, "10.191.0.0/24"),
			PersistentKeepalive: 2,
		}},
	}
	wgCfg, err := wgctrlConfigFromConfig(conf, FirewallMarkDirect)
	if err != nil {
		t.Fatalf("wgctrlConfigFromConfig: %v", err)
	}
	if wgCfg.FirewallMark == nil || *wgCfg.FirewallMark != FirewallMarkDirect {
		t.Fatalf("FirewallMark = %v, want 0x%x", wgCfg.FirewallMark, FirewallMarkDirect)
	}
}
