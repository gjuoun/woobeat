//go:build linux || darwin

package wg

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"

	"woobeat/internal/config"
)

type recordingCarrier struct {
	name    string
	updates [][]config.Peer
	fail    error
}

func (c *recordingCarrier) Name() string         { return c.name }
func (c *recordingCarrier) Kind() config.Carrier { return config.CarrierUserspace }
func (c *recordingCarrier) Status() (CarrierStatus, error) {
	return CarrierStatus{Interface: c.name, Carrier: config.CarrierUserspace}, nil
}

func (c *recordingCarrier) UpdatePeers(peers []config.Peer) error {
	c.updates = append(c.updates, peers)
	return c.fail
}
func (c *recordingCarrier) Close() error { return nil }

func TestTunnelUpdatePeersAllowedIPsGuard(t *testing.T) {
	_, oldPub := genKey(t)
	_, changedPub := genKey(t)
	_, samePub := genKey(t)

	oldPeer := config.Peer{PublicKey: oldPub, AllowedIPs: mustPrefixList(t, "10.192.0.2/32")}
	conf := &config.Config{
		Addresses:  mustAddressList(t, "10.191.0.1/24"),
		PrivateKey: oldPub,
		Peers:      []config.Peer{oldPeer},
	}
	fake := &recordingCarrier{name: "woobeat"}
	tun := &Tunnel{
		iface:   "woobeat",
		conf:    conf,
		carrier: fake,
		routes:  []netip.Prefix{netip.MustParsePrefix("10.192.0.2/32")},
	}

	changedPeer := config.Peer{PublicKey: changedPub, AllowedIPs: mustPrefixList(t, "10.192.0.3/32")}
	err := tun.UpdatePeers([]config.Peer{changedPeer})
	if err == nil {
		t.Fatalf("UpdatePeers with changed allowed-ips succeeded, want error")
	}
	if !strings.Contains(err.Error(), "peer allowed-ips changed") || !strings.Contains(err.Error(), "restart required") {
		t.Errorf("UpdatePeers error = %q, want allowed-ips changed/restart required", err)
	}
	if len(fake.updates) != 0 {
		t.Errorf("carrier.UpdatePeers called %d times after rejected change", len(fake.updates))
	}
	if len(conf.Peers) != 1 || conf.Peers[0].PublicKey.String() != oldPub.String() {
		t.Errorf("conf.Peers mutated after rejected update: %+v", conf.Peers)
	}

	samePeer := config.Peer{PublicKey: samePub, AllowedIPs: mustPrefixList(t, "10.192.0.2/32")}
	if err := tun.UpdatePeers([]config.Peer{samePeer}); err != nil {
		t.Fatalf("UpdatePeers with equal allowed-ips: %v", err)
	}
	if len(fake.updates) != 1 {
		t.Fatalf("carrier.UpdatePeers calls = %d, want 1", len(fake.updates))
	}
	if len(conf.Peers) != 1 || conf.Peers[0].PublicKey.String() != samePub.String() {
		t.Errorf("conf.Peers = %+v, want updated peer", conf.Peers)
	}

	fake.fail = fmt.Errorf("boom")
	changedKeyPeer := config.Peer{PublicKey: oldPub, AllowedIPs: mustPrefixList(t, "10.192.0.2/32")}
	if err := tun.UpdatePeers([]config.Peer{changedKeyPeer}); err == nil || !strings.Contains(err.Error(), "boom") {
		t.Fatalf("UpdatePeers carrier error = %v, want boom", err)
	}
	if conf.Peers[0].PublicKey.String() != samePub.String() {
		t.Errorf("conf.Peers updated despite carrier failure: %+v", conf.Peers)
	}
}

func TestTunnelUpdateLocalRecordsNoServer(t *testing.T) {
	tun := &Tunnel{conf: &config.Config{}}
	if err := tun.UpdateLocalRecords(map[string]netip.Addr{"alice": netip.MustParseAddr("10.191.0.5")}, "woobeat"); err != nil {
		t.Errorf("UpdateLocalRecords without DNS server = %v, want nil", err)
	}
}

// TestTunnelUpdatePeersIgnoresLocalSubnet covers the coordinator client: the
// server peer's allowed-ips is the whole pool, which equals the interface
// subnet. Bring-up installs no route for that subnet, so UpdatePeers must not
// treat it as a route change.
func TestTunnelUpdatePeersIgnoresLocalSubnet(t *testing.T) {
	_, serverPub := genKey(t)
	_, bobPub := genKey(t)
	_, selfPub := genKey(t)

	serverPeer := config.Peer{PublicKey: serverPub, AllowedIPs: mustPrefixList(t, "10.191.0.0/24")}
	conf := &config.Config{
		Addresses:  mustAddressList(t, "10.191.0.2/24"),
		PrivateKey: selfPub,
		Peers:      []config.Peer{serverPeer},
	}
	fake := &recordingCarrier{name: "woobeat"}
	tun := &Tunnel{
		iface:   "woobeat",
		conf:    conf,
		carrier: fake,
		routes:  nil, // bring-up skips the interface subnet
	}

	if err := tun.UpdatePeers([]config.Peer{serverPeer}); err != nil {
		t.Fatalf("UpdatePeers with unchanged pool-wide server peer: %v", err)
	}
	if len(fake.updates) != 1 {
		t.Fatalf("carrier.UpdatePeers calls = %d, want 1", len(fake.updates))
	}

	// A /32 inside the interface subnet (a direct peer) hot-updates freely:
	// the connected route covers it and cryptokey routing decides delivery.
	bobPeer := config.Peer{PublicKey: bobPub, AllowedIPs: mustPrefixList(t, "10.191.0.3/32")}
	if err := tun.UpdatePeers([]config.Peer{serverPeer, bobPeer}); err != nil {
		t.Errorf("UpdatePeers with in-subnet direct /32 = %v, want nil", err)
	}

	// A different prefix outside the local subnet is still a route change.
	carolPeer := config.Peer{PublicKey: bobPub, AllowedIPs: mustPrefixList(t, "10.192.0.3/32")}
	if err := tun.UpdatePeers([]config.Peer{serverPeer, carolPeer}); err == nil || !strings.Contains(err.Error(), "restart required") {
		t.Errorf("UpdatePeers with new out-of-subnet /32 = %v, want restart required", err)
	}
}
