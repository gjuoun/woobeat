//go:build linux

package wg

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"woobeat/internal/config"
	"woobeat/internal/dns"
)

func TestBringUpServerCarrierDispatch(t *testing.T) {
	t.Run("unsupported carriers rejected before root check", func(t *testing.T) {
		cases := []struct {
			name    string
			carrier config.Carrier
		}{
			{name: "auto", carrier: config.CarrierAuto},
			{name: "empty", carrier: ""},
			{name: "other", carrier: config.Carrier("bogus")},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				conf := serverTestConfig(t, "eth0", "10.191.0.2/32")
				conf.Carrier = tc.carrier
				_, err := BringUpServer(conf, nil)
				if !errors.Is(err, ErrUnsupportedCarrier) {
					t.Fatalf("BringUpServer(%q) = %v, want ErrUnsupportedCarrier", tc.carrier, err)
				}
				if errors.Is(err, ErrNeedsRoot) {
					t.Fatalf("BringUpServer(%q) = %v, carrier gate ran after root check", tc.carrier, err)
				}
			})
		}
	})

	t.Run("userspace passes carrier gate to root check", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("running as root would proceed to TUN creation")
		}
		conf := serverTestConfig(t, "eth0", "10.191.0.2/32")
		conf.Carrier = config.CarrierUserspace
		_, err := BringUpServer(conf, nil)
		if !errors.Is(err, ErrNeedsRoot) {
			t.Fatalf("BringUpServer(userspace) = %v, want ErrNeedsRoot", err)
		}
	})
}

type serverUserspaceRecordingCarrier struct {
	order *[]string
	err   error
}

func (c *serverUserspaceRecordingCarrier) Name() string { return serverInterfaceName }
func (c *serverUserspaceRecordingCarrier) Kind() config.Carrier {
	return config.CarrierUserspace
}

func (c *serverUserspaceRecordingCarrier) Status() (CarrierStatus, error) {
	return CarrierStatus{Interface: serverInterfaceName, Carrier: config.CarrierUserspace}, nil
}
func (c *serverUserspaceRecordingCarrier) Close() error { return nil }
func (c *serverUserspaceRecordingCarrier) UpdatePeers(peers []config.Peer) error {
	*c.order = append(*c.order, "carrier")
	return c.err
}

func TestServerUserspaceUpdatePeersOrderAndCommit(t *testing.T) {
	oldConf := serverTestConfig(t, "eth0", "10.191.0.2/32")
	newConf := serverTestConfig(t, "eth0", "10.191.0.2/32", "10.191.0.3/32")
	oldConf.Carrier = config.CarrierUserspace
	newConf.Carrier = config.CarrierUserspace
	oldPeers := append([]config.Peer(nil), oldConf.Peers...)
	newPeers := append([]config.Peer(nil), newConf.Peers...)

	var order []string
	origNFT := applyServerNFTForPeersFn
	origDNS := updateServerDNSPeersFn
	t.Cleanup(func() {
		applyServerNFTForPeersFn = origNFT
		updateServerDNSPeersFn = origDNS
	})
	applyServerNFTForPeersFn = func(model serverNFTModel, audit io.Writer) error {
		order = append(order, "nft")
		return nil
	}
	updateServerDNSPeersFn = func(s *dns.AuthoritativeServer, peers []config.Peer) {
		order = append(order, "dns")
	}

	tun := &ServerTunnel{
		conf:      oldConf,
		carrier:   &serverUserspaceRecordingCarrier{order: &order},
		peersList: oldPeers,
		dnsServer: &dns.AuthoritativeServer{},
	}
	if err := tun.UpdatePeers(newPeers); err != nil {
		t.Fatalf("UpdatePeers: %v", err)
	}
	if want := []string{"carrier", "nft", "dns"}; !reflect.DeepEqual(order, want) {
		t.Errorf("call order = %v, want %v", order, want)
	}
	if !reflect.DeepEqual(tun.peersList, newPeers) {
		t.Errorf("peersList = %+v, want %+v", tun.peersList, newPeers)
	}
}

func TestServerUserspaceUpdatePeersCarrierFailure(t *testing.T) {
	oldConf := serverTestConfig(t, "eth0", "10.191.0.2/32")
	newConf := serverTestConfig(t, "eth0", "10.191.0.2/32", "10.191.0.3/32")
	oldConf.Carrier = config.CarrierUserspace
	newConf.Carrier = config.CarrierUserspace
	oldPeers := append([]config.Peer(nil), oldConf.Peers...)
	newPeers := append([]config.Peer(nil), newConf.Peers...)
	var order []string
	origNFT := applyServerNFTForPeersFn
	t.Cleanup(func() { applyServerNFTForPeersFn = origNFT })
	applyServerNFTForPeersFn = func(model serverNFTModel, audit io.Writer) error {
		order = append(order, "nft")
		return nil
	}
	tun := &ServerTunnel{
		conf:      oldConf,
		carrier:   &serverUserspaceRecordingCarrier{order: &order, err: errors.New("boom")},
		peersList: oldPeers,
		dnsServer: &dns.AuthoritativeServer{},
	}
	err := tun.UpdatePeers(newPeers)
	if err == nil {
		t.Fatal("UpdatePeers succeeded, want carrier error")
	}
	if !strings.Contains(err.Error(), "carrier") {
		t.Fatalf("UpdatePeers error = %v, want wrapped carrier error", err)
	}
	if len(order) != 1 || order[0] != "carrier" {
		t.Errorf("call order = %v, want [carrier]", order)
	}
	if !reflect.DeepEqual(tun.peersList, oldPeers) {
		t.Errorf("peersList changed on failure: %+v", tun.peersList)
	}
}

func TestServerUserspaceUpdatePeersNFTFailure(t *testing.T) {
	oldConf := serverTestConfig(t, "eth0", "10.191.0.2/32")
	newConf := serverTestConfig(t, "eth0", "10.191.0.2/32", "10.191.0.3/32")
	oldConf.Carrier = config.CarrierUserspace
	newConf.Carrier = config.CarrierUserspace
	oldPeers := append([]config.Peer(nil), oldConf.Peers...)
	newPeers := append([]config.Peer(nil), newConf.Peers...)
	var order []string
	origNFT := applyServerNFTForPeersFn
	t.Cleanup(func() { applyServerNFTForPeersFn = origNFT })
	applyServerNFTForPeersFn = func(model serverNFTModel, audit io.Writer) error {
		order = append(order, "nft")
		return errors.New("nft failed")
	}
	tun := &ServerTunnel{
		conf:      oldConf,
		carrier:   &serverUserspaceRecordingCarrier{order: &order},
		peersList: oldPeers,
		dnsServer: &dns.AuthoritativeServer{},
	}
	err := tun.UpdatePeers(newPeers)
	if err == nil {
		t.Fatal("UpdatePeers succeeded, want nft error")
	}
	if !strings.Contains(err.Error(), "nft") {
		t.Fatalf("UpdatePeers error = %v, want wrapped nft error", err)
	}
	if want := []string{"carrier", "nft"}; !reflect.DeepEqual(order, want) {
		t.Errorf("call order = %v, want %v", order, want)
	}
	if !reflect.DeepEqual(tun.peersList, oldPeers) {
		t.Errorf("peersList changed on failure: %+v", tun.peersList)
	}
}

type serverUserspaceCloseCarrier struct {
	order *[]string
	err   error
}

func (c *serverUserspaceCloseCarrier) Name() string { return serverInterfaceName }
func (c *serverUserspaceCloseCarrier) Kind() config.Carrier {
	return config.CarrierUserspace
}

func (c *serverUserspaceCloseCarrier) Status() (CarrierStatus, error) {
	return CarrierStatus{}, nil
}
func (c *serverUserspaceCloseCarrier) UpdatePeers([]config.Peer) error { return nil }
func (c *serverUserspaceCloseCarrier) Close() error {
	*c.order = append(*c.order, "carrier")
	return c.err
}

type serverUserspaceCloseDNS struct {
	order *[]string
	err   error
}

func (c *serverUserspaceCloseDNS) Close() error {
	*c.order = append(*c.order, "dns")
	return c.err
}

func TestServerUserspaceCloseLifecycle(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "nft.log")
	script := "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"$M6_NFT_LOG\"\n"
	if err := os.WriteFile(filepath.Join(dir, "nft"), []byte(script), 0o755); err != nil {
		t.Fatalf("write fake nft: %v", err)
	}
	t.Setenv("PATH", dir)
	t.Setenv("M6_NFT_LOG", logPath)
	origIP := writeIPForward
	origIPv6 := writeIPv6Forward
	var gotIP, gotIPv6 []int
	writeIPForward = func(value int) error {
		gotIP = append(gotIP, value)
		return nil
	}
	writeIPv6Forward = func(value int) error {
		gotIPv6 = append(gotIPv6, value)
		return nil
	}
	t.Cleanup(func() {
		writeIPForward = origIP
		writeIPv6Forward = origIPv6
	})

	var order []string
	tun := &ServerTunnel{
		iface:           serverInterfaceName,
		conf:            serverTestConfig(t, "eth0", "10.191.0.2/32"),
		carrier:         &serverUserspaceCloseCarrier{order: &order},
		dnsCloser:       &serverUserspaceCloseDNS{order: &order},
		origIPForward:   intPtr(0),
		origIPv6Forward: intPtr(0),
	}
	tun.closeFn = tun.closeLinux
	if err := tun.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if want := []string{"dns", "carrier"}; !reflect.DeepEqual(order, want) {
		t.Errorf("close order = %v, want %v", order, want)
	}
	logBytes, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read fake nft log: %v", err)
	}
	if got := strings.TrimSpace(string(logBytes)); got != "delete table inet woobeat_srv" {
		t.Errorf("nft command = %q, want delete table inet woobeat_srv", got)
	}
	if !reflect.DeepEqual(gotIP, []int{0}) {
		t.Errorf("ip_forward writes = %v, want [0]", gotIP)
	}
	if !reflect.DeepEqual(gotIPv6, []int{0}) {
		t.Errorf("ipv6_forward writes = %v, want [0]", gotIPv6)
	}
	assertServerUserspaceTunnelClosed(t, tun)
}

func assertServerUserspaceTunnelClosed(t *testing.T, tun *ServerTunnel) {
	t.Helper()
	if tun.carrier != nil {
		t.Errorf("carrier = %v, want nil", tun.carrier)
	}
	if tun.dnsCloser != nil {
		t.Errorf("dnsCloser = %v, want nil", tun.dnsCloser)
	}
	if tun.closeFn != nil {
		t.Error("closeFn != nil, want nil")
	}
	if tun.origIPForward != nil {
		t.Errorf("origIPForward = %d, want nil", *tun.origIPForward)
	}
	if tun.origIPv6Forward != nil {
		t.Errorf("origIPv6Forward = %d, want nil", *tun.origIPv6Forward)
	}
}
