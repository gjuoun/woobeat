//go:build linux

package wg

import (
	"errors"
	"io"
	"reflect"
	"strings"
	"testing"

	"woobeat/internal/config"
	"woobeat/internal/dns"
)

type serverRecordingCarrier struct {
	order *[]string
	err   error
}

func (c *serverRecordingCarrier) Name() string                   { return "fake-wg" }
func (c *serverRecordingCarrier) Kind() config.Carrier           { return config.CarrierKernel }
func (c *serverRecordingCarrier) Status() (CarrierStatus, error) { return CarrierStatus{}, nil }
func (c *serverRecordingCarrier) Close() error                   { return nil }

func (c *serverRecordingCarrier) UpdatePeers(peers []config.Peer) error {
	*c.order = append(*c.order, "carrier")
	return c.err
}

func TestServerUpdatePeersOrderAndCommit(t *testing.T) {
	oldConf := serverTestConfig(t, "eth0", "10.191.0.2/32")
	newConf := serverTestConfig(t, "eth0", "10.191.0.2/32", "10.191.0.3/32")
	oldPeers := append([]config.Peer(nil), oldConf.Peers...)
	newPeers := append([]config.Peer(nil), newConf.Peers...)

	var order []string
	origNFT := applyServerNFTForPeersFn
	origDNS := updateServerDNSPeersFn
	t.Cleanup(func() {
		applyServerNFTForPeersFn = origNFT
		updateServerDNSPeersFn = origDNS
	})
	applyServerNFTForPeersFn = func(conf *config.Config, peers []config.Peer, audit io.Writer) error {
		order = append(order, "nft")
		return nil
	}
	updateServerDNSPeersFn = func(s *dns.AuthoritativeServer, peers []config.Peer) {
		order = append(order, "dns")
	}

	tun := &ServerTunnel{
		conf:      oldConf,
		carrier:   &serverRecordingCarrier{order: &order},
		peersList: oldPeers,
		dnsServer: &dns.AuthoritativeServer{},
	}
	if err := tun.UpdatePeers(newPeers); err != nil {
		t.Fatalf("UpdatePeers: %v", err)
	}
	if want := []string{"carrier", "nft", "dns"}; !reflect.DeepEqual(order, want) {
		t.Errorf("call order = %v, want %v", order, want)
	}
	if got := tun.PeerCount(); got != len(newPeers) {
		t.Errorf("PeerCount = %d, want %d", got, len(newPeers))
	}
	if !reflect.DeepEqual(tun.peersList, newPeers) {
		t.Errorf("peersList = %+v, want %+v", tun.peersList, newPeers)
	}

	// Input slice is copied; mutating it after UpdatePeers must not change state.
	newPeers[0].Name = "mutated"
	if tun.peersList[0].Name == "mutated" {
		t.Errorf("peersList aliases caller slice")
	}
}

func TestServerUpdatePeersFailureKeepsOldPeers(t *testing.T) {
	oldConf := serverTestConfig(t, "eth0", "10.191.0.2/32")
	newConf := serverTestConfig(t, "eth0", "10.191.0.2/32", "10.191.0.3/32")
	oldPeers := append([]config.Peer(nil), oldConf.Peers...)
	newPeers := append([]config.Peer(nil), newConf.Peers...)

	origNFT := applyServerNFTForPeersFn
	origDNS := updateServerDNSPeersFn
	t.Cleanup(func() {
		applyServerNFTForPeersFn = origNFT
		updateServerDNSPeersFn = origDNS
	})
	updateServerDNSPeersFn = func(s *dns.AuthoritativeServer, peers []config.Peer) {
		t.Errorf("dns stage must not run after failure")
	}

	t.Run("carrier failure", func(t *testing.T) {
		var order []string
		applyServerNFTForPeersFn = func(conf *config.Config, peers []config.Peer, audit io.Writer) error {
			order = append(order, "nft")
			return nil
		}
		tun := &ServerTunnel{
			conf:      oldConf,
			carrier:   &serverRecordingCarrier{order: &order, err: errors.New("boom")},
			peersList: oldPeers,
			dnsServer: &dns.AuthoritativeServer{},
		}
		err := tun.UpdatePeers(newPeers)
		if err == nil || !strings.Contains(err.Error(), "carrier") {
			t.Fatalf("UpdatePeers error = %v, want wrapped carrier error", err)
		}
		if len(order) != 1 || order[0] != "carrier" {
			t.Errorf("call order = %v, want [carrier]", order)
		}
		if !reflect.DeepEqual(tun.peersList, oldPeers) {
			t.Errorf("peersList changed on failure: %+v", tun.peersList)
		}
		if got := tun.PeerCount(); got != len(oldPeers) {
			t.Errorf("PeerCount = %d, want %d", got, len(oldPeers))
		}
	})

	t.Run("nft failure", func(t *testing.T) {
		var order []string
		applyServerNFTForPeersFn = func(conf *config.Config, peers []config.Peer, audit io.Writer) error {
			order = append(order, "nft")
			return errors.New("nft failed")
		}
		tun := &ServerTunnel{
			conf:      oldConf,
			carrier:   &serverRecordingCarrier{order: &order},
			peersList: oldPeers,
			dnsServer: &dns.AuthoritativeServer{},
		}
		err := tun.UpdatePeers(newPeers)
		if err == nil || !strings.Contains(err.Error(), "nft") {
			t.Fatalf("UpdatePeers error = %v, want wrapped nft error", err)
		}
		if want := []string{"carrier", "nft"}; !reflect.DeepEqual(order, want) {
			t.Errorf("call order = %v, want %v", order, want)
		}
		if !reflect.DeepEqual(tun.peersList, oldPeers) {
			t.Errorf("peersList changed on failure: %+v", tun.peersList)
		}
		if got := tun.PeerCount(); got != len(oldPeers) {
			t.Errorf("PeerCount = %d, want %d", got, len(oldPeers))
		}
	})
}

func TestServerUpdatePeersSkipsNilDNS(t *testing.T) {
	oldConf := serverTestConfig(t, "eth0", "10.191.0.2/32")
	newConf := serverTestConfig(t, "eth0", "10.191.0.2/32", "10.191.0.3/32")
	var order []string
	origNFT := applyServerNFTForPeersFn
	t.Cleanup(func() { applyServerNFTForPeersFn = origNFT })
	applyServerNFTForPeersFn = func(conf *config.Config, peers []config.Peer, audit io.Writer) error {
		order = append(order, "nft")
		return nil
	}
	tun := &ServerTunnel{
		conf:      oldConf,
		carrier:   &serverRecordingCarrier{order: &order},
		peersList: oldConf.Peers,
	}
	if err := tun.UpdatePeers(newConf.Peers); err != nil {
		t.Fatalf("UpdatePeers with nil dns: %v", err)
	}
	if got := tun.PeerCount(); got != len(newConf.Peers) {
		t.Errorf("PeerCount = %d, want %d", got, len(newConf.Peers))
	}
}
