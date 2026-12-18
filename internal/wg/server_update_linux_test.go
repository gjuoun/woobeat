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

func TestServerUpdatePeersSkipsUnchangedNFTAndNoop(t *testing.T) {
	conf := serverTestConfig(t, "eth0", "10.191.0.2/32")
	base := append([]config.Peer(nil), conf.Peers...)

	var order []string
	nftCalls := 0
	origNFT := applyServerNFTForPeersFn
	origDNS := updateServerDNSPeersFn
	t.Cleanup(func() {
		applyServerNFTForPeersFn = origNFT
		updateServerDNSPeersFn = origDNS
	})
	applyServerNFTForPeersFn = func(conf *config.Config, peers []config.Peer, audit io.Writer) error {
		nftCalls++
		order = append(order, "nft")
		return nil
	}
	updateServerDNSPeersFn = func(s *dns.AuthoritativeServer, peers []config.Peer) {
		order = append(order, "dns")
	}

	tun := &ServerTunnel{
		conf:      conf,
		carrier:   &serverRecordingCarrier{order: &order},
		peersList: base,
		dnsServer: &dns.AuthoritativeServer{},
	}
	renamed := append([]config.Peer(nil), base...)
	renamed[0].Name = "renamed-a"
	if err := tun.UpdatePeers(renamed); err != nil {
		t.Fatalf("UpdatePeers rename: %v", err)
	}
	if nftCalls != 1 {
		t.Fatalf("first update nft calls = %d, want 1", nftCalls)
	}

	// Changing only the DNS name leaves the nft address rules identical.
	renamed2 := append([]config.Peer(nil), base...)
	renamed2[0].Name = "renamed-b"
	if err := tun.UpdatePeers(renamed2); err != nil {
		t.Fatalf("UpdatePeers rename2: %v", err)
	}
	if nftCalls != 1 {
		t.Errorf("nft reloaded for unchanged allowed-ips: calls = %d, want 1", nftCalls)
	}
	if want := []string{"carrier", "nft", "dns", "carrier", "dns"}; !reflect.DeepEqual(order, want) {
		t.Errorf("call order = %v, want %v", order, want)
	}

	// Identical peer list is a complete no-op across all stages.
	before := len(order)
	if err := tun.UpdatePeers(renamed2); err != nil {
		t.Fatalf("noop UpdatePeers: %v", err)
	}
	if len(order) != before {
		t.Errorf("noop update called stages: %v", order[before:])
	}
}

func TestServerUpdatePeersReloadsNFTForRelayResolution(t *testing.T) {
	conf := serverTestConfig(t, "eth0", "10.191.0.2/32")
	alice := conf.Peers[0]
	alice.Name = "alice"
	conf.Peers = []config.Peer{alice}
	conf.Server.Coord = &config.CoordConfig{RelayPairs: []config.RelayPair{{A: "alice", B: "bob"}}}
	bob := peerWithCIDRs("bob", "10.191.0.3/32")
	renamedBob := bob
	renamedBob.Name = "renamed-bob"

	var order []string
	nftCalls := 0
	origNFT := applyServerNFTForPeersFn
	origDNS := updateServerDNSPeersFn
	t.Cleanup(func() {
		applyServerNFTForPeersFn = origNFT
		updateServerDNSPeersFn = origDNS
	})
	applyServerNFTForPeersFn = func(conf *config.Config, peers []config.Peer, audit io.Writer) error {
		nftCalls++
		order = append(order, "nft")
		return nil
	}
	updateServerDNSPeersFn = func(s *dns.AuthoritativeServer, peers []config.Peer) {
		order = append(order, "dns")
	}
	tun := &ServerTunnel{
		conf:      conf,
		carrier:   &serverRecordingCarrier{order: &order},
		peersList: nil,
		dnsServer: &dns.AuthoritativeServer{},
	}

	// Baseline: relay whitelist has an unresolved name, so no relay rules render.
	if err := tun.UpdatePeers([]config.Peer{alice}); err != nil {
		t.Fatalf("UpdatePeers baseline: %v", err)
	}
	if nftCalls != 1 {
		t.Fatalf("baseline nft calls = %d, want 1", nftCalls)
	}
	before := len(order)
	if err := tun.UpdatePeers([]config.Peer{alice}); err != nil {
		t.Fatalf("noop UpdatePeers: %v", err)
	}
	if len(order) != before || nftCalls != 1 {
		t.Fatalf("noop with unresolved relay called stages: %v", order[before:])
	}

	// Registering bob completes the relay pair and adds relay rules.
	if err := tun.UpdatePeers([]config.Peer{alice, bob}); err != nil {
		t.Fatalf("UpdatePeers add bob: %v", err)
	}
	if nftCalls != 2 {
		t.Fatalf("nft calls after relay peer registration = %d, want 2", nftCalls)
	}

	// Rename bob with the same address drops relay resolution -> reload.
	if err := tun.UpdatePeers([]config.Peer{alice, renamedBob}); err != nil {
		t.Fatalf("UpdatePeers rename bob: %v", err)
	}
	if nftCalls != 3 {
		t.Errorf("nft calls after relay peer rename = %d, want 3", nftCalls)
	}

	// Renaming back restores the relay rules -> reload again.
	if err := tun.UpdatePeers([]config.Peer{alice, bob}); err != nil {
		t.Fatalf("UpdatePeers restore bob: %v", err)
	}
	if nftCalls != 4 {
		t.Errorf("nft calls after relay peer restore = %d, want 4", nftCalls)
	}

	// Identical list is still a complete no-op.
	before = len(order)
	if err := tun.UpdatePeers([]config.Peer{alice, bob}); err != nil {
		t.Fatalf("noop UpdatePeers with relay: %v", err)
	}
	if len(order) != before || nftCalls != 4 {
		t.Errorf("noop with resolved relay called stages: %v", order[before:])
	}

	// Deleting bob removes relay rules -> reload.
	if err := tun.UpdatePeers([]config.Peer{alice}); err != nil {
		t.Fatalf("UpdatePeers delete bob: %v", err)
	}
	if nftCalls != 5 {
		t.Errorf("nft calls after relay peer deletion = %d, want 5", nftCalls)
	}
}

func TestServerUpdatePeersRetriesNFTAfterFailure(t *testing.T) {
	oldConf := serverTestConfig(t, "eth0", "10.191.0.2/32")
	newConf := serverTestConfig(t, "eth0", "10.191.0.2/32", "10.191.0.3/32")
	var order []string
	nftCalls := 0
	origNFT := applyServerNFTForPeersFn
	origDNS := updateServerDNSPeersFn
	t.Cleanup(func() {
		applyServerNFTForPeersFn = origNFT
		updateServerDNSPeersFn = origDNS
	})
	applyServerNFTForPeersFn = func(conf *config.Config, peers []config.Peer, audit io.Writer) error {
		nftCalls++
		order = append(order, "nft")
		if nftCalls == 1 {
			return errors.New("nft failed")
		}
		return nil
	}
	updateServerDNSPeersFn = func(s *dns.AuthoritativeServer, peers []config.Peer) {
		order = append(order, "dns")
	}
	tun := &ServerTunnel{
		conf:      oldConf,
		carrier:   &serverRecordingCarrier{order: &order},
		peersList: append([]config.Peer(nil), oldConf.Peers...),
		dnsServer: &dns.AuthoritativeServer{},
	}
	newPeers := append([]config.Peer(nil), newConf.Peers...)
	if err := tun.UpdatePeers(newPeers); err == nil {
		t.Fatal("first UpdatePeers succeeded, want nft failure")
	}
	if err := tun.UpdatePeers(newPeers); err != nil {
		t.Fatalf("retry UpdatePeers: %v", err)
	}
	if nftCalls != 2 {
		t.Errorf("nft calls across failed+retry = %d, want 2", nftCalls)
	}
	if got := tun.PeerCount(); got != len(newPeers) {
		t.Errorf("PeerCount = %d, want %d", got, len(newPeers))
	}
}
