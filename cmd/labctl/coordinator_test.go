package main

import (
	"crypto/sha256"
	"encoding/base64"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"woobeat/internal/config"
	"woobeat/internal/coord"
)

func mustPrefix(t *testing.T, s string) netip.Prefix {
	t.Helper()
	p, err := netip.ParsePrefix(s)
	if err != nil {
		t.Fatalf("parse prefix %q: %v", s, err)
	}
	return p
}

func mustPrefixList(t *testing.T, s string) config.PrefixList {
	t.Helper()
	list, err := config.NewPrefixList([]netip.Prefix{mustPrefix(t, s)})
	if err != nil {
		t.Fatalf("prefix list %q: %v", s, err)
	}
	return list
}

func mustAddr(t *testing.T, s string) netip.Addr {
	t.Helper()
	a, err := netip.ParseAddr(s)
	if err != nil {
		t.Fatalf("parse addr %q: %v", s, err)
	}
	return a
}

func testPubKey(b byte) string {
	raw := make([]byte, 32)
	for i := range raw {
		raw[i] = b
	}
	return base64.StdEncoding.EncodeToString(raw)
}

func testSnapshot() coord.Snapshot {
	return coord.Snapshot{
		Version: 7,
		Server: coord.ServerInfo{
			PublicKey:  testPubKey(2),
			Endpoint:   "198.51.100.1:51820",
			TunnelAddr: "10.191.0.1",
			Pool:       "10.191.0.0/24",
			DNSSuffix:  "woobeat",
		},
		Peers: []coord.Node{
			{Name: "alice", PublicKey: testPubKey(3), AllowedIP: "10.191.0.2"},
			{Name: "bob", PublicKey: testPubKey(4), AllowedIP: "10.191.0.3"},
		},
		DNS: map[string]string{
			"alice": "10.191.0.2",
			"bob":   "10.191.0.3",
			"bad":   "not-an-ip",
		},
	}
}

func TestApplySnapshotMatchesByPublicKeyBeforeName(t *testing.T) {
	conf := &config.Config{DNS: &config.DNSConfig{}}
	snap := testSnapshot()

	// ownName points at alice, but the public key belongs to bob: the key wins.
	if err := applySnapshotToConfig(conf, snap, testPubKey(4), "alice"); err != nil {
		t.Fatalf("applySnapshotToConfig: %v", err)
	}

	addrs := conf.Addresses.Prefixes()
	if len(addrs) != 1 || addrs[0] != mustPrefix(t, "10.191.0.3/24") {
		t.Fatalf("Addresses = %v, want [10.191.0.3/24]", addrs)
	}
	if len(conf.Peers) != 1 {
		t.Fatalf("Peers = %d, want 1", len(conf.Peers))
	}
	server := conf.Peers[0]
	if server.PublicKey.String() != testPubKey(2) {
		t.Errorf("server public key = %q, want %q", server.PublicKey, testPubKey(2))
	}
	if server.Endpoint.String() != "198.51.100.1:51820" {
		t.Errorf("server endpoint = %q", server.Endpoint)
	}
	allowed := server.AllowedIPs.Prefixes()
	if len(allowed) != 1 || allowed[0] != mustPrefix(t, "10.191.0.0/24") {
		t.Errorf("server allowed-ips = %v, want [10.191.0.0/24]", allowed)
	}

	if conf.DNS.LocalSuffix != "woobeat" {
		t.Errorf("LocalSuffix = %q, want woobeat", conf.DNS.LocalSuffix)
	}
	if conf.DNS.LocalRecords["alice"] != mustAddr(t, "10.191.0.2") || conf.DNS.LocalRecords["bob"] != mustAddr(t, "10.191.0.3") {
		t.Errorf("LocalRecords = %v", conf.DNS.LocalRecords)
	}
	if _, ok := conf.DNS.LocalRecords["bad"]; ok {
		t.Errorf("LocalRecords kept invalid entry: %v", conf.DNS.LocalRecords)
	}
	if len(conf.DNS.TunnelUpstream) != 1 || conf.DNS.TunnelUpstream[0].Host != "10.191.0.1" || conf.DNS.TunnelUpstream[0].Port != 53 {
		t.Errorf("TunnelUpstream = %v, want [10.191.0.1:53]", conf.DNS.TunnelUpstream)
	}
}

func TestApplySnapshotFallsBackToName(t *testing.T) {
	conf := &config.Config{DNS: &config.DNSConfig{TunnelUpstream: []config.Endpoint{{Host: "1.1.1.1", Port: 53}}}}
	if err := applySnapshotToConfig(conf, testSnapshot(), testPubKey(9), "alice"); err != nil {
		t.Fatalf("applySnapshotToConfig: %v", err)
	}
	addrs := conf.Addresses.Prefixes()
	if len(addrs) != 1 || addrs[0] != mustPrefix(t, "10.191.0.2/24") {
		t.Fatalf("Addresses = %v, want [10.191.0.2/24]", addrs)
	}
	// Existing TunnelUpstream must be preserved.
	if len(conf.DNS.TunnelUpstream) != 1 || conf.DNS.TunnelUpstream[0].Host != "1.1.1.1" {
		t.Errorf("TunnelUpstream = %v, want existing 1.1.1.1", conf.DNS.TunnelUpstream)
	}
}

func TestApplySnapshotMissingSelf(t *testing.T) {
	conf := &config.Config{}
	err := applySnapshotToConfig(conf, testSnapshot(), testPubKey(9), "missing")
	if err == nil {
		t.Fatal("applySnapshotToConfig succeeded, want error for missing node")
	}
	if !strings.Contains(err.Error(), "missing") {
		t.Errorf("error = %v, want it to name the missing node", err)
	}
}

func TestApplySnapshotNilDNSAndBadPool(t *testing.T) {
	conf := &config.Config{}
	if err := applySnapshotToConfig(conf, testSnapshot(), testPubKey(3), "alice"); err != nil {
		t.Fatalf("applySnapshotToConfig with nil DNS: %v", err)
	}
	if conf.DNS != nil {
		t.Errorf("DNS changed from nil: %v", conf.DNS)
	}

	snap := testSnapshot()
	snap.Server.Pool = "not-a-prefix"
	conf = &config.Config{DNS: &config.DNSConfig{}}
	if err := applySnapshotToConfig(conf, snap, testPubKey(3), "alice"); err == nil {
		t.Fatal("applySnapshotToConfig accepted a bad server pool")
	}
}

func TestPeersFromSnapshotAllNodesHostRoutes(t *testing.T) {
	snap := testSnapshot()
	snap.Peers = append(snap.Peers, coord.Node{Name: "carol", PublicKey: testPubKey(5), AllowedIP: "10.191.0.4"})
	snap.Peers = append(snap.Peers, coord.Node{Name: "broken", PublicKey: "not-base64", AllowedIP: "10.191.0.5"})

	peers := peersFromSnapshot(snap)
	if len(peers) != 3 {
		t.Fatalf("peersFromSnapshot len = %d, want 3", len(peers))
	}
	want := map[string]string{
		"alice": "10.191.0.2/32",
		"bob":   "10.191.0.3/32",
		"carol": "10.191.0.4/32",
	}
	for _, p := range peers {
		prefixes := p.AllowedIPs.Prefixes()
		if len(prefixes) != 1 {
			t.Errorf("peer %q allowed-ips = %v, want one host route", p.Name, prefixes)
			continue
		}
		if got := prefixes[0].String(); got != want[p.Name] {
			t.Errorf("peer %q allowed-ip = %s, want %s", p.Name, got, want[p.Name])
		}
		if prefixes[0].Bits() != 32 {
			t.Errorf("peer %q prefix bits = %d, want 32", p.Name, prefixes[0].Bits())
		}
	}
}

func TestServerPeerFromSnapshot(t *testing.T) {
	peer, err := serverPeerFromSnapshot(testSnapshot())
	if err != nil {
		t.Fatalf("serverPeerFromSnapshot: %v", err)
	}
	if peer.PublicKey.String() != testPubKey(2) {
		t.Errorf("public key = %q", peer.PublicKey)
	}
	if peer.Endpoint.String() != "198.51.100.1:51820" {
		t.Errorf("endpoint = %q", peer.Endpoint)
	}
	if got := peer.AllowedIPs.Prefixes(); len(got) != 1 || got[0] != mustPrefix(t, "10.191.0.0/24") {
		t.Errorf("allowed-ips = %v", got)
	}
}

func TestLocalRecordsFromSnapshotSkipsInvalid(t *testing.T) {
	snap := coord.Snapshot{DNS: map[string]string{
		"good":  "10.0.0.2",
		"bad":   "not-an-ip",
		"":      "10.0.0.3",
		"other": " 10.0.0.4 ",
	}}
	got := localRecordsFromSnapshot(snap)
	if len(got) != 2 {
		t.Fatalf("localRecordsFromSnapshot = %v, want 2 entries", got)
	}
	if got["good"] != mustAddr(t, "10.0.0.2") || got["other"] != mustAddr(t, "10.0.0.4") {
		t.Errorf("localRecordsFromSnapshot = %v", got)
	}
}

func TestLoadBootstrapTokenHashes(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tokens.txt")
	body := "# comment line\n\n  token-a  \n\t\n#another\ntoken-b\r\n"
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatalf("write tokens: %v", err)
	}
	hashes, err := loadBootstrapTokenHashes(path)
	if err != nil {
		t.Fatalf("loadBootstrapTokenHashes: %v", err)
	}
	if len(hashes) != 2 {
		t.Fatalf("hashes = %d, want 2", len(hashes))
	}
	wantA := sha256.Sum256([]byte("token-a"))
	wantB := sha256.Sum256([]byte("token-b"))
	if len(hashes[0]) != sha256.Size || len(hashes[1]) != sha256.Size {
		t.Fatalf("hash lengths = %d, %d, want %d", len(hashes[0]), len(hashes[1]), sha256.Size)
	}
	if string(hashes[0]) != string(wantA[:]) || string(hashes[1]) != string(wantB[:]) {
		t.Errorf("hashes do not match sha256 of trimmed tokens")
	}
}

func TestLoadBootstrapTokenHashesRejectsPermissiveMode(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("windows synthesizes permissive mode bits; 0600 check is unix-only")
	}
	path := filepath.Join(t.TempDir(), "tokens.txt")
	if err := os.WriteFile(path, []byte("token-a\n"), 0o644); err != nil {
		t.Fatalf("write tokens: %v", err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatalf("chmod tokens: %v", err)
	}
	_, err := loadBootstrapTokenHashes(path)
	if err == nil {
		t.Fatal("loadBootstrapTokenHashes succeeded on a 0644 token file, want chmod 600 error")
	}
	if !strings.Contains(err.Error(), "chmod 600") || !strings.Contains(err.Error(), path) {
		t.Errorf("error = %v, want it to name %s and chmod 600", err, path)
	}
	// The same file at 0600 is accepted.
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatalf("chmod tokens 0600: %v", err)
	}
	if _, err := loadBootstrapTokenHashes(path); err != nil {
		t.Errorf("loadBootstrapTokenHashes on 0600 file: %v", err)
	}
}

func TestLoadBootstrapTokenHashesMissingFileNamesPath(t *testing.T) {
	path := filepath.Join(t.TempDir(), "absent.txt")
	_, err := loadBootstrapTokenHashes(path)
	if err == nil {
		t.Fatal("loadBootstrapTokenHashes succeeded, want error")
	}
	if !strings.Contains(err.Error(), path) {
		t.Errorf("error = %v, want it to include path %s", err, path)
	}
}

func TestApplySnapshotWidensServerPeerWithTunnelDestinationCIDRs(t *testing.T) {
	conf := &config.Config{
		DNS: &config.DNSConfig{},
		Rules: []config.Rule{
			{Match: config.RuleMatch{DestinationCIDR: mustPrefixList(t, "198.18.77.0/24")}, Action: config.ActionTunnel},
			{Match: config.RuleMatch{DestinationCIDR: mustPrefixList(t, "203.0.113.0/24")}, Action: config.ActionDirect},
		},
	}
	if err := applySnapshotToConfig(conf, testSnapshot(), testPubKey(4), "bob"); err != nil {
		t.Fatalf("applySnapshotToConfig: %v", err)
	}
	if len(conf.Peers) != 1 {
		t.Fatalf("Peers = %d, want 1", len(conf.Peers))
	}
	allowed := conf.Peers[0].AllowedIPs.Prefixes()
	if len(allowed) != 2 {
		t.Fatalf("server allowed-ips = %v, want pool + egress CIDR", allowed)
	}
	set := map[netip.Prefix]bool{}
	for _, p := range allowed {
		set[p] = true
	}
	if !set[mustPrefix(t, "10.191.0.0/24")] || !set[mustPrefix(t, "198.18.77.0/24")] {
		t.Errorf("server allowed-ips = %v, want [10.191.0.0/24 198.18.77.0/24]", allowed)
	}
	if set[mustPrefix(t, "203.0.113.0/24")] {
		t.Errorf("server allowed-ips = %v, direct rule CIDR must not be widened", allowed)
	}
	// The poll path must agree with bring-up.
	peer, err := serverPeerFromSnapshotWithRoutes(testSnapshot(), tunnelDestinationCIDRs(conf))
	if err != nil {
		t.Fatalf("serverPeerFromSnapshotWithRoutes: %v", err)
	}
	if len(peer.AllowedIPs.Prefixes()) != 2 {
		t.Errorf("poll peer allowed-ips = %v, want 2", peer.AllowedIPs.Prefixes())
	}
}

func TestEndpointCandidateStrings(t *testing.T) {
	got := endpointCandidateStrings([]netip.AddrPort{
		netip.MustParseAddrPort("192.168.1.10:51820"),
		netip.MustParseAddrPort("10.0.0.5:51820"),
		netip.MustParseAddrPort("192.168.1.10:51820"),
		{},
	})
	want := []string{"10.0.0.5:51820", "192.168.1.10:51820"}
	if !slices.Equal(got, want) {
		t.Fatalf("endpointCandidateStrings = %v, want %v", got, want)
	}
	if got := endpointCandidateStrings(nil); len(got) != 0 {
		t.Fatalf("endpointCandidateStrings(nil) = %v, want empty", got)
	}
}

func TestEndpointsChangedAndSame(t *testing.T) {
	base := []string{"192.168.1.10:51820", "10.0.0.5:51820"}
	reordered := []string{" 10.0.0.5:51820 ", "192.168.1.10:51820", "10.0.0.5:51820"}
	if !sameEndpointList(base, reordered) {
		t.Fatal("reordered/duplicate list must compare equal")
	}
	if endpointsChanged(base, reordered) {
		t.Fatal("reordered identical set reported as changed")
	}
	if !endpointsChanged(base, []string{"10.0.0.5:51820"}) {
		t.Fatal("removed candidate must be detected as changed")
	}
	if !endpointsChanged(base, []string{"10.0.0.5:51820", "192.168.1.10:51821"}) {
		t.Fatal("changed port must be detected as changed")
	}
	if !endpointsChanged(base, []string{"10.0.0.5:51820", "192.168.1.10:51820", "172.16.0.2:51820"}) {
		t.Fatal("added candidate must be detected as changed")
	}
	if endpointsChanged(nil, []string{"", "  "}) {
		t.Fatal("empty lists must compare equal")
	}
	if !endpointsChanged(nil, []string{"10.0.0.5:51820"}) {
		t.Fatal("first non-empty report must be detected as changed")
	}
}

func TestEndpointReportDecisionReportsOnlyOnListChange(t *testing.T) {
	state := endpointRefreshState{advertise: true}
	first := []string{"192.168.1.10:51820", "10.0.0.5:51820"}
	report, desired := state.decide(first)
	if !report {
		t.Fatal("first sample must be reported")
	}
	want := []string{"10.0.0.5:51820", "192.168.1.10:51820"}
	if !slices.Equal(desired, want) {
		t.Fatalf("desired = %v, want %v", desired, want)
	}
	state.commit(desired)

	// Same set in a different order/with duplicates must not PUT.
	report, _ = state.decide([]string{" 10.0.0.5:51820 ", "192.168.1.10:51820", "10.0.0.5:51820"})
	if report {
		t.Fatal("unchanged reordered sample reported as changed")
	}

	// A changed list reports; an uncommitted (failed) report retries.
	changed := []string{"10.0.0.5:51820"}
	report, desired = state.decide(changed)
	if !report || !slices.Equal(desired, changed) {
		t.Fatalf("changed sample = (%v, %v), want (true, %v)", report, desired, changed)
	}
	report, desired = state.decide(changed)
	if !report || !slices.Equal(desired, changed) {
		t.Fatalf("retry after failed commit = (%v, %v), want (true, %v)", report, desired, changed)
	}
	state.commit(desired)
	report, _ = state.decide(changed)
	if report {
		t.Fatal("committed sample reported twice")
	}
}

func TestEndpointRefreshDisabledAdvertiseDoesNotReport(t *testing.T) {
	state := endpointRefreshState{advertise: false}
	// Existing opt-out behavior: withdraw earlier candidates once with an
	// empty list, but never report local candidates.
	report, desired := state.decide([]string{"10.0.0.5:51820"})
	if !report || len(desired) != 0 {
		t.Fatalf("initial withdrawal = (%v, %v), want (true, [])", report, desired)
	}
	state.commit(desired)

	for i := 0; i < 5; i++ {
		if state.onPeriodicTick() {
			t.Fatal("periodic resample triggered while advertise is false")
		}
		report, desired := state.decide([]string{"10.0.0.5:51820"})
		if report || len(desired) != 0 {
			t.Fatalf("disabled advertise reported (%v, %v)", report, desired)
		}
	}
	if state.resamples != 0 {
		t.Fatalf("resamples = %d, want 0", state.resamples)
	}
}

func TestEndpointRefreshPeriodicTriggerCount(t *testing.T) {
	state := endpointRefreshState{advertise: true}
	report, desired := state.decide([]string{"10.0.0.5:51820"})
	if !report {
		t.Fatal("initial sample must be reported")
	}
	state.commit(desired)

	reports := 0
	for i := 0; i < 10; i++ {
		if !state.onPeriodicTick() {
			t.Fatalf("periodic trigger %d skipped while advertise is true", i)
		}
		report, desired := state.decide([]string{"10.0.0.5:51820"})
		if report {
			reports++
			state.commit(desired)
		}
	}
	if state.resamples != 10 || reports != 0 {
		t.Fatalf("unchanged ticks: resamples=%d reports=%d, want 10/0", state.resamples, reports)
	}

	// Candidate changes once among further ticks: exactly one PUT.
	for i := 0; i < 5; i++ {
		if !state.onPeriodicTick() {
			t.Fatalf("periodic trigger %d skipped while advertise is true", i)
		}
		candidates := []string{"10.0.0.5:51820"}
		if i >= 2 {
			candidates = []string{"10.0.0.5:51820", "172.16.0.2:51820"}
		}
		report, desired := state.decide(candidates)
		if report {
			reports++
			state.commit(desired)
		}
	}
	if state.resamples != 15 || reports != 1 {
		t.Fatalf("changed ticks: resamples=%d reports=%d, want 15/1", state.resamples, reports)
	}
}
