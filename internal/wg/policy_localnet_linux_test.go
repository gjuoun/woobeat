//go:build linux

package wg

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"woobeat/internal/config"
)

func newRouteLocalnetTestPolicy() *linuxPolicy {
	return &linuxPolicy{
		stopCh: make(chan struct{}),
		runner: &Runner{Run: func(string, ...string) error { return nil }},
	}
}

// TestPolicyRouteLocalnetRecordsAndRestores pins the policy layer sequence:
// read the original 0, write 1, then Close writes the original 0 back.
func TestPolicyRouteLocalnetRecordsAndRestores(t *testing.T) {
	path := filepath.Join(t.TempDir(), "route_localnet")
	if err := os.WriteFile(path, []byte("0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	oldPath := routeLocalnetPath
	routeLocalnetPath = path
	t.Cleanup(func() { routeLocalnetPath = oldPath })

	lp := newRouteLocalnetTestPolicy()
	lp.enableRouteLocalnet()
	if lp.routeLocalnetOrig == nil || *lp.routeLocalnetOrig != 0 {
		t.Fatalf("routeLocalnetOrig = %v, want 0", lp.routeLocalnetOrig)
	}
	if !lp.routeLocalnetSet {
		t.Error("routeLocalnetSet = false after writing 1, want true")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.TrimSpace(string(data)); got != "1" {
		t.Fatalf("route_localnet after enable = %q, want 1", got)
	}

	if err := lp.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	data, err = os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.TrimSpace(string(data)); got != "0" {
		t.Errorf("route_localnet after Close = %q, want original 0", got)
	}
	if lp.routeLocalnetOrig != nil || lp.routeLocalnetSet {
		t.Errorf("policy still records route_localnet after Close: orig=%v set=%v", lp.routeLocalnetOrig, lp.routeLocalnetSet)
	}
}

// TestPolicyRouteLocalnetAlreadyOneNoWrite pins that an original value of 1
// is left untouched: neither enable nor Close writes the sysctl.
func TestPolicyRouteLocalnetAlreadyOneNoWrite(t *testing.T) {
	path := filepath.Join(t.TempDir(), "route_localnet")
	if err := os.WriteFile(path, []byte("1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	oldPath, oldWrite := routeLocalnetPath, writeRouteLocalnet
	routeLocalnetPath = path
	writes := 0
	writeRouteLocalnet = func(value int) error {
		writes++
		return oldWrite(value)
	}
	t.Cleanup(func() {
		routeLocalnetPath = oldPath
		writeRouteLocalnet = oldWrite
	})

	lp := newRouteLocalnetTestPolicy()
	lp.enableRouteLocalnet()
	if writes != 0 {
		t.Fatalf("enable wrote route_localnet %d times when orig=1, want 0", writes)
	}
	if lp.routeLocalnetOrig != nil || lp.routeLocalnetSet {
		t.Errorf("policy recorded a change for orig=1: orig=%v set=%v", lp.routeLocalnetOrig, lp.routeLocalnetSet)
	}
	if err := lp.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if writes != 0 {
		t.Errorf("Close wrote route_localnet %d times when orig=1, want 0", writes)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.TrimSpace(string(data)); got != "1" {
		t.Errorf("route_localnet after Close = %q, want 1", got)
	}
}

// TestTunnelStateIncludesRouteLocalnetOrig pins that Tunnel.State exposes the
// original recorded by the policy so down can restore it.
func TestTunnelStateIncludesRouteLocalnetOrig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "route_localnet")
	if err := os.WriteFile(path, []byte("0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	oldPath := routeLocalnetPath
	routeLocalnetPath = path
	t.Cleanup(func() { routeLocalnetPath = oldPath })

	lp := newRouteLocalnetTestPolicy()
	lp.enableRouteLocalnet()
	tunnel := &Tunnel{
		iface:  "woobeat",
		conf:   &config.Config{Addresses: config.PrefixList{netip.MustParsePrefix("10.191.0.2/24")}},
		policy: lp,
	}
	state := tunnel.State("/tmp/woobeat.yaml")
	if state.RouteLocalnetOrig == nil || *state.RouteLocalnetOrig != 0 {
		t.Errorf("State.RouteLocalnetOrig = %v, want non-nil 0", state.RouteLocalnetOrig)
	}
}
