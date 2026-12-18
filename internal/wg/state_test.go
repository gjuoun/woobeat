package wg

import (
	"encoding/json"
	"errors"
	"io"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"
)

// TestCleanupServerLeftovers pins the server teardown sequence: delete the
// NAT table through the Runner, restore ip_forward, delete the interface,
// and ignore any recorded routes.
func TestCleanupServerLeftovers(t *testing.T) {
	rec := newRecorder()
	orig := 0
	var restored *int
	var deleted string
	state := State{
		Interface:     "woobeat-srv",
		Kind:          "server",
		NATTable:      "woobeat_srv",
		IPForwardOrig: &orig,
		Routes:        []string{"203.0.113.0/24"},
	}
	err := cleanupServerLeftovers(rec.runner(), state,
		func(value int) error { restored = &value; return nil },
		func(name string) error { deleted = name; return nil })
	if err != nil {
		t.Fatalf("cleanupServerLeftovers: %v", err)
	}
	want := [][]string{{"nft", "delete", "table", "inet", "woobeat_srv"}}
	if !reflect.DeepEqual(rec.cmds, want) {
		t.Errorf("commands = %v, want %v", rec.cmds, want)
	}
	if restored == nil || *restored != 0 {
		t.Errorf("restored ip_forward = %v, want 0", restored)
	}
	if deleted != "woobeat-srv" {
		t.Errorf("deleted interface = %q, want woobeat-srv", deleted)
	}
}

// TestCleanupServerLeftoversDefaults checks the empty-NATTable fallback and
// that no ip_forward write happens when the original value was not recorded.
func TestCleanupServerLeftoversDefaults(t *testing.T) {
	rec := newRecorder()
	restored := false
	var deleted string
	state := State{Interface: "woobeat0", Kind: "server"}
	err := cleanupServerLeftovers(rec.runner(), state,
		func(int) error { restored = true; return nil },
		func(name string) error { deleted = name; return nil })
	if err != nil {
		t.Fatalf("cleanupServerLeftovers: %v", err)
	}
	want := [][]string{{"nft", "delete", "table", "inet", "woobeat_srv"}}
	if !reflect.DeepEqual(rec.cmds, want) {
		t.Errorf("commands = %v, want %v", rec.cmds, want)
	}
	if restored {
		t.Error("ip_forward restored despite nil IPForwardOrig")
	}
	if deleted != "" {
		t.Errorf("deleted interface = %q, want none (woobeat0 is not the server interface)", deleted)
	}
}

// TestCleanupServerLeftoversToleratesMissingTable checks that a missing nft
// table does not stop the ip_forward restore or the interface delete.
func TestCleanupServerLeftoversToleratesMissingTable(t *testing.T) {
	rec := newRecorder()
	rec.err = errors.New("exit status 1: Error: No such file or directory")
	orig := 0
	var restored *int
	var deleted string
	state := State{
		Interface:     "woobeat-srv",
		Kind:          "server",
		IPForwardOrig: &orig,
	}
	err := cleanupServerLeftovers(rec.runner(), state,
		func(value int) error { restored = &value; return nil },
		func(name string) error { deleted = name; return nil })
	if err != nil {
		t.Fatalf("cleanupServerLeftovers: %v, want missing-table tolerance", err)
	}
	if restored == nil || *restored != 0 {
		t.Errorf("restored ip_forward = %v, want 0", restored)
	}
	if deleted != "woobeat-srv" {
		t.Errorf("deleted interface = %q, want woobeat-srv", deleted)
	}
}

// TestCleanupLeftoversServerDarwin checks that darwin refuses server
// teardown loudly instead of silently succeeding.
func TestCleanupLeftoversServerDarwin(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("server leftover refusal is darwin-specific")
	}
	err := CleanupLeftovers(State{Kind: "server", Interface: "woobeat-srv"}, io.Discard)
	if !errors.Is(err, ErrUnsupportedServer) {
		t.Fatalf("CleanupLeftovers(server) = %v, want ErrUnsupportedServer", err)
	}
}

// TestClientStateJSONOmitsServerFields guards the omitempty contract: a
// client state must not grow server-only fields.
func TestClientStateJSONOmitsServerFields(t *testing.T) {
	s := State{
		Interface: "woobeat",
		Address:   "10.191.0.2/24",
		Routes:    []string{"10.191.0.0/24"},
		Config:    "/tmp/woobeat.yaml",
		PID:       123,
		StartedAt: time.Unix(1700000000, 0).UTC(),
	}
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	for _, key := range []string{"\"kind\"", "\"egress\"", "\"ip_forward_orig\"", "\"route_localnet_orig\"", "\"nat_table\"", "\"listen_port\""} {
		if strings.Contains(string(b), key) {
			t.Errorf("client state JSON contains %s: %s", key, b)
		}
	}
	if !strings.Contains(string(b), "\"interface\":\"woobeat\"") {
		t.Errorf("client state JSON missing interface field: %s", b)
	}
}

// TestCleanupServerLeftoversIgnoresForeignArtifacts pins the exact-match
// contract: a foreign nft table name, a recorded orig of 1, and a foreign
// interface name are all left alone.
func TestCleanupServerLeftoversIgnoresForeignArtifacts(t *testing.T) {
	rec := newRecorder()
	orig := 1
	restored := false
	deleted := false
	state := State{
		Interface:     "eth0",
		Kind:          "server",
		NATTable:      "other_srv",
		IPForwardOrig: &orig,
	}
	err := cleanupServerLeftovers(rec.runner(), state,
		func(int) error { restored = true; return nil },
		func(string) error { deleted = true; return nil })
	if err != nil {
		t.Fatalf("cleanupServerLeftovers: %v", err)
	}
	if len(rec.cmds) != 0 {
		t.Errorf("commands = %v, want none for a foreign nft table", rec.cmds)
	}
	if restored {
		t.Error("ip_forward restored despite orig=1 (only orig=0 is restored)")
	}
	if deleted {
		t.Error("foreign interface eth0 was deleted")
	}
}

// TestCleanupServerLeftoversIdempotent pins that a second server cleanup
// over already-removed artifacts (missing table, missing link) is not an
// error.
func TestCleanupServerLeftoversIdempotent(t *testing.T) {
	rec := newRecorder()
	rec.err = errors.New("exit status 2: RTNETLINK answers: No such process")
	orig := 0
	state := State{
		Interface:     "woobeat-srv",
		Kind:          "server",
		IPForwardOrig: &orig,
	}
	for i := 0; i < 2; i++ {
		err := cleanupServerLeftovers(rec.runner(), state,
			func(int) error { return nil },
			func(string) error { return errors.New("link not found: no such device") })
		if err != nil {
			t.Fatalf("cleanup run %d: %v, want idempotent", i, err)
		}
	}
}

// TestCleanupClientLeftovers pins the client sequence: recorded routes are
// deleted through the recorded interface, then only the woobeat interface
// itself is deleted. A foreign interface name keeps its routes deleted by
// record but is itself left alone.
func TestCleanupClientLeftovers(t *testing.T) {
	rec := newRecorder()
	var deleted string
	state := State{
		Interface: "woobeat",
		Routes:    []string{"203.0.113.0/24", "198.51.100.0/24"},
	}
	err := cleanupClientLeftovers(rec.runner(), state,
		nil,
		func(name string) error { deleted = name; return nil })
	if err != nil {
		t.Fatalf("cleanupClientLeftovers: %v", err)
	}
	want := [][]string{
		{"ip", "route", "del", "203.0.113.0/24", "dev", "woobeat"},
		{"ip", "route", "del", "198.51.100.0/24", "dev", "woobeat"},
	}
	if !reflect.DeepEqual(rec.cmds, want) {
		t.Errorf("commands = %v, want %v", rec.cmds, want)
	}
	if deleted != "woobeat" {
		t.Errorf("deleted interface = %q, want woobeat", deleted)
	}
}

// TestCleanupClientLeftoversForeignInterface checks that a state file
// naming a foreign interface is not used to delete that interface, while
// the recorded routes are still issued for removal.
func TestCleanupClientLeftoversForeignInterface(t *testing.T) {
	rec := newRecorder()
	deleted := false
	state := State{Interface: "eth0", Routes: []string{"203.0.113.0/24"}}
	err := cleanupClientLeftovers(rec.runner(), state,
		nil,
		func(string) error { deleted = true; return nil })
	if err != nil {
		t.Fatalf("cleanupClientLeftovers: %v", err)
	}
	if deleted {
		t.Error("foreign interface eth0 was deleted")
	}
	want := [][]string{{"ip", "route", "del", "203.0.113.0/24", "dev", "eth0"}}
	if !reflect.DeepEqual(rec.cmds, want) {
		t.Errorf("commands = %v, want %v", rec.cmds, want)
	}
}

// TestCleanupClientLeftoversIdempotentAndBadRoute pins that already-gone
// routes are not errors, while a malformed recorded route is reported.
func TestCleanupClientLeftoversIdempotentAndBadRoute(t *testing.T) {
	rec := newRecorder()
	rec.err = errors.New("exit status 2: RTNETLINK answers: No such process")
	state := State{Interface: "woobeat", Routes: []string{"203.0.113.0/24"}}
	err := cleanupClientLeftovers(rec.runner(), state,
		nil,
		func(string) error { return errors.New("Cannot find device") })
	if err != nil {
		t.Fatalf("cleanupClientLeftovers: %v, want idempotent", err)
	}
	bad := State{Interface: "woobeat", Routes: []string{"not-a-prefix"}}
	if err := cleanupClientLeftovers(rec.runner(), bad,
		nil,
		func(string) error { return nil }); err == nil {
		t.Error("cleanupClientLeftovers(bad route) = nil, want an error")
	}
}

// TestStateJSONRoundTrip pins state parsing: a client state (route_table
// present, server fields absent) and a server state (ip_forward_orig=0
// preserved as a non-nil pointer) survive a JSON round trip.
func TestStateJSONRoundTrip(t *testing.T) {
	orig := 0
	client := State{
		Interface: "woobeat", Address: "10.191.0.2/24", Carrier: "kernel",
		RouteTable: 51820, Routes: []string{"203.0.113.0/24"},
		Config: "/tmp/c.yaml", PID: 42, StartedAt: time.Unix(1700000000, 0).UTC(),
	}
	b, err := json.Marshal(client)
	if err != nil {
		t.Fatalf("Marshal client: %v", err)
	}
	var gotClient State
	if err := json.Unmarshal(b, &gotClient); err != nil {
		t.Fatalf("Unmarshal client: %v", err)
	}
	if gotClient.RouteTable != 51820 || gotClient.IPForwardOrig != nil || gotClient.Kind != "" {
		t.Errorf("client round trip = %+v, want route_table 51820 and no server fields", gotClient)
	}
	server := State{
		Interface: "woobeat-srv", Kind: "server", NATTable: "woobeat_srv",
		IPForwardOrig: &orig, ListenPort: 51820, PID: 7,
	}
	b, err = json.Marshal(server)
	if err != nil {
		t.Fatalf("Marshal server: %v", err)
	}
	var gotServer State
	if err := json.Unmarshal(b, &gotServer); err != nil {
		t.Fatalf("Unmarshal server: %v", err)
	}
	if gotServer.IPForwardOrig == nil || *gotServer.IPForwardOrig != 0 {
		t.Errorf("server ip_forward_orig = %v, want non-nil 0", gotServer.IPForwardOrig)
	}
	if !strings.Contains(string(b), "\"ip_forward_orig\":0") {
		t.Errorf("server JSON missing ip_forward_orig:0: %s", b)
	}
}

// TestStateJSONRoundTripRouteLocalnetOrig pins that a recorded
// route_localnet_orig=0 survives a JSON round trip as a non-nil pointer and
// that an unrecorded value stays omitted.
func TestStateJSONRoundTripRouteLocalnetOrig(t *testing.T) {
	orig := 0
	s := State{Interface: "woobeat", RouteLocalnetOrig: &orig}
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	if !strings.Contains(string(b), "\"route_localnet_orig\":0") {
		t.Errorf("state JSON missing route_localnet_orig:0: %s", b)
	}
	var got State
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	if got.RouteLocalnetOrig == nil || *got.RouteLocalnetOrig != 0 {
		t.Errorf("route_localnet_orig = %v, want non-nil 0", got.RouteLocalnetOrig)
	}
	empty, err := json.Marshal(State{Interface: "woobeat"})
	if err != nil {
		t.Fatalf("Marshal empty: %v", err)
	}
	if strings.Contains(string(empty), "route_localnet_orig") {
		t.Errorf("nil RouteLocalnetOrig was not omitted: %s", empty)
	}
}

// TestCleanupClientLeftoversRestoresRouteLocalnet pins that leftover cleanup
// writes the recorded route_localnet original back.
func TestCleanupClientLeftoversRestoresRouteLocalnet(t *testing.T) {
	rec := newRecorder()
	orig := 0
	var restored *int
	deleted := ""
	state := State{Interface: "woobeat", RouteLocalnetOrig: &orig}
	err := cleanupClientLeftovers(rec.runner(), state,
		func(value int) error { restored = &value; return nil },
		func(name string) error { deleted = name; return nil })
	if err != nil {
		t.Fatalf("cleanupClientLeftovers: %v", err)
	}
	if restored == nil || *restored != 0 {
		t.Errorf("restored route_localnet = %v, want 0", restored)
	}
	if deleted != "woobeat" {
		t.Errorf("deleted interface = %q, want woobeat", deleted)
	}
}

// TestCleanupClientLeftoversRouteLocalnetErrorContinues pins that a failed
// route_localnet restore is reported but does not stop the remaining client
// cleanup.
func TestCleanupClientLeftoversRouteLocalnetErrorContinues(t *testing.T) {
	rec := newRecorder()
	orig := 0
	deleted := ""
	state := State{
		Interface:         "woobeat",
		Routes:            []string{"203.0.113.0/24"},
		RouteLocalnetOrig: &orig,
	}
	err := cleanupClientLeftovers(rec.runner(), state,
		func(int) error { return errors.New("sysctl write denied") },
		func(name string) error { deleted = name; return nil })
	if err == nil || !strings.Contains(err.Error(), "route_localnet") {
		t.Fatalf("cleanupClientLeftovers = %v, want route_localnet restore error", err)
	}
	want := [][]string{{"ip", "route", "del", "203.0.113.0/24", "dev", "woobeat"}}
	if !reflect.DeepEqual(rec.cmds, want) {
		t.Errorf("commands = %v, want %v", rec.cmds, want)
	}
	if deleted != "woobeat" {
		t.Errorf("deleted interface = %q, want woobeat", deleted)
	}
}
