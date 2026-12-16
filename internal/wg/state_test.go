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
	if deleted != "woobeat0" {
		t.Errorf("deleted interface = %q, want woobeat0", deleted)
	}
}

// TestCleanupServerLeftoversToleratesMissingTable checks that a missing nft
// table does not stop the ip_forward restore or the interface delete.
func TestCleanupServerLeftoversToleratesMissingTable(t *testing.T) {
	rec := newRecorder()
	rec.err = errors.New("exit status 1: Error: No such file or directory")
	orig := 1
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
	if restored == nil || *restored != 1 {
		t.Errorf("restored ip_forward = %v, want 1", restored)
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
	for _, key := range []string{"\"kind\"", "\"egress\"", "\"ip_forward_orig\"", "\"nat_table\"", "\"listen_port\""} {
		if strings.Contains(string(b), key) {
			t.Errorf("client state JSON contains %s: %s", key, b)
		}
	}
	if !strings.Contains(string(b), "\"interface\":\"woobeat\"") {
		t.Errorf("client state JSON missing interface field: %s", b)
	}
}
