//go:build linux

package wg

import (
	"os"
	"strings"
	"testing"
)

func cmdsContain(cmds [][]string, want string) bool {
	for _, c := range cmds {
		if strings.Join(c, " ") == want {
			return true
		}
	}
	return false
}

func assertCmdsContain(t *testing.T, cmds [][]string, wants []string) {
	t.Helper()
	for _, want := range wants {
		if !cmdsContain(cmds, want) {
			t.Errorf("cmds missing %q in %v", want, cmds)
		}
	}
}

func TestResetLinuxWithState(t *testing.T) {
	rec := newRecorder()
	path := t.TempDir() + "/state.json"
	if err := os.WriteFile(path, []byte("{}"), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	origLocalnet := 0
	var restored *int
	prev := resetRestoreRouteLocalnet
	resetRestoreRouteLocalnet = func(v int) error { restored = &v; return nil }
	defer func() { resetRestoreRouteLocalnet = prev }()
	state := State{Interface: "woobeat", RouteTable: PolicyRouteTable, Routes: []string{"10.191.0.0/24"}, RouteLocalnetOrig: &origLocalnet}
	err := Reset(state, true, ResetOptions{}, ResetDeps{Runner: rec.runner(), StatePath: path})
	if err != nil {
		t.Fatalf("reset linux: %v", err)
	}
	assertCmdsContain(t, rec.cmds, []string{
		"nft delete table inet woobeat",
		"nft delete table inet woobeat_policy",
		"ip route flush table 51820",
		"ip -6 route flush table 51820",
		"ip route del 10.191.0.0/24 dev woobeat",
		"ip link del dev woobeat",
	})
	hasRuleDel := false
	for _, c := range rec.cmds {
		if strings.Contains(strings.Join(c, " "), "rule del") {
			hasRuleDel = true
		}
	}
	if !hasRuleDel {
		t.Errorf("cmds missing ip rule del in %v", rec.cmds)
	}
	if restored == nil || *restored != 0 {
		t.Errorf("route_localnet restored = %v, want 0", restored)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Errorf("state file after reset stat err = %v, want not exist", err)
	}
}

func TestResetLinuxWithoutState(t *testing.T) {
	rec := newRecorder()
	path := t.TempDir() + "/missing.json"
	if err := Reset(State{}, false, ResetOptions{}, ResetDeps{Runner: rec.runner(), StatePath: path}); err != nil {
		t.Fatalf("reset linux without state: %v", err)
	}
	assertCmdsContain(t, rec.cmds, []string{
		"nft delete table inet woobeat",
		"nft delete table inet woobeat_policy",
		"ip route flush table 51820",
		"ip link del dev woobeat",
	})
}
