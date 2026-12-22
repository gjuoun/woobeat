//go:build darwin

package wg

import (
	"bytes"
	"os"
	"strings"
	"testing"
)

func joinedCmds(cmds [][]string) string {
	var b strings.Builder
	for _, c := range cmds {
		b.WriteString(strings.Join(c, " "))
		b.WriteString("\n")
	}
	return b.String()
}

func TestDarwinResetWithStateRestoresOrig(t *testing.T) {
	rec := newRecorder()
	path := t.TempDir() + "/state.json"
	if err := os.WriteFile(path, []byte("{}"), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	out := fakeOutput(map[string]string{"route -n get default": darwinRouteOut}, nil)
	state := State{Interface: "utun4", DarwinDNSService: "Wi-Fi", DarwinOrigDNS: []string{"8.8.8.8"}, DarwinDNSManaged: true, Routes: []string{"10.191.0.0/24"}}
	if err := Reset(state, true, ResetOptions{}, ResetDeps{Runner: rec.runner(), Output: out, StatePath: path}); err != nil {
		t.Fatalf("darwin reset: %v", err)
	}
	joined := joinedCmds(rec.cmds)
	if !strings.Contains(joined, "networksetup -setdnsservers Wi-Fi 8.8.8.8") {
		t.Errorf("cmds = %v, want orig restore", rec.cmds)
	}
	if !strings.Contains(joined, "route -n delete -net 10.191.0.0") {
		t.Errorf("cmds = %v, want route delete", rec.cmds)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Errorf("state stat = %v, want removed", err)
	}
}

func TestDarwinResetNoStateEmpty(t *testing.T) {
	rec := newRecorder()
	out := fakeOutput(map[string]string{"route -n get default": darwinRouteOut, "networksetup -listnetworkserviceorder": darwinServiceOrderOut}, nil)
	path := t.TempDir() + "/missing.json"
	if err := Reset(State{}, false, ResetOptions{}, ResetDeps{Runner: rec.runner(), Output: out, StatePath: path}); err != nil {
		t.Fatalf("darwin reset no state: %v", err)
	}
	if !strings.Contains(joinedCmds(rec.cmds), "networksetup -setdnsservers Wi-Fi Empty") {
		t.Errorf("cmds = %v, want Empty restore", rec.cmds)
	}
}

func TestDarwinResetServiceOverride(t *testing.T) {
	rec := newRecorder()
	out := fakeOutput(map[string]string{"route -n get default": darwinRouteOut}, nil)
	path := t.TempDir() + "/missing.json"
	if err := Reset(State{}, false, ResetOptions{Service: "Ethernet"}, ResetDeps{Runner: rec.runner(), Output: out, StatePath: path}); err != nil {
		t.Fatalf("darwin reset override: %v", err)
	}
	if !strings.Contains(joinedCmds(rec.cmds), "networksetup -setdnsservers Ethernet Empty") {
		t.Errorf("cmds = %v, want Ethernet", rec.cmds)
	}
}

func TestDarwinResetMissingDefaultWarning(t *testing.T) {
	rec := newRecorder()
	var audit bytes.Buffer
	out := fakeOutput(map[string]string{"route -n get default": "destination: default\n"}, nil)
	state := State{Interface: "utun4", DarwinDNSService: "Wi-Fi", DarwinOrigDNS: []string{"8.8.8.8"}, DarwinDNSManaged: true}
	path := t.TempDir() + "/missing.json"
	if err := Reset(state, true, ResetOptions{}, ResetDeps{Runner: rec.runner(), Output: out, StatePath: path, Audit: &audit}); err != nil {
		t.Fatalf("reset missing default: %v", err)
	}
	if !strings.Contains(audit.String(), "no default route") {
		t.Errorf("audit = %q, want missing default warning", audit.String())
	}
}

func TestDarwinResetDryRunExecutesNothing(t *testing.T) {
	rec := newRecorder()
	var audit bytes.Buffer
	path := t.TempDir() + "/state.json"
	if err := os.WriteFile(path, []byte("{}"), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	state := State{Interface: "utun4", Routes: []string{"10.191.0.0/24"}}
	if err := Reset(state, true, ResetOptions{DryRun: true}, ResetDeps{Runner: rec.runner(), StatePath: path, Audit: &audit}); err != nil {
		t.Fatalf("dry-run: %v", err)
	}
	if len(rec.cmds) != 0 {
		t.Errorf("dry-run cmds = %v, want none executed", rec.cmds)
	}
	if !strings.Contains(audit.String(), "run: networksetup -setdnsservers") {
		t.Errorf("audit = %q, want printed networksetup", audit.String())
	}
	if _, err := os.Stat(path); err != nil {
		t.Errorf("dry-run removed state: %v", err)
	}
}

func TestDarwinResetDetectionFailureSkipsDNS(t *testing.T) {
	rec := newRecorder()
	var audit bytes.Buffer
	out := fakeOutput(map[string]string{"route -n get default": "destination: default\n"}, nil)
	path := t.TempDir() + "/state.json"
	if err := os.WriteFile(path, []byte("{}"), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	state := State{Interface: "utun4", Routes: []string{"10.191.0.0/24"}}
	err := Reset(state, true, ResetOptions{}, ResetDeps{Runner: rec.runner(), Output: out, StatePath: path, Audit: &audit})
	if err == nil {
		t.Fatal("reset detection failure = nil, want aggregated error")
	}
	if strings.Contains(joinedCmds(rec.cmds), "networksetup") {
		t.Errorf("cmds = %v, want DNS skipped", rec.cmds)
	}
	if !strings.Contains(joinedCmds(rec.cmds), "route -n delete") {
		t.Errorf("cmds = %v, want route delete continued", rec.cmds)
	}
	if _, statErr := os.Stat(path); !os.IsNotExist(statErr) {
		t.Errorf("state after failed detection stat = %v, want removed", statErr)
	}
}
