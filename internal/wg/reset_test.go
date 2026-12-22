package wg

import (
	"bytes"
	"os"
	"strings"
	"testing"
)

func TestResetDryRunExecutesNothing(t *testing.T) {
	rec := newRecorder()
	path := t.TempDir() + "/state.json"
	if err := os.WriteFile(path, []byte("{}"), 0o600); err != nil {
		t.Fatalf("write state: %v", err)
	}
	var audit bytes.Buffer
	state := State{Interface: "woobeat", Routes: []string{"10.191.0.0/24"}}
	err := Reset(state, true, ResetOptions{DryRun: true}, ResetDeps{Runner: rec.runner(), StatePath: path, Audit: &audit})
	if err != nil {
		t.Fatalf("dry-run reset: %v", err)
	}
	if len(rec.cmds) != 0 {
		t.Errorf("dry-run executed commands %v, want none", rec.cmds)
	}
	if _, statErr := os.Stat(path); statErr != nil {
		t.Errorf("dry-run removed state file: %v", statErr)
	}
	if audit.Len() == 0 {
		t.Error("dry-run printed no commands")
	}
}

func TestResetDryRunWithoutState(t *testing.T) {
	var audit bytes.Buffer
	path := t.TempDir() + "/missing.json"
	if err := Reset(State{}, false, ResetOptions{DryRun: true}, ResetDeps{StatePath: path, Audit: &audit}); err != nil {
		t.Fatalf("dry-run without state: %v", err)
	}
	if !strings.Contains(audit.String(), "run:") {
		t.Errorf("audit = %q, want printed commands", audit.String())
	}
}
