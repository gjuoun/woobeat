package main

import (
	"os"
	"strings"
	"testing"
)

func withResetStatePath(t *testing.T, content []byte, present bool) string {
	t.Helper()
	path := t.TempDir() + "/state.json"
	if present {
		if err := os.WriteFile(path, content, 0o600); err != nil {
			t.Fatalf("write state: %v", err)
		}
	}
	orig := resetStatePath
	resetStatePath = path
	t.Cleanup(func() { resetStatePath = orig })
	return path
}

func TestCmdResetDryRunWithoutState(t *testing.T) {
	withResetStatePath(t, nil, false)
	if code := cmdReset([]string{"--dry-run"}); code != 0 {
		t.Fatalf("cmdReset(dry-run) = %d, want 0", code)
	}
}

func TestCmdResetCorruptStateContinues(t *testing.T) {
	withResetStatePath(t, []byte("{not json"), true)
	if code := cmdReset([]string{"--dry-run"}); code != 0 {
		t.Fatalf("cmdReset(corrupt dry-run) = %d, want 0 (continues without state)", code)
	}
}

func TestCmdResetBadArgsExit2(t *testing.T) {
	withResetStatePath(t, nil, false)
	if code := cmdReset([]string{"extra"}); code != 2 {
		t.Fatalf("cmdReset(positional) = %d, want 2", code)
	}
	if code := cmdReset([]string{"--nope"}); code != 2 {
		t.Fatalf("cmdReset(unknown flag) = %d, want 2", code)
	}
}

func TestResetUsageMentionsReset(t *testing.T) {
	if !strings.Contains(usage, "wooctl reset") {
		t.Error("usage does not mention wooctl reset")
	}
}
