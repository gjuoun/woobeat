package main

import (
	"errors"
	"os"
	"testing"
	"time"

	"woobeat/internal/wg"
)

func TestLoadDownStateMissingIsNotError(t *testing.T) {
	_, found, err := loadDownState("client", func() (wg.State, error) {
		return wg.State{}, os.ErrNotExist
	})
	if err != nil {
		t.Fatalf("loadDownState(missing) err = %v, want nil", err)
	}
	if found {
		t.Error("loadDownState(missing) found = true, want false")
	}
}

func TestLoadDownStatePresentAndParseError(t *testing.T) {
	want := wg.State{Interface: "woobeat", PID: 42}
	state, found, err := loadDownState("server", func() (wg.State, error) {
		return want, nil
	})
	if err != nil || !found || state.Interface != want.Interface || state.PID != want.PID {
		t.Fatalf("loadDownState(present) = (%v, %v, %v), want (%v, true, nil)", state, found, err, want)
	}
	_, found, err = loadDownState("client", func() (wg.State, error) {
		return wg.State{}, errors.New("parse /tmp/woobeat-state.json: invalid character")
	})
	if err == nil || found {
		t.Fatalf("loadDownState(corrupt) = (found=%v, err=%v), want (false, error)", found, err)
	}
}

func TestCmdDownNoStateIsIdempotent(t *testing.T) {
	if _, err := os.Stat(wg.StatePath); err == nil {
		t.Skip("client state file present on this host")
	}
	if _, err := os.Stat(wg.ServerStatePath); err == nil {
		t.Skip("server state file present on this host")
	}
	if code := cmdDown(nil); code != 0 {
		t.Fatalf("cmdDown(no state) = %d, want 0 (idempotent already-cleaned)", code)
	}
}

func TestCmdDownRejectsArgs(t *testing.T) {
	if code := cmdDown([]string{"woobeat"}); code != 2 {
		t.Fatalf("cmdDown(args) = %d, want 2", code)
	}
}

func TestSignalAndWaitGonePid(t *testing.T) {
	orig := downSignalTimeout
	t.Cleanup(func() { downSignalTimeout = orig })
	downSignalTimeout = 30 * time.Second
	start := time.Now()
	if signalAndWait(4194303) {
		t.Skip("pid 4194303 unexpectedly exists on this host")
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Errorf("signalAndWait(gone pid) took %v, want a prompt return", elapsed)
	}
}
