package main

import (
	"errors"
	"strings"
	"testing"
	"time"

	"woobeat/internal/wg"
)

func TestFormatStatusKernelPeers(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	sections := []statusSection{{
		Label: "client",
		State: wg.State{
			Interface: "woobeat0",
			Carrier:   "kernel",
			PID:       4242,
		},
		ListenPort: 51820,
		Peers: []wg.PeerStats{{
			PublicKey:     "peerkeyA",
			LastHandshake: now.Add(-90 * time.Second),
			TransmitBytes: 1024,
			ReceiveBytes:  2048,
		}, {
			PublicKey: "peerkeyB",
		}},
	}}
	alive := func(pid int) bool { return pid == 4242 }
	out := formatStatus(sections, now, alive)
	for _, want := range []string{
		"client:",
		"mode: client",
		"interface: woobeat0",
		"carrier: kernel",
		"pid: 4242 (alive)",
		"listen-port: 51820",
		"peer peerkeyA: handshake 1m30s ago, tx 1024 B, rx 2048 B",
		"peer peerkeyB: handshake never, tx 0 B, rx 0 B",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q:\n%s", want, out)
		}
	}
}

func TestFormatStatusUserspaceAndDead(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	sections := []statusSection{{
		Label: "server",
		State: wg.State{
			Interface:  "woobeat-srv",
			Carrier:    "userspace",
			PID:        99,
			Kind:       "server",
			ListenPort: 51821,
		},
	}}
	out := formatStatus(sections, now, func(int) bool { return false })
	for _, want := range []string{
		"server:",
		"mode: server",
		"interface: woobeat-srv",
		"carrier: userspace",
		"pid: 99 (dead)",
		"listen-port: 51821",
		"handshake: unavailable (userspace)",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q:\n%s", want, out)
		}
	}
}

func TestFormatStatusUnknowns(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	sections := []statusSection{
		{
			Label: "client",
			State: wg.State{Interface: "woobeat0", Carrier: "kernel"},
		},
		{
			Label:   "server",
			State:   wg.State{Interface: "woobeat-srv", Carrier: "kernel", PID: 7},
			PeerErr: errors.New("device not found"),
		},
	}
	out := formatStatus(sections, now, func(int) bool { return true })
	for _, want := range []string{
		"pid: 0 (unknown)",
		"listen-port: unknown",
		"peers: none",
		"pid: 7 (alive)",
		"peers: unavailable (device not found)",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q:\n%s", want, out)
		}
	}
}

func TestFormatStatusServerUserspaceSection(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	st := wg.State{
		Kind:       "server",
		Carrier:    "userspace",
		Interface:  "woobeat-srv",
		ListenPort: 51820,
		PID:        123,
	}
	sec := statusSectionFor("server", st)
	if sec.PeerErr != nil {
		t.Fatalf("statusSectionFor(userspace) PeerErr = %v, want nil (no wgctrl)", sec.PeerErr)
	}
	out := formatStatus([]statusSection{sec}, now, func(pid int) bool { return pid == 123 })
	for _, want := range []string{
		"server:",
		"mode: server",
		"interface: woobeat-srv",
		"carrier: userspace",
		"listen-port: 51820",
		"handshake: unavailable (userspace)",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "peers: unavailable") {
		t.Errorf("output has wgctrl peers error for userspace server:\n%s", out)
	}
}

func TestFormatStatusNoSections(t *testing.T) {
	if out := formatStatus(nil, time.Now(), nil); out != "" {
		t.Errorf("formatStatus(nil) = %q, want empty", out)
	}
}
