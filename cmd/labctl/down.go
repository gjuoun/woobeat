package main

import (
	"errors"
	"fmt"
	"os"
	"syscall"
	"time"

	"woobeat/internal/wg"
)

// downSignalTimeout bounds how long down waits for a live up/srv process
// to exit after SIGTERM before falling back to leftover cleanup. It is a
// var so tests can shrink it.
var downSignalTimeout = 10 * time.Second

// cmdDown tears down the tunnels recorded in the client and server state
// files. It is idempotent: a missing state file is not an error, and when
// neither state file exists it reports already cleaned and exits 0. A live
// up/srv process is asked to shut down via SIGTERM (its Close path removes
// its own artifacts); afterwards, and whenever no process is alive, down
// removes leftovers from the state files alone (interface, connected
// routes, policy route table and fwmark ip rules, nft tables, woobeat-app
// cgroups, and the recorded ip_forward original for the server) and
// deletes the state files. Client and server states are handled
// independently: either may be missing.
func cmdDown(args []string) int {
	if len(args) > 0 {
		fmt.Fprintf(os.Stderr, "labctl: down takes no arguments, got %v\n", args)
		return 2
	}
	clientState, clientFound, err := loadDownState("client", wg.LoadState)
	if err != nil {
		fmt.Fprintf(os.Stderr, "labctl: down: %v\n", err)
		return 1
	}
	serverState, serverFound, err := loadDownState("server", wg.LoadServerState)
	if err != nil {
		fmt.Fprintf(os.Stderr, "labctl: down: %v\n", err)
		return 1
	}
	if !clientFound && !serverFound {
		fmt.Fprintln(os.Stdout, "labctl: down: already cleaned (no woobeat state found)")
		return 0
	}
	if os.Geteuid() != 0 {
		fmt.Fprintln(os.Stderr, "labctl: down needs root: removing routes is privileged.")
		fmt.Fprintf(os.Stderr, "needs sudo: run  sudo %s down\n", os.Args[0])
		return exitNeedsRoot
	}

	status := 0
	// A live process owns its interface/policy, so the clean teardown is
	// its signal handler: ask it to shut down and wait for it to exit.
	// Leftover cleanup below still runs afterwards; every artifact it
	// removes a second time is already-gone tolerant, and it also removes
	// the state file if the process exited with a Close error.
	clientSignaled := false
	if clientFound && clientState.PID > 0 && processAlive(clientState.PID) {
		clientSignaled = signalAndWait(clientState.PID)
	}
	serverSignaled := false
	if serverFound && serverState.PID > 0 && processAlive(serverState.PID) {
		serverSignaled = signalAndWait(serverState.PID)
	}

	if clientFound {
		if err := wg.CleanupLeftovers(clientState, os.Stdout); err != nil {
			fmt.Fprintf(os.Stderr, "labctl: down: %v\n", err)
			status = 1
		}
		if err := wg.RemoveState(); err != nil {
			fmt.Fprintf(os.Stderr, "labctl: down: %v\n", err)
			status = 1
		}
		if clientSignaled {
			fmt.Printf("labctl: interface %s down\n", clientState.Interface)
		} else {
			fmt.Printf("labctl: interface %s down (leftovers cleaned)\n", clientState.Interface)
		}
	}
	if serverFound {
		if err := wg.CleanupLeftovers(serverState, os.Stdout); err != nil {
			fmt.Fprintf(os.Stderr, "labctl: down: %v\n", err)
			status = 1
		}
		if err := wg.RemoveServerState(); err != nil {
			fmt.Fprintf(os.Stderr, "labctl: down: %v\n", err)
			status = 1
		} else if !serverSignaled {
			fmt.Printf("labctl: removed server leftovers (interface %s)\n", serverState.Interface)
		} else {
			fmt.Printf("labctl: interface %s down\n", serverState.Interface)
		}
	}
	return status
}

// loadDownState loads one state file for down. A missing file reports
// found=false (not an error); any other load failure is an error.
func loadDownState(kind string, load func() (wg.State, error)) (wg.State, bool, error) {
	state, err := load()
	if err == nil {
		return state, true, nil
	}
	if errors.Is(err, os.ErrNotExist) {
		return wg.State{}, false, nil
	}
	return wg.State{}, false, fmt.Errorf("%s state: %w", kind, err)
}

// signalAndWait sends SIGTERM to pid and waits up to downSignalTimeout
// for it to exit. It reports whether the process exited; on timeout the
// caller falls back to leftover cleanup anyway.
func signalAndWait(pid int) bool {
	if err := syscall.Kill(pid, syscall.SIGTERM); err != nil {
		fmt.Fprintf(os.Stderr, "labctl: down: signal %d: %v\n", pid, err)
		return false
	}
	deadline := time.Now().Add(downSignalTimeout)
	for time.Now().Before(deadline) {
		if !processAlive(pid) {
			return true
		}
		time.Sleep(100 * time.Millisecond)
	}
	fmt.Fprintf(os.Stderr, "labctl: down: pid %d did not exit, cleaning leftovers anyway\n", pid)
	return false
}

func processAlive(pid int) bool {
	return syscall.Kill(pid, 0) == nil
}
