package main

import (
	"errors"
	"fmt"
	"os"
	"time"

	"woobeat/internal/wg"
)

var downSignalTimeout = 10 * time.Second

func cmdDown(args []string) int {
	if len(args) > 0 {
		fmt.Fprintf(os.Stderr, "wooctl: down takes no arguments, got %v\n", args)
		return 2
	}
	clientState, clientFound, err := loadDownState("client", wg.LoadState)
	if err != nil {
		fmt.Fprintf(os.Stderr, "wooctl: down: %v\n", err)
		return 1
	}
	serverState, serverFound, err := loadDownState("server", wg.LoadServerState)
	if err != nil {
		fmt.Fprintf(os.Stderr, "wooctl: down: %v\n", err)
		return 1
	}
	if !clientFound && !serverFound {
		fmt.Fprintln(os.Stdout, "wooctl: down: already cleaned (no woobeat state found)")
		return 0
	}
	if os.Geteuid() != 0 {
		fmt.Fprintln(os.Stderr, "wooctl: down needs root: removing routes is privileged.")
		fmt.Fprintf(os.Stderr, "needs sudo: run  sudo %s down\n", os.Args[0])
		return exitNeedsRoot
	}

	status := 0
	clientSignaled := false
	if clientFound && clientState.PID > 0 && processAlive(clientState.PID) {
		clientSignaled = signalAndWait(clientState.PID)
	}
	serverSignaled := false
	if serverFound && serverState.PID > 0 && processAlive(serverState.PID) {
		serverSignaled = signalAndWait(serverState.PID)
	}

	if clientFound {
		_, stateStillPresent := os.Stat(wg.StatePath)
		if !clientSignaled || stateStillPresent == nil {
			if err := wg.CleanupLeftovers(clientState, os.Stdout); err != nil {
				fmt.Fprintf(os.Stderr, "wooctl: down: %v\n", err)
				status = 1
			}
		}
		if err := wg.RemoveState(); err != nil {
			fmt.Fprintf(os.Stderr, "wooctl: down: %v\n", err)
			status = 1
		}
		if clientSignaled {
			fmt.Printf("wooctl: interface %s down\n", clientState.Interface)
		} else {
			fmt.Printf("wooctl: interface %s down (leftovers cleaned)\n", clientState.Interface)
		}
	}
	if serverFound {
		_, stateStillPresent := os.Stat(wg.ServerStatePath)
		if !serverSignaled || stateStillPresent == nil {
			if err := wg.CleanupLeftovers(serverState, os.Stdout); err != nil {
				fmt.Fprintf(os.Stderr, "wooctl: down: %v\n", err)
				status = 1
			}
		}
		if err := wg.RemoveServerState(); err != nil {
			fmt.Fprintf(os.Stderr, "wooctl: down: %v\n", err)
			status = 1
		} else if !serverSignaled {
			fmt.Printf("wooctl: removed server leftovers (interface %s)\n", serverState.Interface)
		} else {
			fmt.Printf("wooctl: interface %s down\n", serverState.Interface)
		}
	}
	return status
}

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

func signalAndWait(pid int) bool {
	if err := terminateProcess(pid); err != nil {
		fmt.Fprintf(os.Stderr, "wooctl: down: signal %d: %v\n", pid, err)
		return false
	}
	deadline := time.Now().Add(downSignalTimeout)
	for time.Now().Before(deadline) {
		if !processAlive(pid) {
			return true
		}
		time.Sleep(100 * time.Millisecond)
	}
	fmt.Fprintf(os.Stderr, "wooctl: down: pid %d did not exit, cleaning leftovers anyway\n", pid)
	return false
}
