package main

import (
	"errors"
	"fmt"
	"os"
	"syscall"
	"time"

	"woobeat/internal/wg"
)

func cmdDown(args []string) int {
	if len(args) > 0 {
		fmt.Fprintf(os.Stderr, "labctl: down takes no arguments, got %v\n", args)
		return 2
	}
	state, err := wg.LoadState()
	if err != nil {
		fmt.Fprintf(os.Stderr, "labctl: down: %v\n", err)
		return 1
	}
	if os.Geteuid() != 0 {
		fmt.Fprintln(os.Stderr, "labctl: down needs root: removing routes is privileged.")
		fmt.Fprintf(os.Stderr, "needs sudo: run  sudo %s down\n", os.Args[0])
		return exitNeedsRoot
	}

	// The "up" process owns the interface/policy, so the clean teardown is its
	// signal handler: ask it to shut down and wait for it to exit.
	if state.PID > 0 && processAlive(state.PID) {
		if err := syscall.Kill(state.PID, syscall.SIGTERM); err != nil {
			fmt.Fprintf(os.Stderr, "labctl: down: signal %d: %v\n", state.PID, err)
			return 1
		}
		deadline := time.Now().Add(10 * time.Second)
		for time.Now().Before(deadline) {
			if !processAlive(state.PID) {
				fmt.Printf("labctl: interface %s down\n", state.Interface)
				return 0
			}
			time.Sleep(100 * time.Millisecond)
		}
		fmt.Fprintf(os.Stderr, "labctl: down: pid %d did not exit, cleaning leftovers anyway\n", state.PID)
	}

	// No live process: clean up platform-specific leftovers.
	status := 0
	if err := wg.CleanupLeftovers(state, os.Stdout); err != nil {
		fmt.Fprintf(os.Stderr, "labctl: down: %v\n", err)
		status = 1
	}
	if err := wg.RemoveState(); err != nil {
		fmt.Fprintf(os.Stderr, "labctl: down: %v\n", err)
		status = 1
	}
	// A server tunnel may share this host under its own state file; clean it
	// up too when present. A live srv process handles its own teardown via
	// the signal path above, so only leftovers are handled here.
	if serverState, err := wg.LoadServerState(); err == nil {
		cleanErr := wg.CleanupLeftovers(serverState, os.Stdout)
		if cleanErr != nil {
			fmt.Fprintf(os.Stderr, "labctl: down: %v\n", cleanErr)
			status = 1
		}
		if err := wg.RemoveServerState(); err != nil {
			fmt.Fprintf(os.Stderr, "labctl: down: %v\n", err)
			status = 1
		} else if cleanErr == nil {
			fmt.Printf("labctl: removed server leftovers (interface %s)\n", serverState.Interface)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		fmt.Fprintf(os.Stderr, "labctl: down: %v\n", err)
		status = 1
	}
	fmt.Printf("labctl: interface %s down (leftovers cleaned)\n", state.Interface)
	return status
}

func processAlive(pid int) bool {
	return syscall.Kill(pid, 0) == nil
}
