package main

import (
	"fmt"
	"net/netip"
	"os"
	"syscall"
	"time"

	"wireguard-lab/internal/wg"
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

	// The "up" process owns the tun fd, so the clean teardown is its signal
	// handler: ask it to shut down and wait for it to exit.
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
		fmt.Fprintf(os.Stderr, "labctl: down: pid %d did not exit, removing routes anyway\n", state.PID)
	}

	// No live process: clean up whatever is left behind.
	runner := wg.NewRunner(os.Stdout)
	status := 0
	for _, route := range state.Routes {
		prefix, err := netip.ParsePrefix(route)
		if err != nil {
			fmt.Fprintf(os.Stderr, "labctl: down: state has a bad route %q: %v\n", route, err)
			status = 1
			continue
		}
		if err := runner.DeleteRoute(state.Interface, prefix); err != nil {
			fmt.Fprintf(os.Stderr, "labctl: down: %v\n", err)
			status = 1
		}
	}
	if err := wg.RemoveState(); err != nil {
		fmt.Fprintf(os.Stderr, "labctl: down: %v\n", err)
		status = 1
	}
	fmt.Printf("labctl: interface %s down (leftovers cleaned)\n", state.Interface)
	return status
}

func processAlive(pid int) bool {
	return syscall.Kill(pid, 0) == nil
}
