package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"

	"woobeat/internal/wg"
)

var resetStatePath = wg.StatePath

func cmdReset(args []string) int {
	dryRun, service, ok := parseResetArgs(args)
	if !ok {
		return 2
	}
	state, hasState, warning := loadResetState()
	if warning != "" {
		fmt.Fprintf(os.Stderr, "labctl: reset: warning: %s\n", warning)
	}
	if resetNeedsRoot(dryRun) {
		return exitNeedsRoot
	}
	maybeSignalReset(dryRun, hasState, state)
	err := wg.Reset(state, hasState, wg.ResetOptions{DryRun: dryRun, Service: service}, wg.ResetDeps{StatePath: resetStatePath, Audit: os.Stdout})
	if err != nil {
		fmt.Fprintf(os.Stderr, "labctl: reset: %v\n", err)
		return 1
	}
	if dryRun {
		fmt.Fprintln(os.Stdout, "labctl: reset: dry-run complete (no changes made)")
	}
	return 0
}

func parseResetArgs(args []string) (bool, string, bool) {
	fs := flag.NewFlagSet("reset", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	dryRun := fs.Bool("dry-run", false, "print commands without executing")
	service := fs.String("service", "", "darwin network service name")
	if err := fs.Parse(args); err != nil {
		return false, "", false
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(os.Stderr, "labctl: reset takes no positional arguments, got %v\n", fs.Args())
		return false, "", false
	}
	return *dryRun, *service, true
}

func resetNeedsRoot(dryRun bool) bool {
	if dryRun || os.Geteuid() == 0 {
		return false
	}
	fmt.Fprintf(os.Stderr, "labctl: reset needs root: cleanup is privileged.\n")
	fmt.Fprintf(os.Stderr, "needs sudo: run  sudo %s reset\n", os.Args[0])
	return true
}

func maybeSignalReset(dryRun bool, hasState bool, state wg.State) {
	if dryRun || !hasState || state.PID <= 0 {
		return
	}
	if processAlive(state.PID) {
		signalAndWait(state.PID)
	}
}

func loadResetState() (wg.State, bool, string) {
	b, err := os.ReadFile(resetStatePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return wg.State{}, false, ""
		}
		return wg.State{}, false, fmt.Sprintf("could not read state %s: %v; continuing without state", resetStatePath, err)
	}
	var state wg.State
	if err := json.Unmarshal(b, &state); err != nil {
		return wg.State{}, false, fmt.Sprintf("could not parse state %s: %v; continuing without state", resetStatePath, err)
	}
	return state, true, ""
}
