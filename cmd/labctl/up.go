package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"woobeat/internal/config"
	"woobeat/internal/wg"
)

func cmdUp(args []string) int {
	fs := flag.NewFlagSet("up", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	confPath := fs.String("c", "", "path to the YAML client config (<file.yaml> or <file.yml>)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *confPath == "" {
		fmt.Fprintln(os.Stderr, "labctl: up needs -c <file.yaml>")
		return 2
	}
	conf, err := config.LoadFile(*confPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "labctl: %v\n", err)
		return 1
	}

	if os.Geteuid() != 0 {
		fmt.Fprintln(os.Stderr, "labctl: up needs root: creating a utun interface, assigning its address and installing routes are privileged operations.")
		fmt.Fprintf(os.Stderr, "needs sudo: run  sudo %s up -c %s\n", os.Args[0], *confPath)
		return exitNeedsRoot
	}

	// Registered before bring-up so a Ctrl-C during setup still tears down.
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(signals)

	tunnel, err := wg.BringUp(conf, os.Stdout)
	if err != nil {
		if errors.Is(err, wg.ErrNeedsRoot) {
			fmt.Fprintf(os.Stderr, "needs sudo: run  sudo %s up -c %s\n", os.Args[0], *confPath)
			return exitNeedsRoot
		}
		fmt.Fprintf(os.Stderr, "labctl: up: %v\n", err)
		return 1
	}

	// Contract line: scripts parse this to learn the interface name.
	fmt.Printf("labctl: interface %s up (addr %s, %d routes)\n",
		tunnel.Interface(), conf.Addresses[0], tunnel.RouteCount())
	fmt.Printf("labctl: carrier %s (rules=%d, dns=%v)\n",
		tunnel.Carrier(), len(conf.Rules), conf.DNS != nil)

	state := tunnel.State(*confPath)
	if err := wg.SaveState(state); err != nil {
		fmt.Fprintf(os.Stderr, "labctl: warning: %v (labctl down will not find this tunnel)\n", err)
	}
	fmt.Printf("labctl: state %s (pid %d)\n", wg.StatePath, state.PID)

	<-signals
	fmt.Println("labctl: teardown requested")
	if err := tunnel.Close(); err != nil {
		fmt.Fprintf(os.Stderr, "labctl: teardown: %v\n", err)
		return 1
	}
	if err := wg.RemoveState(); err != nil {
		fmt.Fprintf(os.Stderr, "labctl: warning: %v\n", err)
	}
	fmt.Printf("labctl: interface %s down\n", state.Interface)
	return 0
}
