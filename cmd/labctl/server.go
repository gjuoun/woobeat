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

func cmdSrv(args []string) int {
	fs := flag.NewFlagSet("srv", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	confPath := fs.String("c", "", "path to the YAML server config (<file.yaml> or <file.yml>)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *confPath == "" {
		fmt.Fprintln(os.Stderr, "labctl: srv needs -c <file.yaml>")
		return 2
	}
	conf, err := config.LoadFile(*confPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "labctl: srv: %v\n", err)
		return 1
	}
	if !conf.IsServer() {
		fmt.Fprintln(os.Stderr, "labctl: srv: config is not a server config (want top-level mode: server)")
		return 1
	}

	if os.Geteuid() != 0 {
		fmt.Fprintln(os.Stderr, "labctl: srv needs root: creating a WireGuard interface, enabling forwarding and installing firewall rules are privileged operations.")
		fmt.Fprintf(os.Stderr, "needs sudo: run  sudo %s srv -c %s\n", os.Args[0], *confPath)
		return exitNeedsRoot
	}

	// Registered before bring-up so a Ctrl-C during setup still tears down.
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(signals)

	tunnel, err := wg.BringUpServer(conf, os.Stdout)
	if err != nil {
		if errors.Is(err, wg.ErrNeedsRoot) {
			fmt.Fprintf(os.Stderr, "needs sudo: run  sudo %s srv -c %s\n", os.Args[0], *confPath)
			return exitNeedsRoot
		}
		fmt.Fprintf(os.Stderr, "labctl: srv: %v\n", err)
		return 1
	}

	// Contract lines: scripts parse these to learn the interface and carrier.
	fmt.Printf("labctl: interface %s up (addr %s, %d peers)\n",
		tunnel.Interface(), conf.Addresses[0], tunnel.PeerCount())
	egress, dnsSuffix := "", ""
	if conf.Server != nil {
		egress, dnsSuffix = conf.Server.Egress, conf.Server.DNSSuffix
	}
	fmt.Printf("labctl: carrier kernel (egress %s, dns-suffix %s)\n", egress, dnsSuffix)

	state := tunnel.State(*confPath)
	if err := wg.SaveServerState(state); err != nil {
		fmt.Fprintf(os.Stderr, "labctl: warning: %v (labctl down will not find this tunnel)\n", err)
	}
	fmt.Printf("labctl: state %s (pid %d)\n", wg.ServerStatePath, state.PID)

	<-signals
	fmt.Println("labctl: teardown requested")
	if err := tunnel.Close(); err != nil {
		fmt.Fprintf(os.Stderr, "labctl: teardown: %v\n", err)
		return 1
	}
	if err := wg.RemoveServerState(); err != nil {
		fmt.Fprintf(os.Stderr, "labctl: warning: %v\n", err)
	}
	fmt.Printf("labctl: interface %s down\n", state.Interface)
	return 0
}
