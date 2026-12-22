package main

import (
	"fmt"
	"os"
)

const usage = `wooctl: experimental WireGuard backend (up|down|srv|serve|status)

  wooctl up    -c <file.yaml> bring the tunnel up (needs sudo) and stay in the foreground
  wooctl down                 tear down the tunnel recorded in the state file
  wooctl reset [--dry-run] [--service NAME] emergency cleanup with or without state (needs sudo unless --dry-run)
  wooctl srv   -c <file.yaml> bring up the server egress tunnel (Linux egress server, needs sudo)
  wooctl serve [-addr ADDR]   run the local control API (default 127.0.0.1:9127)
  wooctl status               show tunnel status from the client/server state files
  wooctl version              print build metadata (also -v, --version)

configs are YAML only (.yaml/.yml): interface.private-key and peers[].preshared-key
accept !command secrets (sh -c, fixed 30s timeout), and allowed-ips accepts host
aliases resolved at parse time; .conf files are no longer supported.
`

const exitNeedsRoot = 77

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	if _, err := startPProfFromEnv(); err != nil {
		fmt.Fprintf(os.Stderr, "wooctl: %s: %v\n", envPProfAddr, err)
		return 2
	}
	if len(args) == 0 {
		fmt.Print(usage)
		return 0
	}
	return dispatch(args)
}

func dispatch(args []string) int {
	switch args[0] {
	case "up":
		return cmdUp(args[1:])
	case "down":
		return cmdDown(args[1:])
	case "reset":
		return cmdReset(args[1:])
	case "srv":
		return cmdSrv(args[1:])
	case "serve":
		return cmdServe(args[1:])
	case "status":
		return cmdStatus(args[1:])
	case "version", "-v", "--version":
		writeVersion(os.Stdout)
		return 0
	case "-h", "--help", "help":
		fmt.Print(usage)
		return 0
	default:
		fmt.Fprintf(os.Stderr, "wooctl: %q is not a subcommand\n\n", args[0])
		fmt.Fprint(os.Stderr, usage)
		return 2
	}
}
