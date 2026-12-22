package main

import (
	"fmt"
	"os"
)

const usage = `labctl: experimental WireGuard backend (up|down|srv|serve|status)

  labctl up    -c <file.yaml> bring the tunnel up (needs sudo) and stay in the foreground
  labctl down                 tear down the tunnel recorded in the state file
  labctl srv   -c <file.yaml> bring up the server egress tunnel (Linux egress server, needs sudo)
  labctl serve [-addr ADDR]   run the local control API (default 127.0.0.1:9127)
  labctl status               show tunnel status from the client/server state files
  labctl version              print build metadata (also -v, --version)

configs are YAML only (.yaml/.yml): interface.private-key and peers[].preshared-key
accept !command secrets (sh -c, fixed 30s timeout), and allowed-ips accepts host
aliases resolved at parse time; .conf files are no longer supported.
`

const exitNeedsRoot = 77

func main() {
	os.Exit(run(os.Args[1:]))
}

func firstArg(args []string) string {
	if len(args) == 0 {
		return "help"
	}
	return args[0]
}

func run(args []string) int {
	if _, err := startPProfFromEnv(); err != nil {
		fmt.Fprintf(os.Stderr, "labctl: %s: %v\n", envPProfAddr, err)
		return 2
	}
	switch firstArg(args) {
	case "up":
		return cmdUp(args[1:])
	case "down":
		return cmdDown(args[1:])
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
		fmt.Fprintf(os.Stderr, "labctl: %q is not a subcommand\n\n", args[0])
		fmt.Fprint(os.Stderr, usage)
		return 2
	}
}
