// Command labctl is the experimental WireGuard client backend for wireguard-lab.
package main

import (
	"fmt"
	"os"
)

const usage = `labctl: experimental WireGuard client backend (up|down|serve)

  labctl up    -c <conf>   bring the tunnel up (needs sudo) and stay in the foreground
  labctl down              tear down the tunnel recorded in the state file
  labctl serve [-addr ADDR] run the local control API (default 127.0.0.1:9127)
`

// exitNeedsRoot tells callers "this is not broken, it just needs sudo".
const exitNeedsRoot = 77

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	if len(args) == 0 {
		fmt.Print(usage)
		return 0
	}
	switch args[0] {
	case "up":
		return cmdUp(args[1:])
	case "down":
		return cmdDown(args[1:])
	case "serve":
		return cmdServe(args[1:])
	case "-h", "--help", "help":
		fmt.Print(usage)
		return 0
	default:
		fmt.Fprintf(os.Stderr, "labctl: %q is not a subcommand\n\n", args[0])
		fmt.Fprint(os.Stderr, usage)
		return 2
	}
}
