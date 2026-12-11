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

func main() {
	if len(os.Args) < 2 {
		fmt.Print(usage)
		return
	}
	switch os.Args[1] {
	case "-h", "--help", "help":
		fmt.Print(usage)
	default:
		fmt.Printf("labctl: %q is not implemented yet\n\n", os.Args[1])
		fmt.Print(usage)
		os.Exit(2)
	}
}
