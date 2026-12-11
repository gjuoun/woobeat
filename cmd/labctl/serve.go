package main

import (
	"fmt"
	"os"
)

// cmdServe is filled in by the control-API step; until then it is explicit.
func cmdServe(args []string) int {
	fmt.Fprintln(os.Stderr, "labctl: serve is not implemented yet")
	return 2
}
