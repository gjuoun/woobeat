//go:build windows

package main

import "os"

// processAlive reports whether pid currently exists. Windows has no signal 0;
// os.FindProcess opens a handle to the process and fails when it is gone.
func processAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	_, err := os.FindProcess(pid)
	return err == nil
}

// terminateProcess asks pid to exit. Windows has no SIGTERM through
// os.Process, so the available portable operation is Kill.
func terminateProcess(pid int) error {
	p, err := os.FindProcess(pid)
	if err != nil {
		return err
	}
	return p.Kill()
}
