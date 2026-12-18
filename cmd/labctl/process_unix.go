//go:build !windows

package main

import (
	"errors"
	"os"
	"syscall"
)

// processAlive reports whether pid currently exists. Signal 0 performs the
// existence and permission check without delivering a signal; EPERM means the
// process exists but belongs to another user.
func processAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	p, err := os.FindProcess(pid)
	if err != nil {
		return false
	}
	err = p.Signal(syscall.Signal(0))
	return err == nil || errors.Is(err, syscall.EPERM)
}

// terminateProcess asks pid to shut down with SIGTERM.
func terminateProcess(pid int) error {
	p, err := os.FindProcess(pid)
	if err != nil {
		return err
	}
	return p.Signal(syscall.SIGTERM)
}
