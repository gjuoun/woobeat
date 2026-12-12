//go:build !linux

package dns

import "syscall"

func dialerControl(mark int) func(network, address string, c syscall.RawConn) error {
	return nil
}
