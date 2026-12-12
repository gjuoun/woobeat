//go:build unix

package wg

import (
	"os"

	"golang.org/x/sys/unix"
)

// fileHasReadableData performs a zero-timeout poll(2) check on f so window==0
// coalescing can drain already-queued packets without adding any timer delay
// on idle or single-packet (ping/interactive) traffic.
func fileHasReadableData(f *os.File) (ready bool, ok bool) {
	rc, err := f.SyscallConn()
	if err != nil {
		return false, false
	}
	var pollErr error
	var n int
	if err := rc.Control(func(fd uintptr) {
		fds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
		n, pollErr = unix.Poll(fds, 0)
		if n > 0 && (fds[0].Revents&unix.POLLIN) != 0 {
			ready = true
		}
	}); err != nil {
		return false, false
	}
	if pollErr != nil {
		return false, false
	}
	return ready, true
}
