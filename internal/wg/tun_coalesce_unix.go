//go:build unix

package wg

import (
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

// filePoller reuses its RawConn, poll descriptor and Control closure across
// coalescing checks so the window==0 extra-packet probe does not rebuild
// per-Read state. Read is serialized by the coalescingTUN's single TUN reader
// goroutine (the same assumption upstream tun.Device.Read makes).
type filePoller struct {
	rc      syscall.RawConn
	control func(uintptr)
	fds     [1]unix.PollFd
	ready   bool
	pollErr error
}

func newFilePoller(f *os.File) *filePoller {
	rc, err := f.SyscallConn()
	if err != nil {
		return nil
	}
	p := &filePoller{rc: rc}
	p.control = func(fd uintptr) {
		p.fds[0] = unix.PollFd{Fd: int32(fd), Events: unix.POLLIN} //nolint:gosec // G115: fd is a small process file descriptor
		n, err := unix.Poll(p.fds[:], 0)
		p.pollErr = err
		p.ready = n > 0 && (p.fds[0].Revents&unix.POLLIN) != 0
	}
	return p
}

// hasData performs a zero-timeout poll(2) check on the file. It never sleeps:
// timeout 0 means only data already queued when the syscall runs is reported.
func (p *filePoller) hasData() (ready bool, ok bool) {
	p.ready = false
	p.pollErr = nil
	if err := p.rc.Control(p.control); err != nil {
		return false, false
	}
	if p.pollErr != nil {
		return false, false
	}
	return p.ready, true
}
