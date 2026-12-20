//go:build unix

package wg

import (
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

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
		p.fds[0] = unix.PollFd{Fd: int32(fd), Events: unix.POLLIN}
		n, err := unix.Poll(p.fds[:], 0)
		p.pollErr = err
		p.ready = n > 0 && (p.fds[0].Revents&unix.POLLIN) != 0
	}
	return p
}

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
