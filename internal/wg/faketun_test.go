package wg

import (
	"os"
	"sync"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/tun"
)

// fakeTUN is an in-memory tun.Device: the test injects packets into in and reads
// whatever the device writes to out. No root, no kernel interface.
type fakeTUN struct {
	name   string
	mtu    int
	in     chan []byte
	out    chan []byte
	events chan tun.Event
	closed chan struct{}
	once   sync.Once
}

func newFakeTUN(name string, mtu int) *fakeTUN {
	return newFakeTUNWithCap(name, mtu, 16, 16)
}

// newFakeTUNWithCap is newFakeTUN with caller-chosen channel capacities. The
// old constructor keeps the historic 16/16 depths so integration_test.go
// behavior is unchanged byte for byte; the perf harness passes its inflight
// window here.
func newFakeTUNWithCap(name string, mtu, capIn, capOut int) *fakeTUN {
	f := &fakeTUN{
		name:   name,
		mtu:    mtu,
		in:     make(chan []byte, capIn),
		out:    make(chan []byte, capOut),
		events: make(chan tun.Event, 4),
		closed: make(chan struct{}),
	}
	f.events <- tun.EventUp
	return f
}

func (f *fakeTUN) File() *os.File { return nil }

func (f *fakeTUN) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	select {
	case pkt := <-f.in:
		n := copy(bufs[0][offset:], pkt)
		sizes[0] = n
		return 1, nil
	case <-f.closed:
		return 0, os.ErrClosed
	}
}

// ReadDeadline implements the optional deadlineReader hook used by
// coalescingTUN in hermetic tests where File() is nil.
func (f *fakeTUN) ReadDeadline(bufs [][]byte, sizes []int, offset int, deadline time.Time) (int, error) {
	select {
	case pkt := <-f.in:
		sizes[0] = copy(bufs[0][offset:], pkt)
		return 1, nil
	case <-f.closed:
		return 0, os.ErrClosed
	default:
	}
	wait := time.Until(deadline)
	if wait <= 0 {
		return 0, os.ErrDeadlineExceeded
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case pkt := <-f.in:
		sizes[0] = copy(bufs[0][offset:], pkt)
		return 1, nil
	case <-f.closed:
		return 0, os.ErrClosed
	case <-timer.C:
		return 0, os.ErrDeadlineExceeded
	}
}

func (f *fakeTUN) Write(bufs [][]byte, offset int) (int, error) {
	for _, buf := range bufs {
		if len(buf) <= offset {
			continue
		}
		pkt := make([]byte, len(buf)-offset)
		copy(pkt, buf[offset:])
		select {
		case f.out <- pkt:
		case <-f.closed:
			return 0, os.ErrClosed
		}
	}
	return len(bufs), nil
}

func (f *fakeTUN) MTU() (int, error)        { return f.mtu, nil }
func (f *fakeTUN) Name() (string, error)    { return f.name, nil }
func (f *fakeTUN) Events() <-chan tun.Event { return f.events }
func (f *fakeTUN) BatchSize() int           { return 1 }

func (f *fakeTUN) Close() error {
	f.once.Do(func() { close(f.closed) })
	return nil
}

// inject hands a packet to the device as if it had arrived from the OS stack.
func (f *fakeTUN) inject(pkt []byte) {
	cp := make([]byte, len(pkt))
	copy(cp, pkt)
	f.in <- cp
}

// next waits for one packet the device wrote to the interface.
func (f *fakeTUN) next(t *testing.T) []byte {
	t.Helper()
	select {
	case pkt := <-f.out:
		return pkt
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for a packet on the fake tun")
		return nil
	}
}

// drain discards anything already queued (keepalives and the like).
func (f *fakeTUN) drain() {
	for {
		select {
		case <-f.out:
		default:
			return
		}
	}
}
