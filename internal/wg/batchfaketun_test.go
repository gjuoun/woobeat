package wg

// batchFakeTUN is the Step 5 perf variant: a fake tun.Device whose
// BatchSize() reports 128 and whose Read fills as many buffers as are
// queued, mirroring the Linux real-TUN read semantics (IFF_VNET_HDR ->
// wireguard-go tun BatchSize 128). The existing fakeTUN always returns 1,
// which is also the darwin utun value and cannot be raised by this repo on
// darwin. Comparing the two on the loopback harness measures the
// device-layer batch value only; it says nothing about darwin products.

import (
	"os"
	"sync"

	"golang.zx2c4.com/wireguard/tun"
)

type batchFakeTUN struct {
	name   string
	mtu    int
	in     chan []byte
	out    chan []byte
	events chan tun.Event
	closed chan struct{}
	once   sync.Once
}

func newBatchFakeTUN(name string, mtu, capIn, capOut int) *batchFakeTUN {
	f := &batchFakeTUN{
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

func (f *batchFakeTUN) File() *os.File { return nil }

func (f *batchFakeTUN) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	var first []byte
	select {
	case first = <-f.in:
	case <-f.closed:
		return 0, os.ErrClosed
	}
	sizes[0] = copy(bufs[0][offset:], first)
	n := 1
drain:
	for n < len(bufs) {
		select {
		case pkt := <-f.in:
			sizes[n] = copy(bufs[n][offset:], pkt)
			n++
		default:
			break drain
		}
	}
	return n, nil
}

func (f *batchFakeTUN) Write(bufs [][]byte, offset int) (int, error) {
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

func (f *batchFakeTUN) MTU() (int, error)        { return f.mtu, nil }
func (f *batchFakeTUN) Name() (string, error)    { return f.name, nil }
func (f *batchFakeTUN) Events() <-chan tun.Event { return f.events }
func (f *batchFakeTUN) BatchSize() int           { return 128 }

func (f *batchFakeTUN) Close() error {
	f.once.Do(func() { close(f.closed) })
	return nil
}

func (f *batchFakeTUN) inject(pkt []byte) {
	cp := make([]byte, len(pkt))
	copy(cp, pkt)
	f.in <- cp
}

func (f *batchFakeTUN) outChan() <-chan []byte { return f.out }

// fakeTUN gains the same accessor so the harness can treat both fakes
// through one perfTUN interface.
func (f *fakeTUN) outChan() <-chan []byte { return f.out }
