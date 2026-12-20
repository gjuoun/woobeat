package wg

import (
	"errors"
	"os"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/tun"
)

type deadlineReader interface {
	ReadDeadline(bufs [][]byte, sizes []int, offset int, deadline time.Time) (int, error)
}

type coalescingTUN struct {
	inner          tun.Device
	file           *os.File
	poller         *filePoller
	batchSize      int
	drainSize      int
	window         time.Duration
	adaptiveWindow time.Duration
	bursty         bool
}

func newCoalescingTUN(inner tun.Device, drainSize, batchSize int, window, adaptiveWindow time.Duration) *coalescingTUN {
	file := inner.File()
	var poller *filePoller
	if file != nil {
		poller = newFilePoller(file)
	}
	return &coalescingTUN{
		inner:          inner,
		file:           file,
		poller:         poller,
		batchSize:      batchSize,
		drainSize:      drainSize,
		window:         window,
		adaptiveWindow: adaptiveWindow,
	}
}

func capCoalesceBatchSize(batchSize int) int {
	if batchSize > conn.IdealBatchSize {
		return conn.IdealBatchSize
	}
	return batchSize
}

func wrapCoalescingTUN(inner tun.Device, batchSize int, window time.Duration) tun.Device {
	if inner == nil || batchSize <= 1 {
		return inner
	}
	batchSize = capCoalesceBatchSize(batchSize)
	if inner.BatchSize() >= batchSize {
		return inner
	}
	return newCoalescingTUN(inner, batchSize, batchSize, window, 0)
}

func wrapCoalescingTUNAdaptive(inner tun.Device, batchSize int, adaptiveWindow time.Duration) tun.Device {
	if inner == nil || batchSize <= 1 {
		return inner
	}
	batchSize = capCoalesceBatchSize(batchSize)
	if inner.BatchSize() >= batchSize {
		return inner
	}
	return newCoalescingTUN(inner, batchSize, batchSize, 0, adaptiveWindow)
}

func wrapCoalescingTUNForced(inner tun.Device, batchSize int, window time.Duration) tun.Device {
	if inner == nil || batchSize <= 1 {
		return inner
	}
	batchSize = capCoalesceBatchSize(batchSize)
	advertised := inner.BatchSize()
	if advertised < batchSize {
		advertised = batchSize
	}
	return newCoalescingTUN(inner, batchSize, advertised, window, 0)
}

func (c *coalescingTUN) File() *os.File { return c.file }

func (c *coalescingTUN) MTU() (int, error) { return c.inner.MTU() }

func (c *coalescingTUN) Name() (string, error) { return c.inner.Name() }

func (c *coalescingTUN) Events() <-chan tun.Event { return c.inner.Events() }

func (c *coalescingTUN) BatchSize() int { return c.batchSize }

func (c *coalescingTUN) Close() error { return c.inner.Close() }

func (c *coalescingTUN) Write(bufs [][]byte, offset int) (int, error) {
	return c.inner.Write(bufs, offset)
}

func (c *coalescingTUN) waitForExtra() time.Duration {
	if c.adaptiveWindow <= 0 {
		return c.window
	}
	if !c.bursty {
		return 0
	}
	return c.adaptiveWindow
}

func (c *coalescingTUN) noteRead(total int) {
	if c.adaptiveWindow > 0 {
		c.bursty = total > 1
	}
}

func (c *coalescingTUN) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	statTUNReadCalls.Add(1)
	n, err := c.read(bufs, sizes, offset)
	if n > 0 {
		statTUNReadSlots.Add(uint64(n))
		if n == len(bufs) {
			statTUNReadBatchesFull.Add(1)
		}
	}
	return n, err
}

func (c *coalescingTUN) read(bufs [][]byte, sizes []int, offset int) (int, error) {
	if len(bufs) == 0 {
		return 0, nil
	}
	maxSlots := len(bufs)
	if len(sizes) < maxSlots {
		maxSlots = len(sizes)
	}
	drainLimit := maxSlots
	if drainLimit > c.drainSize {
		drainLimit = c.drainSize
	}

	n, err := c.inner.Read(bufs[:maxSlots], sizes[:maxSlots], offset)
	if err != nil || n == 0 || n >= drainLimit || drainLimit == 1 {
		c.noteRead(n)
		return n, err
	}
	total := n
	wait := c.waitForExtra()

	switch {
	case c.file != nil && wait <= 0:
		if c.poller == nil {
			break
		}
		total, err = c.drainFilePoll(bufs, sizes, offset, total, drainLimit, maxSlots)
	case c.file != nil:
		total, err = c.drainFileDeadline(bufs, sizes, offset, total, drainLimit, maxSlots, wait)
	default:
		if dr, ok := c.inner.(deadlineReader); ok {
			total, err = c.drainDeadlineReader(dr, bufs, sizes, offset, total, drainLimit, maxSlots, wait)
		}
	}
	c.noteRead(total)
	return total, err
}

func (c *coalescingTUN) drainFilePoll(bufs [][]byte, sizes []int, offset, total, drainLimit, maxSlots int) (int, error) {
	for total < drainLimit {
		ready, ok := c.poller.hasData()
		if !ok || !ready {
			return total, nil
		}
		k, err := c.inner.Read(bufs[total:maxSlots], sizes[total:maxSlots], offset)
		if k > 0 {
			total += k
		}
		if err != nil {
			return total, err
		}
		if k == 0 {
			return total, nil
		}
	}
	return total, nil
}

func (c *coalescingTUN) drainFileDeadline(bufs [][]byte, sizes []int, offset, total, drainLimit, maxSlots int, wait time.Duration) (int, error) {
	deadline := time.Now().Add(wait)
	if derr := c.file.SetReadDeadline(deadline); derr != nil {
		return total, nil
	}
	defer func() { _ = c.file.SetReadDeadline(time.Time{}) }()
	for total < drainLimit {
		k, err := c.inner.Read(bufs[total:maxSlots], sizes[total:maxSlots], offset)
		if k > 0 {
			total += k
		}
		if err != nil {
			if errors.Is(err, os.ErrDeadlineExceeded) {
				return total, nil
			}
			return total, err
		}
		if k == 0 {
			return total, nil
		}
	}
	return total, nil
}

func (c *coalescingTUN) drainDeadlineReader(dr deadlineReader, bufs [][]byte, sizes []int, offset, total, drainLimit, maxSlots int, wait time.Duration) (int, error) {
	var deadline time.Time
	if wait > 0 {
		deadline = time.Now().Add(wait)
	} else {
		deadline = time.Unix(1, 0)
	}
	for total < drainLimit {
		k, err := dr.ReadDeadline(bufs[total:maxSlots], sizes[total:maxSlots], offset, deadline)
		if k > 0 {
			total += k
		}
		if err != nil {
			if errors.Is(err, os.ErrDeadlineExceeded) {
				return total, nil
			}
			return total, err
		}
		if k == 0 {
			return total, nil
		}
	}
	return total, nil
}
