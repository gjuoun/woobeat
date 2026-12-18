package wg

import (
	"errors"
	"os"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/tun"
)

// deadlineReader is an optional interface for non-file tun.Device
// implementations (such as in-memory test TUNs) to support bounded-deadline
// coalescing reads without a backing *os.File.
type deadlineReader interface {
	ReadDeadline(bufs [][]byte, sizes []int, offset int, deadline time.Time) (int, error)
}

// coalescingTUN wraps a tun.Device so wireguard-go processes up to batchSize
// packets per outbound container/encryption/send cycle.
//
// Read always blocks for the first packet with no deadline. Remaining slots
// follow one of these policies:
//   - window == 0 on Unix *os.File: each extra slot is gated by a non-blocking
//     poll(2) with timeout 0. Invariant: this path never sleeps, never arms a
//     timer, and stops at the first not-ready poll, so one Read drains at most
//     the drainSize slots of that single call (the first packet plus at most
//     one extra batch of already-queued packets). Idle and single-packet
//     traffic add zero wait.
//   - window > 0 on *os.File: SetReadDeadline bounds the coalescing wait.
//   - On non-file devices implementing deadlineReader (tests), ReadDeadline
//     mirrors the same semantics (past deadline for window == 0).
//   - adaptiveWindow > 0: the first Read and every Read after a non-coalesced
//     read use zero wait; only after a Read actually coalesced (>1 packet) may
//     the next Read wait up to adaptiveWindow for extra slots, and a
//     non-coalesced Read immediately drops back to zero wait. This keeps idle
//     latency unchanged while letting sustained bursts fill the batch.
//
// Each inner.Read receives the full remaining slice up to len(bufs) so a
// batching inner device (for example Linux's GSO splitter) can fill several
// slots in one call; drainSize only limits how many extra poll-gated reads the
// wrapper issues. batchSize is the advertised max (never less than inner's).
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

// wrapCoalescingTUNAdaptive is wrapCoalescingTUN with a burst-gated wait
// window: see coalescingTUN adaptiveWindow semantics.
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

// wrapCoalescingTUNForced wraps inner even when it advertises a large
// BatchSize. Linux TUN with IFF_VNET_HDR advertises 128 for GSO splits, but
// upstream NativeTun.Read returns one packet per Read for normal traffic; the
// zero-wait drain in Read then batches already-queued packets into one device
// container without adding any payload copy. The advertised BatchSize stays at
// least inner.BatchSize() so GSO splits are never truncated.
//
// The Linux drain target defaults to 16 (WOOBEAT_TUN_DRAIN) and deliberately
// stays below the advertised BatchSize=128: the advertised value is kept high
// only so upstream GSO splits are never truncated, while the drain target
// bounds how many zero-wait poll+Read probes one wrapper Read performs.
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

// File returns the wrapped device's underlying *os.File, or nil when it has none.
func (c *coalescingTUN) File() *os.File { return c.file }

// MTU returns the wrapped device's MTU.
func (c *coalescingTUN) MTU() (int, error) { return c.inner.MTU() }

// Name returns the wrapped device's interface name.
func (c *coalescingTUN) Name() (string, error) { return c.inner.Name() }

// Events returns the wrapped device's event channel.
func (c *coalescingTUN) Events() <-chan tun.Event { return c.inner.Events() }

// BatchSize returns the advertised batch size, never less than the inner device's.
func (c *coalescingTUN) BatchSize() int { return c.batchSize }

// Close closes the wrapped TUN device.
func (c *coalescingTUN) Close() error { return c.inner.Close() }

// Write forwards bufs unchanged to the wrapped TUN device.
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

// Read performs a blocking read on the wrapped device, then drains additional queued packets according to the coalescing policy.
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

	// First packet: blocking read with no deadline. Pass the full available
	// slice so a batching inner device (e.g. Linux GSO split) can fill several
	// slots in one call; a 1-batch inner only touches slot 0.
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
