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

// coalescingTUN wraps a 1-batch tun.Device (such as darwin's utun, whose
// upstream BatchSize is hardcoded to 1) so wireguard-go processes up to
// batchSize packets per outbound container/encryption/send cycle.
//
// Read blocks for the first packet with no deadline. For remaining slots:
//   - When window == 0 on a Unix *os.File, a zero-timeout poll(2) check drains
//     only packets already queued in the kernel buffer, adding zero timer wait
//     to idle or interactive traffic.
//   - When window > 0 on *os.File, SetReadDeadline bounds the coalescing wait.
//   - On non-file devices implementing deadlineReader (tests), ReadDeadline
//     mirrors the same semantics.
//
// Devices that already report BatchSize() >= batchSize (e.g. Linux TUN with
// IFF_VNET_HDR -> 128) are returned unwrapped by wrapCoalescingTUN.
type coalescingTUN struct {
	inner     tun.Device
	batchSize int
	window    time.Duration
}

func wrapCoalescingTUN(inner tun.Device, batchSize int, window time.Duration) tun.Device {
	if inner == nil || batchSize <= 1 {
		return inner
	}
	if batchSize > conn.IdealBatchSize {
		batchSize = conn.IdealBatchSize
	}
	if inner.BatchSize() >= batchSize {
		return inner
	}
	return &coalescingTUN{
		inner:     inner,
		batchSize: batchSize,
		window:    window,
	}
}

func (c *coalescingTUN) File() *os.File           { return c.inner.File() }
func (c *coalescingTUN) MTU() (int, error)        { return c.inner.MTU() }
func (c *coalescingTUN) Name() (string, error)    { return c.inner.Name() }
func (c *coalescingTUN) Events() <-chan tun.Event { return c.inner.Events() }
func (c *coalescingTUN) BatchSize() int           { return c.batchSize }
func (c *coalescingTUN) Close() error             { return c.inner.Close() }

func (c *coalescingTUN) Write(bufs [][]byte, offset int) (int, error) {
	return c.inner.Write(bufs, offset)
}

func (c *coalescingTUN) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	if len(bufs) == 0 {
		return 0, nil
	}
	limit := len(bufs)
	if limit > c.batchSize {
		limit = c.batchSize
	}

	// First packet: blocking read with no deadline.
	n, err := c.inner.Read(bufs[:1], sizes[:1], offset)
	if err != nil || n == 0 || limit == 1 {
		return n, err
	}
	total := n

	if f := c.inner.File(); f != nil {
		if c.window <= 0 {
			for total < limit {
				ready, ok := fileHasReadableData(f)
				if !ok || !ready {
					return total, nil
				}
				k, rerr := c.inner.Read(bufs[total:total+1], sizes[total:total+1], offset)
				if k > 0 {
					total += k
				}
				if rerr != nil {
					return total, rerr
				}
			}
			return total, nil
		}

		deadline := time.Now().Add(c.window)
		if derr := f.SetReadDeadline(deadline); derr != nil {
			return total, nil
		}
		defer func() { _ = f.SetReadDeadline(time.Time{}) }()
		for total < limit {
			k, rerr := c.inner.Read(bufs[total:total+1], sizes[total:total+1], offset)
			if k > 0 {
				total += k
			}
			if rerr != nil {
				if errors.Is(rerr, os.ErrDeadlineExceeded) {
					return total, nil
				}
				return total, rerr
			}
		}
		return total, nil
	}

	if dr, ok := c.inner.(deadlineReader); ok {
		var deadline time.Time
		if c.window > 0 {
			deadline = time.Now().Add(c.window)
		} else {
			deadline = time.Unix(1, 0)
		}
		for total < limit {
			k, rerr := dr.ReadDeadline(bufs[total:total+1], sizes[total:total+1], offset, deadline)
			if k > 0 {
				total += k
			}
			if rerr != nil {
				if errors.Is(rerr, os.ErrDeadlineExceeded) {
					return total, nil
				}
				return total, rerr
			}
		}
	}
	return total, nil
}
