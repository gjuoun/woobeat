//go:build linux

package wg

import (
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"

	"golang.org/x/net/ipv6"
	"golang.zx2c4.com/wireguard/conn"
)

const (
	linuxLeaseBufferSize = 65535
	linuxLeaseBatchMsgs  = 16
	linuxLeaseMaxViews   = conn.IdealBatchSize
)

type linuxLeaseBuffer [linuxLeaseBufferSize]byte

const (
	linuxLeaseBufferReserveBatch = 32
	linuxLeaseBufferReserveCap   = 64
)

// linuxLeaseBufferPool keeps large receive buffers across GC cycles like the
// device WaitPool: sync.Pool alone drops all 64 KiB buffers at every GC and
// makes the receive hot path reallocate and zero them.
type linuxLeaseBufferPool struct {
	pool    sync.Pool
	mu      sync.Mutex
	reserve []*linuxLeaseBuffer
}

func (p *linuxLeaseBufferPool) Get() *linuxLeaseBuffer {
	if b, ok := p.pool.Get().(*linuxLeaseBuffer); ok && b != nil {
		return b
	}
	return p.getSlow()
}

func (p *linuxLeaseBufferPool) getSlow() *linuxLeaseBuffer {
	p.mu.Lock()
	if n := len(p.reserve); n > 0 {
		b := p.reserve[n-1]
		p.reserve[n-1] = nil
		p.reserve = p.reserve[:n-1]
		p.mu.Unlock()
		return b
	}
	p.mu.Unlock()

	var spares [linuxLeaseBufferReserveBatch - 1]*linuxLeaseBuffer
	for i := range spares {
		spares[i] = new(linuxLeaseBuffer)
	}
	p.mu.Lock()
	keep := len(spares) / 2
	if room := linuxLeaseBufferReserveCap - len(p.reserve); room < keep {
		keep = room
	}
	if keep > 0 {
		p.reserve = append(p.reserve, spares[:keep]...)
	}
	p.mu.Unlock()
	for i := keep; i < len(spares); i++ {
		p.pool.Put(spares[i])
	}
	return new(linuxLeaseBuffer)
}

func (p *linuxLeaseBufferPool) Put(b *linuxLeaseBuffer) {
	p.pool.Put(b)
}

var (
	linuxLeaseBuffers = new(linuxLeaseBufferPool)
	linuxLeasePool    = sync.Pool{
		New: func() any {
			return &linuxRxLease{
				views:   make([]conn.ReceiveView, 0, linuxLeaseMaxViews),
				buffers: make([]*linuxLeaseBuffer, 0, linuxLeaseBatchMsgs),
			}
		},
	}
)

var _ conn.ReceiveLeaseBind = (*linuxBind)(nil)

// linuxRxLease owns a batch of bind receive buffers and the packet views that
// alias them. It implements conn.ReceiveLease.
type linuxRxLease struct {
	refs    atomic.Int32
	views   []conn.ReceiveView
	buffers []*linuxLeaseBuffer
}

func (l *linuxRxLease) Views() []conn.ReceiveView {
	return l.views
}

// ReleaseView drops one view reference. The last release returns all backing
// buffers and the lease object to their pools. It is safe to call from
// multiple goroutines and in any order.
func (l *linuxRxLease) ReleaseView(i int) {
	if i >= 0 && i < len(l.views) {
		l.views[i] = conn.ReceiveView{}
	}
	if l.refs.Add(-1) != 0 {
		return
	}
	for _, buf := range l.buffers {
		linuxLeaseBuffers.Put(buf)
	}
	l.buffers = l.buffers[:0]
	for i := range l.views {
		l.views[i] = conn.ReceiveView{}
	}
	l.views = l.views[:0]
	linuxLeasePool.Put(l)
}

// linuxLeaseReceiver performs leased receives for one socket. One receiver is
// created per ReceiveFunc in LeaseReceive and driven by one receive routine.
type linuxLeaseReceiver struct {
	br        batchReader
	rxOffload bool
	overflow  *rxOverflowTracker
	msgs      []ipv6.Message
	buffers   []*linuxLeaseBuffer
}

func newLinuxLeaseReceiver(br batchReader, rxOffload bool, overflow *rxOverflowTracker) *linuxLeaseReceiver {
	n := linuxLeaseBatchMsgs
	if rxOffload {
		n = conn.IdealBatchSize / udpSegmentMaxDatagrams
	}
	r := &linuxLeaseReceiver{
		br:        br,
		rxOffload: rxOffload,
		overflow:  overflow,
		msgs:      make([]ipv6.Message, n),
		buffers:   make([]*linuxLeaseBuffer, n),
	}
	for i := range r.msgs {
		r.msgs[i].Buffers = make(net.Buffers, 1)
		r.msgs[i].OOB = make([]byte, 0, stickyControlSize+gsoControlSize+overflowControlSize)
	}
	return r
}

// LeaseReceive implements conn.ReceiveLeaseBind for linuxBind.
func (b *linuxBind) LeaseReceive(openFns []conn.ReceiveFunc) []conn.LeaseReceiveFunc {
	b.mu.Lock()
	defer b.mu.Unlock()
	var leaseFns []conn.LeaseReceiveFunc
	if b.ipv4 != nil {
		r := newLinuxLeaseReceiver(b.ipv4PC, b.ipv4RxOffload, &b.rxOverflow4)
		leaseFns = append(leaseFns, conn.LeaseReceiveFunc(r.recv))
	}
	if b.ipv6 != nil {
		r := newLinuxLeaseReceiver(b.ipv6PC, b.ipv6RxOffload, &b.rxOverflow6)
		leaseFns = append(leaseFns, conn.LeaseReceiveFunc(r.recv))
	}
	if len(leaseFns) == 0 || len(leaseFns) != len(openFns) {
		return nil
	}
	return leaseFns
}

func (r *linuxLeaseReceiver) recycleAll() {
	for i := range r.buffers {
		if buf := r.buffers[i]; buf != nil {
			linuxLeaseBuffers.Put(buf)
			r.buffers[i] = nil
		}
		m := &r.msgs[i]
		if len(m.Buffers) > 0 {
			m.Buffers[0] = nil
		}
		m.Addr = nil
		m.N = 0
		m.NN = 0
	}
}

func (r *linuxLeaseReceiver) recv() (conn.ReceiveLease, error) {
	for {
		statBindRxBatches.Add(1)
		for i := range r.buffers {
			buf := linuxLeaseBuffers.Get()
			r.buffers[i] = buf
			m := &r.msgs[i]
			m.Buffers[0] = buf[:]
			m.OOB = m.OOB[:cap(m.OOB)]
			m.Addr = nil
			m.N = 0
			m.NN = 0
		}
		raw, err := r.br.ReadBatch(r.msgs, 0)
		if err != nil {
			r.recycleAll()
			return nil, err
		}
		if raw < 0 || raw > len(r.msgs) {
			r.recycleAll()
			return nil, errors.New("woobeat: invalid receive batch size")
		}
		observeRXQOverflows(r.msgs[:raw], r.overflow)

		var (
			gsoSizes       [linuxLeaseBatchMsgs]int
			viewCounts     [linuxLeaseBatchMsgs]int
			totalViews     int
			groViewCount   uint64
			tooManyViews   bool
			malformedError error
		)
		for i := 0; i < raw; i++ {
			m := &r.msgs[i]
			if m.N <= 0 {
				continue
			}
			gsoSize, err := getGSOSize(m.OOB[:m.NN])
			if err != nil {
				malformedError = err
				break
			}
			if gsoSize > m.N {
				gsoSize = m.N
			}
			count := 1
			if gsoSize > 0 {
				count = (m.N + gsoSize - 1) / gsoSize
				groViewCount += uint64(count) //nolint:gosec // G115: bounded by the 65535-byte receive buffer
			}
			if totalViews+count > linuxLeaseMaxViews {
				tooManyViews = true
				break
			}
			gsoSizes[i] = gsoSize
			viewCounts[i] = count
			totalViews += count
		}
		if malformedError != nil {
			r.recycleAll()
			return nil, malformedError
		}
		if tooManyViews {
			r.recycleAll()
			return nil, errors.New("woobeat: received batch exceeds lease view capacity")
		}
		if totalViews == 0 {
			r.recycleAll()
			continue
		}

		arena := make([]linuxEndpoint, totalViews)
		lease, ok := linuxLeasePool.Get().(*linuxRxLease)
		if !ok {
			lease = &linuxRxLease{views: make([]conn.ReceiveView, 0, linuxLeaseMaxViews), buffers: make([]*linuxLeaseBuffer, 0, linuxLeaseBatchMsgs)}
		}
		lease.views = lease.views[:0]
		lease.buffers = lease.buffers[:0]
		viewIdx := 0
		for i := 0; i < raw; i++ {
			m := &r.msgs[i]
			if viewCounts[i] == 0 {
				continue
			}
			addrPort, ok := leaseUDPAddrPort(m.Addr)
			if !ok {
				r.recycleAll()
				lease.refs.Store(0)
				linuxLeasePool.Put(lease)
				return nil, errors.New("woobeat: received packet has no UDP address")
			}
			buf := r.buffers[i]
			payload := buf[:m.N]
			gsoSize := gsoSizes[i]
			if gsoSize <= 0 {
				ep := &arena[viewIdx]
				ep.AddrPort = addrPort
				getSrcFromControl(m.OOB[:m.NN], ep)
				lease.views = append(lease.views, conn.ReceiveView{Packet: payload, Endpoint: ep})
				viewIdx++
				continue
			}
			for start := 0; start < m.N; {
				end := start + gsoSize
				if end > m.N {
					end = m.N
				}
				ep := &arena[viewIdx]
				ep.AddrPort = addrPort
				getSrcFromControl(m.OOB[:m.NN], ep)
				lease.views = append(lease.views, conn.ReceiveView{Packet: payload[start:end], Endpoint: ep})
				viewIdx++
				start = end
			}
		}
		lease.buffers = append(lease.buffers, r.buffers[:raw]...)
		for i := 0; i < raw; i++ {
			r.buffers[i] = nil
			r.msgs[i].Buffers[0] = nil
			r.msgs[i].Addr = nil
		}
		for i := raw; i < len(r.buffers); i++ {
			if buf := r.buffers[i]; buf != nil {
				linuxLeaseBuffers.Put(buf)
				r.buffers[i] = nil
			}
			r.msgs[i].Buffers[0] = nil
		}
		if groViewCount > 0 {
			addBindRxGROSplits(groViewCount)
		}
		statBindRxPackets.Add(uint64(viewIdx))
		lease.refs.Store(int32(viewIdx))
		return lease, nil
	}
}

func leaseUDPAddrPort(addr net.Addr) (netip.AddrPort, bool) {
	udpAddr, ok := addr.(*net.UDPAddr)
	if !ok || udpAddr == nil {
		return netip.AddrPort{}, false
	}
	return udpAddr.AddrPort(), true
}
