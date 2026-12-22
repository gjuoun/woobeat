//go:build linux

package wg

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"sync"
	"testing"
	"unsafe"

	"golang.org/x/net/ipv6"
	"golang.org/x/sys/unix"
)

type w3LeaseTestReader struct {
	fn func(msgs []ipv6.Message) (int, error)
}

func (r *w3LeaseTestReader) ReadBatch(msgs []ipv6.Message, _ int) (int, error) {
	return r.fn(msgs)
}

func w3LeaseGROCmsg(gsoSize uint16) []byte {
	b := make([]byte, unix.CmsgSpace(sizeOfGSOData))
	hdr := (*unix.Cmsghdr)(unsafe.Pointer(&b[0]))
	hdr.Level = unix.SOL_UDP
	hdr.Type = unix.UDP_GRO
	hdr.SetLen(unix.CmsgLen(sizeOfGSOData))
	binary.NativeEndian.PutUint16(b[unix.CmsgLen(0):], gsoSize)
	return b
}

func w3LeaseOverflowCmsg(v uint32) []byte {
	b := make([]byte, unix.CmsgSpace(4))
	hdr := (*unix.Cmsghdr)(unsafe.Pointer(&b[0]))
	hdr.Level = unix.SOL_SOCKET
	hdr.Type = unix.SO_RXQ_OVFL
	hdr.SetLen(unix.CmsgLen(4))
	binary.NativeEndian.PutUint32(b[unix.CmsgLen(0):], v)
	return b
}

func w3LeaseFill(msgs []ipv6.Message, idx int, payload []byte, addr string, oob []byte) {
	m := &msgs[idx]
	copy(m.Buffers[0], payload)
	m.N = len(payload)
	m.NN = 0
	m.OOB = m.OOB[:0]
	if len(oob) > 0 {
		m.OOB = append(m.OOB, oob...)
		m.NN = len(oob)
	}
	ap, err := netip.ParseAddrPort(addr)
	if err != nil {
		panic(err)
	}
	m.Addr = net.UDPAddrFromAddrPort(ap)
}

func TestLinuxLeaseReceiverSplitsGROWithoutCopy(t *testing.T) {
	payload := []byte{0: 0xaa, 1: 0xbb, 2: 0xcc, 3: 0xdd, 4: 0x11, 5: 0x22, 6: 0x33, 7: 0x44, 8: 0x55, 9: 0x66}
	reader := &w3LeaseTestReader{fn: func(msgs []ipv6.Message) (int, error) {
		oob := append(w3LeaseGROCmsg(4), w3LeaseOverflowCmsg(3)...)
		w3LeaseFill(msgs, 0, payload, "192.0.2.10:51820", oob)
		return 1, nil
	}}
	overflow := &rxOverflowTracker{}
	r := newLinuxLeaseReceiver(reader, true, overflow)
	lease, err := r.recv()
	if err != nil {
		t.Fatalf("recv: %v", err)
	}
	if lease == nil {
		t.Fatal("nil lease")
	}
	views := lease.Views()
	if len(views) != 3 {
		t.Fatalf("views = %d, want 3", len(views))
	}
	want := [][]byte{payload[:4], payload[4:8], payload[8:10]}
	for i, v := range views {
		if !bytes.Equal(v.Packet, want[i]) {
			t.Fatalf("view %d = %x, want %x", i, v.Packet, want[i])
		}
		if cap(v.Packet) != len(v.Packet) {
			t.Fatalf("view %d cap = %d, want %d", i, cap(v.Packet), len(v.Packet))
		}
		ep, ok := v.Endpoint.(*linuxEndpoint)
		if !ok || ep.String() != "192.0.2.10:51820" {
			t.Fatalf("view %d endpoint = %#v", i, v.Endpoint)
		}
	}
	p0 := unsafe.SliceData(views[0].Packet)
	p1 := unsafe.SliceData(views[1].Packet)
	p2 := unsafe.SliceData(views[2].Packet)
	if uintptr(unsafe.Pointer(p1))-uintptr(unsafe.Pointer(p0)) != 4 || uintptr(unsafe.Pointer(p2))-uintptr(unsafe.Pointer(p0)) != 8 {
		t.Fatalf("views are not contiguous aliases: %p %p %p", p0, p1, p2)
	}
	_ = append(views[0].Packet, 0x00, 0x00, 0x00, 0x00)
	if !bytes.Equal(views[1].Packet, want[1]) {
		t.Fatalf("appending to view 0 corrupted view 1: got %x, want %x", views[1].Packet, want[1])
	}
	if got := overflow.total.Load(); got != 3 {
		t.Fatalf("overflow total = %d, want 3", got)
	}

	var wg sync.WaitGroup
	for i := range views {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			lease.ReleaseView(idx)
		}(i)
	}
	wg.Wait()
	if got := len(lease.Views()); got != 0 {
		t.Fatalf("views after final release = %d, want 0", got)
	}
}

func TestLinuxLeaseReceiverNonGROBatch(t *testing.T) {
	p1 := []byte("first-packet")
	p2 := []byte("second")
	reader := &w3LeaseTestReader{fn: func(msgs []ipv6.Message) (int, error) {
		oob1 := w3LeaseOverflowCmsg(1)
		w3LeaseFill(msgs, 0, p1, "192.0.2.1:1111", oob1)
		w3LeaseFill(msgs, 1, p2, "[2001:db8::1]:2222", nil)
		return 2, nil
	}}
	overflow := &rxOverflowTracker{}
	r := newLinuxLeaseReceiver(reader, false, overflow)
	lease, err := r.recv()
	if err != nil {
		t.Fatalf("recv: %v", err)
	}
	views := lease.Views()
	if len(views) != 2 {
		t.Fatalf("views = %d, want 2", len(views))
	}
	if !bytes.Equal(views[0].Packet, p1) || !bytes.Equal(views[1].Packet, p2) {
		t.Fatalf("payload mismatch: %q %q", views[0].Packet, views[1].Packet)
	}
	ep0, ok := views[0].Endpoint.(*linuxEndpoint)
	if !ok || ep0.AddrPort != netip.MustParseAddrPort("192.0.2.1:1111") {
		t.Fatalf("ep0 = %#v", views[0].Endpoint)
	}
	ep1, ok := views[1].Endpoint.(*linuxEndpoint)
	if !ok || ep1.AddrPort != netip.MustParseAddrPort("[2001:db8::1]:2222") {
		t.Fatalf("ep1 = %#v", views[1].Endpoint)
	}
	if got := overflow.total.Load(); got != 1 {
		t.Fatalf("overflow total = %d, want 1", got)
	}
	lease.ReleaseView(0)
	lease.ReleaseView(1)
	if len(lease.Views()) != 0 {
		t.Fatalf("views after release = %d, want 0", len(lease.Views()))
	}
}

func TestLinuxLeaseReceiverRejectsTooManyViews(t *testing.T) {
	payload := make([]byte, 65)
	reader := &w3LeaseTestReader{fn: func(msgs []ipv6.Message) (int, error) {
		oob := w3LeaseGROCmsg(1)
		w3LeaseFill(msgs, 0, payload, "192.0.2.5:1", oob)
		w3LeaseFill(msgs, 1, payload, "192.0.2.5:1", oob)
		return 2, nil
	}}
	r := newLinuxLeaseReceiver(reader, true, &rxOverflowTracker{})
	if lease, err := r.recv(); err == nil || lease != nil {
		t.Fatalf("recv = (%#v, %v), want capacity error", lease, err)
	}

	bad := &w3LeaseTestReader{fn: func([]ipv6.Message) (int, error) { return 0, errors.New("boom") }}
	badR := newLinuxLeaseReceiver(bad, false, &rxOverflowTracker{})
	if lease, err := badR.recv(); err == nil || lease != nil {
		t.Fatalf("error path = (%#v, %v), want error", lease, err)
	}
}

func TestLinuxLeaseReceiverBatchAllocs(t *testing.T) {
	if raceEnabled {
		t.Skip("alloc count unreliable under -race")
	}
	payload := make([]byte, 64)
	addr := net.UDPAddrFromAddrPort(netip.MustParseAddrPort("192.0.2.9:51820"))
	reader := &w3LeaseTestReader{fn: func(msgs []ipv6.Message) (int, error) {
		m := &msgs[0]
		copy(m.Buffers[0], payload)
		m.N = len(payload)
		m.NN = 0
		m.Addr = addr
		return 1, nil
	}}
	r := newLinuxLeaseReceiver(reader, false, &rxOverflowTracker{})
	allocs := testing.AllocsPerRun(20, func() {
		lease, err := r.recv()
		if err != nil {
			t.Fatal(err)
		}
		views := lease.Views()
		for i := range views {
			lease.ReleaseView(i)
		}
	})
	if allocs > 2 {
		t.Fatalf("lease receive allocs per batch = %.1f, want <= 2", allocs)
	}
}

func TestLinuxBindLeaseReceiveWiring(t *testing.T) {
	b := newLinuxBind(false)
	fns, _, err := b.Open(0)
	if err != nil {
		t.Skipf("Open unavailable: %v", err)
	}
	defer func() { _ = b.Close() }()
	leaseFns := b.LeaseReceive(fns)
	if len(leaseFns) != len(fns) {
		t.Fatalf("LeaseReceive returned %d funcs, want %d", len(leaseFns), len(fns))
	}
	for i, fn := range leaseFns {
		if fn == nil {
			t.Fatalf("lease func %d is nil", i)
		}
	}
}
