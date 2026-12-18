/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.
 */

package device

import (
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/tun/tuntest"
)

type leaseTestEndpoint struct {
	addr netip.AddrPort
}

func (e *leaseTestEndpoint) ClearSrc()           {}
func (e *leaseTestEndpoint) SrcToString() string { return "" }
func (e *leaseTestEndpoint) DstToString() string { return e.addr.String() }
func (e *leaseTestEndpoint) DstToBytes() []byte  { b, _ := e.addr.MarshalBinary(); return b }
func (e *leaseTestEndpoint) DstIP() netip.Addr   { return e.addr.Addr() }
func (e *leaseTestEndpoint) SrcIP() netip.Addr   { return netip.Addr{} }

type leaseTestLease struct {
	views    []conn.ReceiveView
	released []atomic.Bool
	count    *atomic.Int32
	dupes    *atomic.Int32
}

func (l *leaseTestLease) Views() []conn.ReceiveView { return l.views }

func (l *leaseTestLease) ReleaseView(i int) {
	if i < 0 || i >= len(l.released) {
		l.dupes.Add(1)
		return
	}
	if !l.released[i].CompareAndSwap(false, true) {
		l.dupes.Add(1)
		return
	}
	l.count.Add(1)
}

type leaseTestBind struct {
	leases       chan conn.ReceiveLease
	mu           sync.Mutex
	opened       bool
	closed       chan struct{}
	unregistered []conn.Endpoint
}

func newLeaseTestBind() *leaseTestBind {
	return &leaseTestBind{leases: make(chan conn.ReceiveLease, 8)}
}

func (b *leaseTestBind) Open(uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	b.opened = true
	b.closed = make(chan struct{})
	b.mu.Unlock()
	return []conn.ReceiveFunc{func([][]byte, []int, []conn.Endpoint) (int, error) {
		return 0, net.ErrClosed
	}}, 12345, nil
}

func (b *leaseTestBind) Close() error {
	b.mu.Lock()
	if b.opened {
		b.opened = false
		close(b.closed)
	}
	b.mu.Unlock()
	return nil
}

func (b *leaseTestBind) SetMark(uint32) error { return nil }

func (b *leaseTestBind) UnregisterEndpoint(ep conn.Endpoint) {
	b.mu.Lock()
	b.unregistered = append(b.unregistered, ep)
	b.mu.Unlock()
}
func (b *leaseTestBind) Send([][]byte, conn.Endpoint) error { return nil }
func (b *leaseTestBind) BatchSize() int                     { return conn.IdealBatchSize }
func (b *leaseTestBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	ap, err := netip.ParseAddrPort(s)
	if err != nil {
		return nil, err
	}
	return &leaseTestEndpoint{addr: ap}, nil
}

func (b *leaseTestBind) LeaseReceive(openFns []conn.ReceiveFunc) []conn.LeaseReceiveFunc {
	if len(openFns) != 1 {
		return nil
	}
	b.mu.Lock()
	closed := b.closed
	b.mu.Unlock()
	return []conn.LeaseReceiveFunc{func() (conn.ReceiveLease, error) {
		select {
		case l := <-b.leases:
			return l, nil
		case <-closed:
			return nil, net.ErrClosed
		}
	}}
}

func newLeaseTestDevice(t *testing.T, bind *leaseTestBind) *Device {
	t.Helper()
	tunDev := tuntest.NewChannelTUN()
	dev := NewDevice(tunDev.TUN(), bind, NewLogger(LogLevelError, ""))
	if err := dev.Up(); err != nil {
		dev.Close()
		t.Fatalf("Up: %v", err)
	}
	return dev
}

func waitLeaseReleases(t *testing.T, count *atomic.Int32, want int32) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if count.Load() >= want {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("lease releases = %d, want %d", count.Load(), want)
}

func TestReceiveIncomingLeaseReleasesDropPaths(t *testing.T) {
	bind := newLeaseTestBind()
	dev := newLeaseTestDevice(t, bind)
	defer dev.Close()

	var count, dupes atomic.Int32
	ep := &leaseTestEndpoint{addr: netip.MustParseAddrPort("192.0.2.1:51820")}
	packets := [][]byte{
		make([]byte, 8),
		append([]byte{99, 0, 0, 0}, make([]byte, 32)...),
		append([]byte{4, 0, 0, 0}, make([]byte, 64)...),
		append([]byte{1, 0, 0, 0}, make([]byte, 32)...),
		append([]byte{2, 0, 0, 0}, make([]byte, 8)...),
		append([]byte{3, 0, 0, 0}, make([]byte, 8)...),
	}
	lease := &leaseTestLease{
		released: make([]atomic.Bool, len(packets)),
		count:    &count,
		dupes:    &dupes,
	}
	for _, p := range packets {
		lease.views = append(lease.views, conn.ReceiveView{Packet: p, Endpoint: ep})
	}
	bind.leases <- lease
	waitLeaseReleases(t, &count, int32(len(packets)))
	if got := dupes.Load(); got != 0 {
		t.Fatalf("duplicate/invalid releases = %d", got)
	}
}

func TestReceiveIncomingLeaseSharedBackingAndConcurrentRelease(t *testing.T) {
	bind := newLeaseTestBind()
	dev := newLeaseTestDevice(t, bind)
	defer dev.Close()

	var count, dupes atomic.Int32
	ep := &leaseTestEndpoint{addr: netip.MustParseAddrPort("[2001:db8::1]:51820")}
	backing := make([]byte, 96)
	for i := range backing {
		backing[i] = byte(i)
	}
	lease := &leaseTestLease{
		released: make([]atomic.Bool, 4),
		count:    &count,
		dupes:    &dupes,
	}
	// Four views alias one backing buffer; invalid type drops all of them.
	for i := 0; i < 4; i++ {
		segment := backing[i*24 : (i+1)*24]
		segment[0] = 99
		lease.views = append(lease.views, conn.ReceiveView{Packet: segment, Endpoint: ep})
	}
	bind.leases <- lease
	waitLeaseReleases(t, &count, 4)
	if got := dupes.Load(); got != 0 {
		t.Fatalf("duplicate releases = %d", got)
	}

	// A second lease after the first must still be consumed.
	count.Store(0)
	lease2 := &leaseTestLease{
		released: make([]atomic.Bool, 1),
		count:    &count,
		dupes:    &dupes,
	}
	lease2.views = append(lease2.views, conn.ReceiveView{Packet: make([]byte, 8), Endpoint: ep})
	bind.leases <- lease2
	waitLeaseReleases(t, &count, 1)
}

func TestSetEndpointFromPacketUnregistersOldEndpoint(t *testing.T) {
	bind := newLeaseTestBind()
	dev := NewDevice(tuntest.NewChannelTUN().TUN(), bind, NewLogger(LogLevelError, ""))
	defer dev.Close()
	peer := &Peer{device: dev}
	old := &leaseTestEndpoint{addr: netip.MustParseAddrPort("192.0.2.1:1")}
	newEp := &leaseTestEndpoint{addr: netip.MustParseAddrPort("192.0.2.2:2")}
	peer.endpoint.val = old
	peer.endpoint.valRegistered = true
	peer.SetEndpointFromPacket(newEp)
	if peer.endpoint.val != newEp {
		t.Fatal("endpoint not updated")
	}
	bind.mu.Lock()
	defer bind.mu.Unlock()
	if len(bind.unregistered) != 1 || bind.unregistered[0] != old {
		t.Fatalf("unregistered = %#v, want old endpoint", bind.unregistered)
	}
}

var _ conn.Bind = (*leaseTestBind)(nil)
var _ conn.ReceiveLeaseBind = (*leaseTestBind)(nil)
var _ conn.EndpointUnregisterer = (*leaseTestBind)(nil)
