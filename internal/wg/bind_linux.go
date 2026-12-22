//go:build linux

// SPDX-License-Identifier: MIT
// Copyright (C) 2017-2025 WireGuard LLC).

package wg

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"unsafe"

	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/conn"

	"woobeat/internal/config"
)

const (
	socketBufferSize       = 7 << 20
	maxIPv4PayloadLen      = 1<<16 - 1 - 20 - 8
	maxIPv6PayloadLen      = 1<<16 - 1 - 8
	udpSegmentMaxDatagrams = 64
	sizeOfGSOData          = 2
	gsoTailSentinelSize    = 1
	stickySrcBufSize       = unix.SizeofCmsghdr + 24

	envUDPGRO = "WOOBEAT_UDP_GRO"
	envUDPGSO = "WOOBEAT_UDP_GSO"
)

var (
	stickyControlSize   = unix.CmsgSpace(unix.SizeofInet6Pktinfo)
	gsoControlSize      = unix.CmsgSpace(sizeOfGSOData)
	overflowControlSize = unix.CmsgSpace(4)
	gsoTailSentinel     = []byte{0x07}
)

func newBind(conf *config.Config) conn.Bind {
	singleStaticPeer := conf != nil && len(conf.Peers) == 1 && !conf.Peers[0].Endpoint.IsZero()
	return newLinuxBind(singleStaticPeer)
}

type linuxBindState struct {
	ipv4             *net.UDPConn
	ipv6             *net.UDPConn
	ipv4PC           *ipv4.PacketConn
	ipv6PC           *ipv6.PacketConn
	ipv4TxOffload    bool
	ipv6TxOffload    bool
	blackhole4       bool
	blackhole6       bool
	connected4       netip.AddrPort
	connected6       netip.AddrPort
	connectDisabled  bool
	connectDisabled6 bool
}

type linuxBind struct {
	allowConnect bool

	mu               sync.Mutex
	ipv4             *net.UDPConn
	ipv6             *net.UDPConn
	ipv4PC           *ipv4.PacketConn
	ipv6PC           *ipv6.PacketConn
	ipv4TxOffload    bool
	ipv4RxOffload    bool
	ipv6TxOffload    bool
	ipv6RxOffload    bool
	blackhole4       bool
	blackhole6       bool
	connected4       netip.AddrPort
	connected6       netip.AddrPort
	connectDisabled  bool
	connectDisabled6 bool

	state atomic.Pointer[linuxBindState]

	udpAddrPool sync.Pool
	msgsPool    sync.Pool
	rxMsgsPool  sync.Pool

	rxOverflow4 rxOverflowTracker
	rxOverflow6 rxOverflowTracker

	endpointMu  sync.Mutex
	endpoints   map[*linuxEndpoint]struct{}
	routeListen *netlinkRouteListener
}

type rxOverflowTracker struct {
	last  atomic.Uint64
	total atomic.Uint64
}

func (t *rxOverflowTracker) reset() {
	t.total.Store(0)
	t.last.Store(0)
}

func (t *rxOverflowTracker) observe(raw uint32) {
	if raw == 0 {
		return
	}
	for {
		prev := t.last.Load()
		if uint32(prev) == raw {
			return
		}
		delta := uint32(raw - uint32(prev))
		if t.last.CompareAndSwap(prev, uint64(raw)) {
			t.total.Add(uint64(delta))
			return
		}
	}
}

type linuxEndpoint struct {
	netip.AddrPort
	srcMu  sync.RWMutex
	src    []byte
	srcBuf [stickySrcBufSize]byte
}

var (
	_ conn.Bind     = (*linuxBind)(nil)
	_ conn.Endpoint = (*linuxEndpoint)(nil)
)

func newLinuxBind(allowConnect bool) *linuxBind {
	b := &linuxBind{
		allowConnect: allowConnect,
		udpAddrPool: sync.Pool{
			New: func() any {
				return &net.UDPAddr{IP: make([]byte, 16)}
			},
		},
		msgsPool: sync.Pool{
			New: func() any {
				msgs := make([]ipv6.Message, conn.IdealBatchSize)
				for i := range msgs {
					msgs[i].Buffers = make(net.Buffers, 0, udpSegmentMaxDatagrams)
					msgs[i].OOB = make([]byte, 0, stickyControlSize+gsoControlSize+overflowControlSize)
				}
				return &msgs
			},
		},
		rxMsgsPool: sync.Pool{
			New: func() any {
				msgs := make([]ipv6.Message, conn.IdealBatchSize)
				for i := range msgs {
					msgs[i].Buffers = make(net.Buffers, 1)
					msgs[i].OOB = make([]byte, 0, stickyControlSize+gsoControlSize+overflowControlSize)
				}
				return &msgs
			},
		},
	}
	b.state.Store(&linuxBindState{})
	return b
}

func (b *linuxBind) publishStateLocked() {
	b.state.Store(&linuxBindState{
		ipv4:             b.ipv4,
		ipv6:             b.ipv6,
		ipv4PC:           b.ipv4PC,
		ipv6PC:           b.ipv6PC,
		ipv4TxOffload:    b.ipv4TxOffload,
		ipv6TxOffload:    b.ipv6TxOffload,
		blackhole4:       b.blackhole4,
		blackhole6:       b.blackhole6,
		connected4:       b.connected4,
		connected6:       b.connected6,
		connectDisabled:  b.connectDisabled,
		connectDisabled6: b.connectDisabled6,
	})
}

func (b *linuxBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	e, err := netip.ParseAddrPort(s)
	if err != nil {
		return nil, err
	}
	ep := &linuxEndpoint{AddrPort: e}
	b.registerEndpoint(ep)
	return ep, nil
}

func (e *linuxEndpoint) ClearSrc() {
	e.srcMu.Lock()
	e.clearSrcLocked()
	e.srcMu.Unlock()
}

func (e *linuxEndpoint) clearSrcLocked() {
	if e.src != nil {
		e.src = e.src[:0]
	}
}

func (e *linuxEndpoint) DstIP() netip.Addr { return e.Addr() }

func (e *linuxEndpoint) DstToString() string { return e.String() }

func (e *linuxEndpoint) DstToBytes() []byte {
	b, err := e.MarshalBinary()
	if err != nil {
		return nil
	}
	return b
}

func (e *linuxEndpoint) SrcIP() netip.Addr {
	e.srcMu.RLock()
	defer e.srcMu.RUnlock()
	switch len(e.src) {
	case unix.CmsgSpace(unix.SizeofInet4Pktinfo):
		info := (*unix.Inet4Pktinfo)(unsafe.Pointer(&e.src[unix.CmsgLen(0)]))
		return netip.AddrFrom4(info.Spec_dst)
	case unix.CmsgSpace(unix.SizeofInet6Pktinfo):
		info := (*unix.Inet6Pktinfo)(unsafe.Pointer(&e.src[unix.CmsgLen(0)]))
		return netip.AddrFrom16(info.Addr)
	}
	return netip.Addr{}
}

func (e *linuxEndpoint) SrcToString() string { return e.SrcIP().String() }

func (b *linuxBind) listenConfig(groEnabled bool) *net.ListenConfig {
	return &net.ListenConfig{
		Control: func(network, address string, c syscall.RawConn) error {
			var ctlErr error
			if err := c.Control(func(fd uintptr) {
				ifd := int(fd)
				_ = unix.SetsockoptInt(ifd, unix.SOL_SOCKET, unix.SO_RCVBUF, socketBufferSize)
				_ = unix.SetsockoptInt(ifd, unix.SOL_SOCKET, unix.SO_SNDBUF, socketBufferSize)
				_ = unix.SetsockoptInt(ifd, unix.SOL_SOCKET, unix.SO_RCVBUFFORCE, socketBufferSize)
				_ = unix.SetsockoptInt(ifd, unix.SOL_SOCKET, unix.SO_SNDBUFFORCE, socketBufferSize)
				_ = syscall.SetsockoptInt(ifd, syscall.SOL_SOCKET, syscall.SO_RXQ_OVFL, 1)
				switch network {
				case "udp4":
					ctlErr = unix.SetsockoptInt(ifd, unix.IPPROTO_IP, unix.IP_PKTINFO, 1)
				case "udp6":
					ctlErr = unix.SetsockoptInt(ifd, unix.IPPROTO_IPV6, unix.IPV6_RECVPKTINFO, 1)
					if ctlErr == nil {
						ctlErr = unix.SetsockoptInt(ifd, unix.IPPROTO_IPV6, unix.IPV6_V6ONLY, 1)
					}
				default:
					ctlErr = fmt.Errorf("unhandled network: %s: %w", network, unix.EINVAL)
				}
				if ctlErr == nil && groEnabled {
					major, minor := linuxKernelVersion()
					if major > 5 || (major == 5 && minor >= 12) {
						_ = unix.SetsockoptInt(ifd, unix.IPPROTO_UDP, unix.UDP_GRO, 1)
					}
				}
			}); err != nil {
				return err
			}
			return ctlErr
		},
	}
}

func (b *linuxBind) listenNet(network string, port int, groEnabled bool) (*net.UDPConn, int, error) {
	pc, err := b.listenConfig(groEnabled).ListenPacket(context.Background(), network, ":"+strconv.Itoa(port))
	if err != nil {
		return nil, 0, err
	}
	laddr := pc.LocalAddr()
	uaddr, err := net.ResolveUDPAddr(laddr.Network(), laddr.String())
	if err != nil {
		pc.Close()
		return nil, 0, err
	}
	uc, ok := pc.(*net.UDPConn)
	if !ok {
		pc.Close()
		return nil, 0, errors.New("woobeat: packet conn is not *net.UDPConn")
	}
	return uc, uaddr.Port, nil
}

func probeUDPOffload(c *net.UDPConn) (txOffload, rxOffload bool) {
	rc, err := c.SyscallConn()
	if err != nil {
		return false, false
	}
	err = rc.Control(func(fd uintptr) {
		_, errSyscall := unix.GetsockoptInt(int(fd), unix.IPPROTO_UDP, unix.UDP_SEGMENT)
		txOffload = errSyscall == nil
		opt, errSyscall := unix.GetsockoptInt(int(fd), unix.IPPROTO_UDP, unix.UDP_GRO)
		rxOffload = errSyscall == nil && opt == 1
	})
	if err != nil {
		return false, false
	}
	return txOffload, rxOffload
}

func (b *linuxBind) Open(uport uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.ipv4 != nil || b.ipv6 != nil {
		return nil, 0, conn.ErrBindAlreadyOpen
	}

	groEnabled := udpOffloadEnabled(envUDPGRO)
	gsoEnabled := udpOffloadEnabled(envUDPGSO)

	var tries int
again:
	port := int(uport)
	var v4conn, v6conn *net.UDPConn
	var v4port, v6port int
	var err error

	v4conn, v4port, err = b.listenNet("udp4", port, groEnabled)
	if err != nil && !errors.Is(err, syscall.EAFNOSUPPORT) {
		return nil, 0, err
	}
	if v4conn != nil {
		port = v4port
	}

	v6conn, v6port, err = b.listenNet("udp6", port, groEnabled)
	if uport == 0 && errors.Is(err, syscall.EADDRINUSE) && tries < 100 {
		if v4conn != nil {
			v4conn.Close()
		}
		tries++
		goto again
	}
	if err != nil && !errors.Is(err, syscall.EAFNOSUPPORT) {
		if v4conn != nil {
			v4conn.Close()
		}
		return nil, 0, err
	}
	if v6conn != nil {
		port = v6port
	}

	var fns []conn.ReceiveFunc
	if v4conn != nil {
		b.ipv4TxOffload, b.ipv4RxOffload = probeUDPOffload(v4conn)
		if !gsoEnabled {
			b.ipv4TxOffload = false
		}
		b.ipv4PC = ipv4.NewPacketConn(v4conn)
		b.ipv4 = v4conn
		pc, rx := b.ipv4PC, b.ipv4RxOffload
		fns = append(fns, func(bufs [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
			return b.receiveIPWithOverflow(pc, rx, &b.rxOverflow4, bufs, sizes, eps)
		})
	}
	if v6conn != nil {
		b.ipv6TxOffload, b.ipv6RxOffload = probeUDPOffload(v6conn)
		if !gsoEnabled {
			b.ipv6TxOffload = false
		}
		b.ipv6PC = ipv6.NewPacketConn(v6conn)
		b.ipv6 = v6conn
		pc, rx := b.ipv6PC, b.ipv6RxOffload
		fns = append(fns, func(bufs [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
			return b.receiveIPWithOverflow(pc, rx, &b.rxOverflow6, bufs, sizes, eps)
		})
	}
	if len(fns) == 0 {
		return nil, 0, syscall.EAFNOSUPPORT
	}
	b.connected4 = netip.AddrPort{}
	b.connected6 = netip.AddrPort{}
	b.connectDisabled = false
	b.connectDisabled6 = false
	b.rxOverflow4.reset()
	b.rxOverflow6.reset()
	b.publishStateLocked()
	b.startRouteListener()
	return fns, uint16(port), nil
}

func (b *linuxBind) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.stopRouteListener()
	var err1, err2 error
	if b.ipv4 != nil {
		err1 = b.ipv4.Close()
		b.ipv4 = nil
		b.ipv4PC = nil
	}
	if b.ipv6 != nil {
		err2 = b.ipv6.Close()
		b.ipv6 = nil
		b.ipv6PC = nil
	}
	b.blackhole4 = false
	b.blackhole6 = false
	b.ipv4TxOffload = false
	b.ipv4RxOffload = false
	b.ipv6TxOffload = false
	b.ipv6RxOffload = false
	b.connected4 = netip.AddrPort{}
	b.connected6 = netip.AddrPort{}
	b.connectDisabled = false
	b.connectDisabled6 = false
	b.rxOverflow4.reset()
	b.rxOverflow6.reset()
	b.publishStateLocked()
	if err1 != nil {
		return err1
	}
	return err2
}

func (b *linuxBind) SetMark(mark uint32) error {
	b.mu.Lock()
	v4, v6 := b.ipv4, b.ipv6
	b.mu.Unlock()
	for _, c := range []*net.UDPConn{v4, v6} {
		if c == nil {
			continue
		}
		sc, err := c.SyscallConn()
		if err != nil {
			return err
		}
		var operr error
		if err := sc.Control(func(fd uintptr) {
			operr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, int(mark))
		}); err != nil {
			return err
		}
		if operr != nil {
			return operr
		}
	}
	return nil
}

func (b *linuxBind) BatchSize() int { return conn.IdealBatchSize }

type batchReader interface {
	ReadBatch([]ipv6.Message, int) (int, error)
}

type batchWriter interface {
	WriteBatch([]ipv6.Message, int) (int, error)
}

func (b *linuxBind) getSendMessages() *[]ipv6.Message {
	msgs, ok := b.msgsPool.Get().(*[]ipv6.Message)
	if !ok {
		fresh := make([]ipv6.Message, conn.IdealBatchSize)
		for i := range fresh {
			fresh[i].Buffers = make(net.Buffers, 0, udpSegmentMaxDatagrams)
			fresh[i].OOB = make([]byte, 0, stickyControlSize+gsoControlSize+overflowControlSize)
		}
		return &fresh
	}
	return msgs
}

func (b *linuxBind) putSendMessagesUsed(msgs *[]ipv6.Message, used int) {
	if used > len(*msgs) {
		used = len(*msgs)
	}
	for i := 0; i < used; i++ {
		m := &(*msgs)[i]
		clear(m.Buffers)
		bufs := m.Buffers[:0]
		oob := m.OOB[:0]
		*m = ipv6.Message{Buffers: bufs, OOB: oob}
	}
	b.msgsPool.Put(msgs)
}

func (b *linuxBind) putRxMessages(msgs *[]ipv6.Message) {
	for i := range *msgs {
		m := &(*msgs)[i]
		bufs := m.Buffers
		bufs[0] = nil
		oob := m.OOB[:0]
		*m = ipv6.Message{Buffers: bufs, OOB: oob}
	}
	b.rxMsgsPool.Put(msgs)
}

func (b *linuxBind) receiveIPWithOverflow(br batchReader, rxOffload bool, overflow *rxOverflowTracker, bufs [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
	statBindRxBatches.Add(1)
	msgs, ok := b.rxMsgsPool.Get().(*[]ipv6.Message)
	if !ok {
		return 0, errors.New("woobeat: rx msgs pool item is not *[]ipv6.Message")
	}
	for i := range bufs {
		(*msgs)[i].Buffers[0] = bufs[i]
		(*msgs)[i].OOB = (*msgs)[i].OOB[:cap((*msgs)[i].OOB)]
	}
	defer b.putRxMessages(msgs)

	var numMsgs int
	var err error
	if rxOffload {
		readAt := len(*msgs) - (conn.IdealBatchSize / udpSegmentMaxDatagrams)
		var raw int
		raw, err = br.ReadBatch((*msgs)[readAt:], 0)
		if err != nil {
			return 0, err
		}
		observeRXQOverflows((*msgs)[readAt:readAt+raw], overflow)
		numMsgs, err = splitCoalescedMessages(*msgs, readAt)
		if err != nil {
			return 0, err
		}
	} else {
		numMsgs, err = br.ReadBatch((*msgs)[:len(bufs)], 0)
		if err != nil {
			return 0, err
		}
		observeRXQOverflows((*msgs)[:numMsgs], overflow)
	}
	if numMsgs > 0 {
		statBindRxPackets.Add(uint64(numMsgs))
	}
	var arena []linuxEndpoint
	if numMsgs > 0 {
		arena = make([]linuxEndpoint, numMsgs)
	}
	next := 0
	for i := 0; i < numMsgs; i++ {
		msg := &(*msgs)[i]
		sizes[i] = msg.N
		if sizes[i] == 0 {
			continue
		}
		addrPort, addrOK := leaseUDPAddrPort(msg.Addr)
		if !addrOK {
			return 0, errors.New("woobeat: received packet has no UDP address")
		}
		ep := &arena[next]
		next++
		ep.AddrPort = addrPort
		getSrcFromControl(msg.OOB[:msg.NN], ep)
		eps[i] = ep
	}
	return numMsgs, nil
}

func observeRXQOverflows(msgs []ipv6.Message, overflow *rxOverflowTracker) {
	if overflow == nil {
		return
	}
	for i := range msgs {
		m := &msgs[i]
		if m.NN == 0 {
			continue
		}
		if raw, ok, err := getRXQOverflow(m.OOB[:m.NN]); err == nil && ok {
			overflow.observe(raw)
		}
	}
}

func (b *linuxBind) RXQueueOverflows() uint64 {
	return b.rxOverflow4.total.Load() + b.rxOverflow6.total.Load()
}

func connectUDPConn(sc syscall.RawConn, sa unix.Sockaddr) error {
	var cerr error
	if err := sc.Control(func(fd uintptr) {
		cerr = unix.Connect(int(fd), sa)
	}); err != nil {
		return err
	}
	return cerr
}

func disconnectUDPConn(sc syscall.RawConn) {
	if err := sc.Control(func(fd uintptr) {
		var sa unix.RawSockaddrAny
		sa.Addr.Family = unix.AF_UNSPEC
		_, _, errno := unix.Syscall(unix.SYS_CONNECT, fd, uintptr(unsafe.Pointer(&sa)), unsafe.Sizeof(sa.Addr))
		if errno != 0 {
			log.Printf("wg: disconnect UDP conn: %v", errno)
		}
	}); err != nil {
		log.Printf("wg: disconnect UDP conn control: %v", err)
	}
}

func (b *linuxBind) ensureConnected4(target netip.AddrPort) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.ipv4 == nil || b.connectDisabled {
		return false
	}
	if b.connected4 == target {
		return true
	}
	sc, err := b.ipv4.SyscallConn()
	if err != nil {
		b.connectDisabled = true
		b.publishStateLocked()
		return false
	}
	if !b.connected4.IsValid() {
		as4 := target.Addr().As4()
		if connectUDPConn(sc, &unix.SockaddrInet4{Addr: as4, Port: int(target.Port())}) == nil {
			b.connected4 = target
			b.publishStateLocked()
			return true
		}
		b.connectDisabled = true
		b.publishStateLocked()
		return false
	}
	disconnectUDPConn(sc)
	b.connected4 = netip.AddrPort{}
	b.connectDisabled = true
	b.publishStateLocked()
	return false
}

func (b *linuxBind) ensureConnected6(target netip.AddrPort) bool {
	if !target.IsValid() {
		return false
	}
	addr := target.Addr()
	if !addr.Is6() || addr.Is4In6() {
		return false
	}
	scopeID, ok := netipZoneScopeID(addr.Zone())
	if !ok {
		return false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.ipv6 == nil || b.connectDisabled6 {
		return false
	}
	if b.connected6 == target {
		return true
	}
	sc, err := b.ipv6.SyscallConn()
	if err != nil {
		b.connectDisabled6 = true
		b.publishStateLocked()
		return false
	}
	if !b.connected6.IsValid() {
		as16 := addr.As16()
		if connectUDPConn(sc, &unix.SockaddrInet6{Port: int(target.Port()), ZoneId: scopeID, Addr: as16}) == nil {
			b.connected6 = target
			b.publishStateLocked()
			return true
		}
		b.connectDisabled6 = true
		b.publishStateLocked()
		return false
	}
	disconnectUDPConn(sc)
	b.connected6 = netip.AddrPort{}
	b.connectDisabled6 = true
	b.publishStateLocked()
	return false
}

func netipZoneScopeID(zone string) (uint32, bool) {
	if zone == "" {
		return 0, true
	}
	if idx, err := strconv.ParseUint(zone, 10, 32); err == nil {
		return uint32(idx), true
	}
	ifi, err := net.InterfaceByName(zone)
	if err != nil || ifi == nil || ifi.Index <= 0 {
		return 0, false
	}
	return uint32(ifi.Index), true
}

func (b *linuxBind) Send(bufs [][]byte, endpoint conn.Endpoint) error {
	statBindTxCalls.Add(1)
	ep, ok := endpoint.(*linuxEndpoint)
	if !ok {
		return conn.ErrWrongEndpointType
	}
	st := b.state.Load()
	blackhole := st.blackhole4
	uc := st.ipv4
	offload := st.ipv4TxOffload
	var bw batchWriter = st.ipv4PC
	is6 := false
	if ep.DstIP().Is6() {
		blackhole = st.blackhole6
		uc = st.ipv6
		bw = st.ipv6PC
		offload = st.ipv6TxOffload
		is6 = true
	}
	if blackhole {
		return nil
	}
	if uc == nil {
		return syscall.EAFNOSUPPORT
	}

	msgs := b.getSendMessages()
	usedMsgs := len(bufs)

	var dstAddr net.Addr
	useConnected := false
	if b.allowConnect {
		if is6 {
			if !st.connectDisabled6 && !ep.AddrPort.Addr().Is4In6() {
				if st.connected6 == ep.AddrPort {
					useConnected = true
				} else {
					useConnected = b.ensureConnected6(ep.AddrPort)
				}
			}
		} else if !st.connectDisabled {
			if st.connected4 == ep.AddrPort {
				useConnected = true
			} else {
				useConnected = b.ensureConnected4(ep.AddrPort)
			}
		}
	}
	if !useConnected {
		ua, ok := b.udpAddrPool.Get().(*net.UDPAddr)
		if !ok {
			ua = &net.UDPAddr{IP: make([]byte, 16)}
		}
		defer b.udpAddrPool.Put(ua)
		if is6 {
			as16 := ep.DstIP().As16()
			copy(ua.IP, as16[:])
			ua.IP = ua.IP[:16]
			ua.Zone = ep.DstIP().Zone()
		} else {
			as4 := ep.DstIP().As4()
			copy(ua.IP, as4[:])
			ua.IP = ua.IP[:4]
		}
		ua.Port = int(ep.Port())
		dstAddr = ua
	}

	var retried bool
	var err error
retry:
	if offload {
		n := coalesceMessagesIovec(dstAddr, ep, bufs, *msgs)
		err = writeBatchAll(bw, (*msgs)[:n])
		if err == nil && n < len(bufs) {
			statBindTxGSO.Add(1)
		}
		if err != nil && offload && errShouldDisableUDPGSO(err) {
			offload = false
			b.mu.Lock()
			if is6 {
				b.ipv6TxOffload = false
			} else {
				b.ipv4TxOffload = false
			}
			b.publishStateLocked()
			b.mu.Unlock()
			retried = true
			goto retry
		}
	} else {
		for i := range bufs {
			(*msgs)[i].Addr = dstAddr
			(*msgs)[i].Buffers = append((*msgs)[i].Buffers[:0], bufs[i])
			setSrcControl(&(*msgs)[i].OOB, ep)
		}
		err = writeBatchAll(bw, (*msgs)[:len(bufs)])
	}
	b.putSendMessagesUsed(msgs, usedMsgs)
	if retried {
		return conn.ErrUDPGSODisabled{}
	}
	if err == nil {
		statBindTxPackets.Add(uint64(len(bufs)))
	}
	return err
}

func writeBatchAll(pc batchWriter, msgs []ipv6.Message) error {
	for start := 0; start < len(msgs); {
		n, err := pc.WriteBatch(msgs[start:], 0)
		if err != nil {
			return err
		}
		if n == 0 || start+n >= len(msgs) {
			break
		}
		start += n
	}
	return nil
}

func coalesceMessagesIovec(addr net.Addr, ep *linuxEndpoint, bufs [][]byte, msgs []ipv6.Message) int {
	return coalesceMessagesIovecEx(addr, ep, bufs, msgs, gsoEqualTailWorkaround)
}

func coalesceMessagesIovecEx(addr net.Addr, ep *linuxEndpoint, bufs [][]byte, msgs []ipv6.Message, avoidEqualTail bool) int {
	var (
		base      = -1
		gsoSize   int
		baseLen   int
		dgramCnt  int
		endBatch  bool
		shortTail bool
	)
	maxPayloadLen := maxIPv4PayloadLen
	if ep.DstIP().Is6() {
		maxPayloadLen = maxIPv6PayloadLen
	}
	maxDatagrams := udpSegmentMaxDatagrams
	if avoidEqualTail {
		maxPayloadLen -= gsoTailSentinelSize
		maxDatagrams--
	}
	for i, buf := range bufs {
		msgLen := len(buf)
		if i > 0 &&
			msgLen+baseLen <= maxPayloadLen &&
			msgLen <= gsoSize &&
			dgramCnt < maxDatagrams &&
			!endBatch &&
			(msgLen > 0 || !avoidEqualTail) &&
			(!avoidEqualTail || gsoSize > gsoTailSentinelSize || msgLen < gsoSize) {
			msgs[base].Buffers = append(msgs[base].Buffers, buf)
			baseLen += msgLen
			dgramCnt++
			if msgLen < gsoSize {
				endBatch = true
				shortTail = true
			}
			continue
		}
		if base >= 0 {
			finishGSOBatch(&msgs[base], gsoSize, dgramCnt, shortTail, avoidEqualTail)
		}
		endBatch = false
		shortTail = false
		base++
		gsoSize = msgLen
		baseLen = msgLen
		setSrcControl(&msgs[base].OOB, ep)
		msgs[base].Buffers = append(msgs[base].Buffers[:0], buf)
		msgs[base].Addr = addr
		dgramCnt = 1
	}
	if base >= 0 {
		finishGSOBatch(&msgs[base], gsoSize, dgramCnt, shortTail, avoidEqualTail)
	}
	return base + 1
}

func finishGSOBatch(msg *ipv6.Message, gsoSize, dgramCnt int, shortTail, avoidEqualTail bool) {
	if dgramCnt <= 1 {
		return
	}
	if avoidEqualTail && !shortTail {
		msg.Buffers = append(msg.Buffers, gsoTailSentinel)
	}
	setGSOSize(&msg.OOB, uint16(gsoSize))
}

func splitCoalescedMessages(msgs []ipv6.Message, firstMsgAt int) (n int, err error) {
	var groSegments uint64
	for i := firstMsgAt; i < len(msgs); i++ {
		msg := &msgs[i]
		if msg.N == 0 {
			addBindRxGROSplits(groSegments)
			return n, err
		}
		var (
			gsoSize    int
			start      int
			end        = msg.N
			numToSplit = 1
		)
		gsoSize, err = getGSOSize(msg.OOB[:msg.NN])
		if err != nil {
			addBindRxGROSplits(groSegments)
			return n, err
		}
		if gsoSize > 0 {
			numToSplit = (msg.N + gsoSize - 1) / gsoSize
			groSegments += uint64(numToSplit)
			end = gsoSize
		}
		for j := 0; j < numToSplit; j++ {
			if n > i {
				addBindRxGROSplits(groSegments)
				return n, errors.New("splitting coalesced packet resulted in overflow")
			}
			copied := copy(msgs[n].Buffers[0], msg.Buffers[0][start:end])
			msgs[n].N = copied
			msgs[n].Addr = msg.Addr
			start = end
			end += gsoSize
			if end > msg.N {
				end = msg.N
			}
			n++
		}
		if i != n-1 {
			msg.N = 0
		}
	}
	addBindRxGROSplits(groSegments)
	return n, nil
}

func addBindRxGROSplits(segments uint64) {
	if segments > 0 {
		statBindRxGROSplits.Add(segments)
	}
}

func getGSOSize(control []byte) (int, error) {
	var (
		hdr  unix.Cmsghdr
		data []byte
		rem  = control
		err  error
	)
	for len(rem) > unix.SizeofCmsghdr {
		hdr, data, rem, err = unix.ParseOneSocketControlMessage(rem)
		if err != nil {
			return 0, fmt.Errorf("error parsing socket control message: %w", err)
		}
		if hdr.Level == unix.SOL_UDP && hdr.Type == unix.UDP_GRO && len(data) >= sizeOfGSOData {
			var gso uint16
			copy(unsafe.Slice((*byte)(unsafe.Pointer(&gso)), sizeOfGSOData), data[:sizeOfGSOData])
			return int(gso), nil
		}
	}
	return 0, nil
}

func setGSOSize(control *[]byte, gsoSize uint16) {
	existingLen := len(*control)
	avail := cap(*control) - existingLen
	space := unix.CmsgSpace(sizeOfGSOData)
	if avail < space {
		return
	}
	*control = (*control)[:cap(*control)]
	gsoControl := (*control)[existingLen:]
	hdr := (*unix.Cmsghdr)(unsafe.Pointer(&gsoControl[0]))
	hdr.Level = unix.SOL_UDP
	hdr.Type = unix.UDP_SEGMENT
	hdr.SetLen(unix.CmsgLen(sizeOfGSOData))
	copy(gsoControl[unix.CmsgLen(0):], unsafe.Slice((*byte)(unsafe.Pointer(&gsoSize)), sizeOfGSOData))
	*control = (*control)[:existingLen+space]
}

func getRXQOverflow(control []byte) (uint32, bool, error) {
	var (
		hdr  unix.Cmsghdr
		data []byte
		rem  = control
		err  error
	)
	for len(rem) > unix.SizeofCmsghdr {
		hdr, data, rem, err = unix.ParseOneSocketControlMessage(rem)
		if err != nil {
			return 0, false, fmt.Errorf("error parsing socket control message: %w", err)
		}
		if hdr.Level == unix.SOL_SOCKET && hdr.Type == unix.SO_RXQ_OVFL && len(data) >= 4 {
			return binary.NativeEndian.Uint32(data[:4]), true, nil
		}
	}
	return 0, false, nil
}

func getSrcFromControl(control []byte, ep *linuxEndpoint) {
	ep.clearSrcLocked()
	var (
		hdr  unix.Cmsghdr
		data []byte
		rem  = control
		err  error
	)
	for len(rem) > unix.SizeofCmsghdr {
		hdr, data, rem, err = unix.ParseOneSocketControlMessage(rem)
		if err != nil {
			return
		}
		if hdr.Level == unix.IPPROTO_IP && hdr.Type == unix.IP_PKTINFO {
			sz := unix.CmsgSpace(unix.SizeofInet4Pktinfo)
			if cap(ep.src) < sz {
				ep.src = ep.srcBuf[:0]
			}
			ep.src = ep.src[:sz]
			hdrBuf := unsafe.Slice((*byte)(unsafe.Pointer(&hdr)), unix.SizeofCmsghdr)
			copy(ep.src, hdrBuf)
			copy(ep.src[unix.CmsgLen(0):], data)
			return
		}
		if hdr.Level == unix.IPPROTO_IPV6 && hdr.Type == unix.IPV6_PKTINFO {
			sz := unix.CmsgSpace(unix.SizeofInet6Pktinfo)
			if cap(ep.src) < sz {
				ep.src = ep.srcBuf[:0]
			}
			ep.src = ep.src[:sz]
			hdrBuf := unsafe.Slice((*byte)(unsafe.Pointer(&hdr)), unix.SizeofCmsghdr)
			copy(ep.src, hdrBuf)
			copy(ep.src[unix.CmsgLen(0):], data)
			return
		}
	}
}

func setSrcControl(control *[]byte, ep *linuxEndpoint) {
	ep.srcMu.RLock()
	defer ep.srcMu.RUnlock()
	if cap(*control) < len(ep.src) {
		return
	}
	*control = (*control)[:len(ep.src)]
	copy(*control, ep.src)
}

func errShouldDisableUDPGSO(err error) bool {
	var serr *os.SyscallError
	if errors.As(err, &serr) {
		return errors.Is(serr.Err, unix.EIO)
	}
	return false
}

func linuxKernelVersion() (major, minor int) {
	major, minor, _ = linuxKernelVersionFull()
	return major, minor
}

func linuxKernelVersionFull() (major, minor, patch int) {
	var uname unix.Utsname
	if err := unix.Uname(&uname); err != nil {
		return 0, 0, 0
	}
	return parseLinuxKernelVersion(string(uname.Release[:]))
}

func parseLinuxKernelVersion(release string) (major, minor, patch int) {
	var values [3]int
	idx := 0
	value := 0
	have := false
	for i := 0; i < len(release) && idx < len(values); i++ {
		c := release[i]
		if '0' <= c && c <= '9' {
			value = value*10 + int(c-'0')
			have = true
			continue
		}
		if have {
			values[idx] = value
			idx++
			value = 0
			have = false
		}
		if c != '.' {
			break
		}
	}
	if have && idx < len(values) {
		values[idx] = value
	}
	return values[0], values[1], values[2]
}

func gsoEqualTailNeeded(major, minor, patch int) bool {
	if major != 7 {
		return false
	}
	return minor == 0 || (minor == 1 && patch <= 4)
}

var gsoEqualTailWorkaround = gsoEqualTailNeeded(linuxKernelVersionFull())

func parseUDPOffloadEnv(value string) bool {
	return value != "0"
}

func udpOffloadEnabled(name string) bool {
	v, ok := os.LookupEnv(name)
	if !ok {
		return true
	}
	return parseUDPOffloadEnv(v)
}

const netlinkRouteGroups = uint32(unix.RTMGRP_LINK | unix.RTMGRP_IPV4_ROUTE | unix.RTMGRP_IPV6_ROUTE | unix.RTMGRP_IPV4_IFADDR | unix.RTMGRP_IPV6_IFADDR)

type netlinkRouteListener struct {
	fd        int
	stopR     int
	stopW     int
	done      chan struct{}
	closeOnce sync.Once
	clear     func(srcClearScope)
}

func newNetlinkRouteListener(clear func(srcClearScope)) (*netlinkRouteListener, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_ROUTE)
	if err != nil {
		return nil, err
	}
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK, Groups: netlinkRouteGroups}); err != nil {
		unix.Close(fd)
		return nil, err
	}
	var pipe [2]int
	if err := unix.Pipe2(pipe[:], unix.O_CLOEXEC|unix.O_NONBLOCK); err != nil {
		unix.Close(fd)
		return nil, err
	}
	rl := &netlinkRouteListener{
		fd:    fd,
		stopR: pipe[0],
		stopW: pipe[1],
		done:  make(chan struct{}),
		clear: clear,
	}
	go rl.run()
	return rl, nil
}

func (rl *netlinkRouteListener) run() {
	defer close(rl.done)
	buf := make([]byte, 1<<16)
	pfds := []unix.PollFd{
		{Fd: int32(rl.fd), Events: unix.POLLIN},
		{Fd: int32(rl.stopR), Events: unix.POLLIN},
	}
	for {
		pfds[0].Revents = 0
		pfds[1].Revents = 0
		if _, err := unix.Poll(pfds, -1); err != nil {
			if err == unix.EINTR {
				continue
			}
			return
		}
		if pfds[1].Revents != 0 {
			return
		}
		if pfds[0].Revents&(unix.POLLIN|unix.POLLERR) == 0 {
			continue
		}
		n, _, _, _, err := unix.Recvmsg(rl.fd, buf, nil, unix.MSG_DONTWAIT)
		if err != nil {
			if err == unix.EAGAIN || err == unix.EWOULDBLOCK || err == unix.EINTR {
				continue
			}
			return
		}
		if n > 0 && rl.clear != nil {
			scope := netlinkBufferSrcClearScope(buf[:n])
			if scope.requiresClear() {
				rl.clear(scope)
			}
		}
	}
}

func (rl *netlinkRouteListener) close() {
	if rl == nil {
		return
	}
	rl.closeOnce.Do(func() {
		if _, err := unix.Write(rl.stopW, []byte{0}); err != nil {
			log.Printf("wg: route listener stop write: %v", err)
		}
		<-rl.done
		unix.Close(rl.fd)
		unix.Close(rl.stopR)
		unix.Close(rl.stopW)
	})
}

func (b *linuxBind) startRouteListener() {
	rl, err := newNetlinkRouteListener(b.clearRegisteredEndpointSrcScope)
	if err != nil {
		log.Printf("wg: sticky route listener unavailable: %v", err)
		return
	}
	b.routeListen = rl
}

func (b *linuxBind) stopRouteListener() {
	if b.routeListen != nil {
		b.routeListen.close()
		b.routeListen = nil
	}
}

func (b *linuxBind) registerEndpoint(ep *linuxEndpoint) {
	if ep == nil {
		return
	}
	b.endpointMu.Lock()
	if b.endpoints == nil {
		b.endpoints = make(map[*linuxEndpoint]struct{})
	}
	b.endpoints[ep] = struct{}{}
	b.endpointMu.Unlock()
}

func (b *linuxBind) unregisterEndpoint(ep *linuxEndpoint) {
	if ep == nil {
		return
	}
	b.endpointMu.Lock()
	delete(b.endpoints, ep)
	b.endpointMu.Unlock()
}

func (b *linuxBind) unregisterEndpointByAddr(ap netip.AddrPort) {
	b.endpointMu.Lock()
	for ep := range b.endpoints {
		if ep.AddrPort == ap {
			delete(b.endpoints, ep)
		}
	}
	b.endpointMu.Unlock()
}

func (b *linuxBind) UnregisterEndpoint(ep conn.Endpoint) {
	if ep == nil {
		return
	}
	if lep, ok := ep.(*linuxEndpoint); ok {
		b.unregisterEndpoint(lep)
		return
	}
	ap, err := netip.ParseAddrPort(ep.DstToString())
	if err != nil {
		return
	}
	b.unregisterEndpointByAddr(ap)
}

type srcClearScope struct {
	all4       bool
	all6       bool
	v4Prefixes []netip.Prefix
	v6Prefixes []netip.Prefix
}

func (s *srcClearScope) clearAll() {
	s.all4 = true
	s.all6 = true
	s.v4Prefixes = nil
	s.v6Prefixes = nil
}

func (s *srcClearScope) clearV4() {
	s.all4 = true
	s.v4Prefixes = nil
}

func (s *srcClearScope) clearV6() {
	s.all6 = true
	s.v6Prefixes = nil
}

func (s *srcClearScope) merge(o srcClearScope) {
	if o.all4 {
		s.clearV4()
	} else if !s.all4 {
		s.v4Prefixes = append(s.v4Prefixes, o.v4Prefixes...)
	}
	if o.all6 {
		s.clearV6()
	} else if !s.all6 {
		s.v6Prefixes = append(s.v6Prefixes, o.v6Prefixes...)
	}
}

func (s srcClearScope) requiresClear() bool {
	return s.all4 || s.all6 || len(s.v4Prefixes) > 0 || len(s.v6Prefixes) > 0
}

func (s srcClearScope) matches(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	if addr.Is4() {
		if s.all4 {
			return true
		}
		for _, p := range s.v4Prefixes {
			if p.Contains(addr) {
				return true
			}
		}
		return false
	}
	if s.all6 {
		return true
	}
	for _, p := range s.v6Prefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

func (b *linuxBind) clearRegisteredEndpointSrc() {
	b.clearRegisteredEndpointSrcScope(srcClearScope{all4: true, all6: true})
}

func (b *linuxBind) clearRegisteredEndpointSrcScope(scope srcClearScope) {
	if !scope.requiresClear() {
		return
	}
	b.endpointMu.Lock()
	eps := make([]*linuxEndpoint, 0, len(b.endpoints))
	for ep := range b.endpoints {
		if scope.matches(ep.Addr()) {
			eps = append(eps, ep)
		}
	}
	b.endpointMu.Unlock()
	for _, ep := range eps {
		ep.ClearSrc()
	}
}

func netlinkBufferRequiresSrcClear(buf []byte) bool {
	return netlinkBufferSrcClearScope(buf).requiresClear()
}

func netlinkBufferSrcClearScope(buf []byte) srcClearScope {
	var scope srcClearScope
	for len(buf) >= unix.SizeofNlMsghdr {
		hdr := *(*unix.NlMsghdr)(unsafe.Pointer(&buf[0]))
		if uint(hdr.Len) < uint(unix.SizeofNlMsghdr) || uint(hdr.Len) > uint(len(buf)) {
			return scope
		}
		payload := buf[unix.SizeofNlMsghdr:hdr.Len]
		scope.merge(netlinkMessageSrcClearScope(hdr.Type, payload))
		next := (int(hdr.Len) + 3) &^ 3
		if next > len(buf) {
			return scope
		}
		buf = buf[next:]
	}
	return scope
}

func netlinkMessageSrcClearScope(typ uint16, payload []byte) srcClearScope {
	var scope srcClearScope
	switch typ {
	case unix.RTM_NEWROUTE, unix.RTM_DELROUTE:
		if len(payload) < unix.SizeofRtMsg {
			scope.clearAll()
			return scope
		}
		rt := *(*unix.RtMsg)(unsafe.Pointer(&payload[0]))
		attrs := payload[unix.SizeofRtMsg:]
		switch rt.Family {
		case unix.AF_INET:
			if rt.Dst_len == 0 || int(rt.Dst_len) > 32 {
				scope.clearV4()
				return scope
			}
			dst, ok := netlinkRouteDstAttr(attrs, rt.Family, int(rt.Dst_len))
			if !ok || !dst.Is4() {
				scope.clearV4()
				return scope
			}
			prefix := netip.PrefixFrom(dst, int(rt.Dst_len)).Masked()
			if !prefix.IsValid() {
				scope.clearV4()
				return scope
			}
			scope.v4Prefixes = append(scope.v4Prefixes, prefix)
		case unix.AF_INET6:
			if rt.Dst_len == 0 || int(rt.Dst_len) > 128 {
				scope.clearV6()
				return scope
			}
			dst, ok := netlinkRouteDstAttr(attrs, rt.Family, int(rt.Dst_len))
			if !ok || !dst.Is6() || dst.Is4In6() {
				scope.clearV6()
				return scope
			}
			prefix := netip.PrefixFrom(dst, int(rt.Dst_len)).Masked()
			if !prefix.IsValid() {
				scope.clearV6()
				return scope
			}
			scope.v6Prefixes = append(scope.v6Prefixes, prefix)
		default:
			scope.clearAll()
		}
	case unix.RTM_NEWADDR, unix.RTM_DELADDR:
		if len(payload) < unix.SizeofIfAddrmsg {
			scope.clearAll()
			return scope
		}
		ifa := *(*unix.IfAddrmsg)(unsafe.Pointer(&payload[0]))
		switch ifa.Family {
		case unix.AF_INET:
			scope.clearV4()
		case unix.AF_INET6:
			scope.clearV6()
		default:
			scope.clearAll()
		}
	case unix.RTM_NEWLINK, unix.RTM_DELLINK:
		if len(payload) < unix.SizeofIfInfomsg {
			scope.clearAll()
			return scope
		}
		scope.clearAll()
	}
	return scope
}

func netlinkRouteDstAttr(attrs []byte, family uint8, dstLen int) (netip.Addr, bool) {
	var dst []byte
	found := false
	for len(attrs) >= unix.SizeofRtAttr {
		attr := *(*unix.RtAttr)(unsafe.Pointer(&attrs[0]))
		if attr.Len < unix.SizeofRtAttr || int(attr.Len) > len(attrs) {
			return netip.Addr{}, false
		}
		data := attrs[unix.SizeofRtAttr:attr.Len]
		if attr.Type == unix.RTA_DST {
			dst = data
			found = true
			break
		}
		next := (int(attr.Len) + 3) &^ 3
		if next > len(attrs) {
			break
		}
		attrs = attrs[next:]
	}
	if !found {
		return netip.Addr{}, false
	}
	switch family {
	case unix.AF_INET:
		if dstLen > 32 || len(dst) < net.IPv4len {
			return netip.Addr{}, false
		}
		var raw [4]byte
		copy(raw[:], dst[:net.IPv4len])
		return netip.AddrFrom4(raw), true
	case unix.AF_INET6:
		if dstLen > 128 || len(dst) < net.IPv6len {
			return netip.Addr{}, false
		}
		var raw [16]byte
		copy(raw[:], dst[:net.IPv6len])
		return netip.AddrFrom16(raw), true
	}
	return netip.Addr{}, false
}

func netlinkMessageTypeRequiresSrcClear(typ uint16) bool {
	switch typ {
	case unix.RTM_NEWROUTE, unix.RTM_DELROUTE,
		unix.RTM_NEWLINK, unix.RTM_DELLINK,
		unix.RTM_NEWADDR, unix.RTM_DELADDR:
		return true
	}
	return false
}
