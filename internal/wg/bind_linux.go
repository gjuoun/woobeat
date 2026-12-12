//go:build linux

// Linux custom Bind derived from upstream golang.zx2c4.com/wireguard/conn
// (module golang.zx2c4.com/wireguard v0.0.0-20261024220952-b3bc704ef0ee,
// files bind_std.go, controlfns_linux.go, features_linux.go, gso_linux.go,
// sticky_linux.go, errors_linux.go, mark_unix.go; SPDX-License-Identifier: MIT,
// Copyright (C) 2017-2025 WireGuard LLC).
//
// Forked rather than wrapped because upstream conn.StdNetBind does not
// implement conn.PeekLookAtSocketFd on Linux (only Android builds provide it),
// leaving no supported path for a post-Open setsockopt wrapper to reach the
// underlying socket file descriptors.
//
// Measured improvements landed over upstream StdNetBind (interleaved A/B in
// experiments/perf-round2-2026-12-11.md):
//   - Zero-copy scatter-gather UDP_SEGMENT coalescing via net.Buffers iovecs
//     instead of copying payloads between message buffers.
//   - Connected UDPv4 TX fast path (sk_dst_cache, skipping per-message route
//     lookups in udp_sendmsg) when configured with a single static peer
//     endpoint; automatically disconnects via AF_UNSPEC if a different
//     destination ever appears.
//   - Lock-free atomic state snapshot on the Send hot path.

package wg

import (
	"context"
	"errors"
	"fmt"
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
)

var (
	stickyControlSize = unix.CmsgSpace(unix.SizeofInet6Pktinfo)
	gsoControlSize    = unix.CmsgSpace(sizeOfGSOData)
)

func newBind(conf *config.Config) conn.Bind {
	// Only enable the connected-socket sk_dst_cache fast path for the common
	// single-server client topology (exactly one peer with a configured static
	// endpoint). Multi-peer and roaming-peer configs stay unconnected so the
	// kernel accepts packets from any remote address.
	singleStaticPeer := conf != nil && len(conf.Peers) == 1 && !conf.Peers[0].Endpoint.IsZero()
	return newLinuxBind(singleStaticPeer)
}

type linuxBindState struct {
	ipv4            *net.UDPConn
	ipv6            *net.UDPConn
	ipv4PC          *ipv4.PacketConn
	ipv6PC          *ipv6.PacketConn
	ipv4TxOffload   bool
	ipv6TxOffload   bool
	blackhole4      bool
	blackhole6      bool
	connected4      netip.AddrPort
	connectDisabled bool
}

type linuxBind struct {
	allowConnect bool

	mu              sync.Mutex
	ipv4            *net.UDPConn
	ipv6            *net.UDPConn
	ipv4PC          *ipv4.PacketConn
	ipv6PC          *ipv6.PacketConn
	ipv4TxOffload   bool
	ipv4RxOffload   bool
	ipv6TxOffload   bool
	ipv6RxOffload   bool
	blackhole4      bool
	blackhole6      bool
	connected4      netip.AddrPort
	connectDisabled bool

	state atomic.Pointer[linuxBindState]

	udpAddrPool sync.Pool
	msgsPool    sync.Pool
	rxMsgsPool  sync.Pool
}

type linuxEndpoint struct {
	netip.AddrPort
	src []byte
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
					msgs[i].OOB = make([]byte, 0, stickyControlSize+gsoControlSize)
				}
				return &msgs
			},
		},
		rxMsgsPool: sync.Pool{
			New: func() any {
				msgs := make([]ipv6.Message, conn.IdealBatchSize)
				for i := range msgs {
					msgs[i].Buffers = make(net.Buffers, 1)
					msgs[i].OOB = make([]byte, 0, stickyControlSize+gsoControlSize)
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
		ipv4:            b.ipv4,
		ipv6:            b.ipv6,
		ipv4PC:          b.ipv4PC,
		ipv6PC:          b.ipv6PC,
		ipv4TxOffload:   b.ipv4TxOffload,
		ipv6TxOffload:   b.ipv6TxOffload,
		blackhole4:      b.blackhole4,
		blackhole6:      b.blackhole6,
		connected4:      b.connected4,
		connectDisabled: b.connectDisabled,
	})
}

func (*linuxBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	e, err := netip.ParseAddrPort(s)
	if err != nil {
		return nil, err
	}
	return &linuxEndpoint{AddrPort: e}, nil
}

func (e *linuxEndpoint) ClearSrc() {
	if e.src != nil {
		e.src = e.src[:0]
	}
}

func (e *linuxEndpoint) DstIP() netip.Addr   { return e.AddrPort.Addr() }
func (e *linuxEndpoint) DstToString() string { return e.AddrPort.String() }
func (e *linuxEndpoint) DstToBytes() []byte  { b, _ := e.AddrPort.MarshalBinary(); return b }

func (e *linuxEndpoint) SrcIP() netip.Addr {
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

func (b *linuxBind) listenConfig() *net.ListenConfig {
	return &net.ListenConfig{
		Control: func(network, address string, c syscall.RawConn) error {
			var ctlErr error
			if err := c.Control(func(fd uintptr) {
				ifd := int(fd)
				_ = unix.SetsockoptInt(ifd, unix.SOL_SOCKET, unix.SO_RCVBUF, socketBufferSize)
				_ = unix.SetsockoptInt(ifd, unix.SOL_SOCKET, unix.SO_SNDBUF, socketBufferSize)
				_ = unix.SetsockoptInt(ifd, unix.SOL_SOCKET, unix.SO_RCVBUFFORCE, socketBufferSize)
				_ = unix.SetsockoptInt(ifd, unix.SOL_SOCKET, unix.SO_SNDBUFFORCE, socketBufferSize)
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
				if ctlErr == nil {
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

func (b *linuxBind) listenNet(network string, port int) (*net.UDPConn, int, error) {
	pc, err := b.listenConfig().ListenPacket(context.Background(), network, ":"+strconv.Itoa(port))
	if err != nil {
		return nil, 0, err
	}
	laddr := pc.LocalAddr()
	uaddr, err := net.ResolveUDPAddr(laddr.Network(), laddr.String())
	if err != nil {
		pc.Close()
		return nil, 0, err
	}
	return pc.(*net.UDPConn), uaddr.Port, nil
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

	var tries int
again:
	port := int(uport)
	var v4conn, v6conn *net.UDPConn
	var err error

	v4conn, port, err = b.listenNet("udp4", port)
	if err != nil && !errors.Is(err, syscall.EAFNOSUPPORT) {
		return nil, 0, err
	}

	v6conn, port, err = b.listenNet("udp6", port)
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

	var fns []conn.ReceiveFunc
	if v4conn != nil {
		b.ipv4TxOffload, b.ipv4RxOffload = probeUDPOffload(v4conn)
		b.ipv4PC = ipv4.NewPacketConn(v4conn)
		b.ipv4 = v4conn
		pc, rx := b.ipv4PC, b.ipv4RxOffload
		fns = append(fns, func(bufs [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
			return b.receiveIP(pc, rx, bufs, sizes, eps)
		})
	}
	if v6conn != nil {
		b.ipv6TxOffload, b.ipv6RxOffload = probeUDPOffload(v6conn)
		b.ipv6PC = ipv6.NewPacketConn(v6conn)
		b.ipv6 = v6conn
		pc, rx := b.ipv6PC, b.ipv6RxOffload
		fns = append(fns, func(bufs [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
			return b.receiveIP(pc, rx, bufs, sizes, eps)
		})
	}
	if len(fns) == 0 {
		return nil, 0, syscall.EAFNOSUPPORT
	}
	b.connected4 = netip.AddrPort{}
	b.connectDisabled = false
	b.publishStateLocked()
	return fns, uint16(port), nil
}

func (b *linuxBind) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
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
	b.connectDisabled = false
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
	return b.msgsPool.Get().(*[]ipv6.Message)
}

func (b *linuxBind) putSendMessages(msgs *[]ipv6.Message) {
	for i := range *msgs {
		(*msgs)[i].OOB = (*msgs)[i].OOB[:0]
		bufs := (*msgs)[i].Buffers
		clear(bufs)
		(*msgs)[i] = ipv6.Message{Buffers: bufs[:0], OOB: (*msgs)[i].OOB}
	}
	b.msgsPool.Put(msgs)
}

func (b *linuxBind) receiveIP(br batchReader, rxOffload bool, bufs [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
	msgs := b.rxMsgsPool.Get().(*[]ipv6.Message)
	for i := range bufs {
		(*msgs)[i].Buffers[0] = bufs[i]
		(*msgs)[i].OOB = (*msgs)[i].OOB[:cap((*msgs)[i].OOB)]
	}
	defer func() {
		for i := range *msgs {
			(*msgs)[i].OOB = (*msgs)[i].OOB[:0]
			(*msgs)[i].Buffers[0] = nil
			(*msgs)[i] = ipv6.Message{Buffers: (*msgs)[i].Buffers, OOB: (*msgs)[i].OOB}
		}
		b.rxMsgsPool.Put(msgs)
	}()

	var numMsgs int
	var err error
	if rxOffload {
		readAt := len(*msgs) - (conn.IdealBatchSize / udpSegmentMaxDatagrams)
		numMsgs, err = br.ReadBatch((*msgs)[readAt:], 0)
		if err != nil {
			return 0, err
		}
		numMsgs, err = splitCoalescedMessages(*msgs, readAt)
		if err != nil {
			return 0, err
		}
	} else {
		numMsgs, err = br.ReadBatch((*msgs)[:len(bufs)], 0)
		if err != nil {
			return 0, err
		}
	}
	for i := 0; i < numMsgs; i++ {
		msg := &(*msgs)[i]
		sizes[i] = msg.N
		if sizes[i] == 0 {
			continue
		}
		addrPort := msg.Addr.(*net.UDPAddr).AddrPort()
		ep := &linuxEndpoint{AddrPort: addrPort}
		getSrcFromControl(msg.OOB[:msg.NN], ep)
		eps[i] = ep
	}
	return numMsgs, nil
}

// ensureConnected4 connects the IPv4 UDP socket to target on first send so the
// Linux kernel caches the route on sk_dst_cache. If a different destination is
// ever passed later, it disconnects the socket via AF_UNSPEC and permanently
// falls back to unconnected mode.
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
		var cerr error
		_ = sc.Control(func(fd uintptr) {
			cerr = unix.Connect(int(fd), &unix.SockaddrInet4{Addr: as4, Port: int(target.Port())})
		})
		if cerr == nil {
			b.connected4 = target
			b.publishStateLocked()
			return true
		}
		b.connectDisabled = true
		b.publishStateLocked()
		return false
	}
	// Destination changed: dissolve connection with AF_UNSPEC (connect(2)).
	_ = sc.Control(func(fd uintptr) {
		var sa unix.RawSockaddrAny
		sa.Addr.Family = unix.AF_UNSPEC
		_, _, _ = unix.Syscall(unix.SYS_CONNECT, fd, uintptr(unsafe.Pointer(&sa)), unsafe.Sizeof(sa.Addr))
	})
	b.connected4 = netip.AddrPort{}
	b.connectDisabled = true
	b.publishStateLocked()
	return false
}

func (b *linuxBind) Send(bufs [][]byte, endpoint conn.Endpoint) error {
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
	defer b.putSendMessages(msgs)

	var dstAddr net.Addr
	useConnected := false
	if b.allowConnect && !is6 && !st.connectDisabled {
		if st.connected4 == ep.AddrPort {
			useConnected = true
		} else {
			useConnected = b.ensureConnected4(ep.AddrPort)
		}
	}
	if !useConnected {
		ua := b.udpAddrPool.Get().(*net.UDPAddr)
		defer b.udpAddrPool.Put(ua)
		if is6 {
			as16 := ep.DstIP().As16()
			copy(ua.IP, as16[:])
			ua.IP = ua.IP[:16]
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
			for i := 0; i < n; i++ {
				(*msgs)[i].OOB = (*msgs)[i].OOB[:0]
				(*msgs)[i].Buffers = (*msgs)[i].Buffers[:0]
			}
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
	if retried {
		return conn.ErrUDPGSODisabled{}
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

// coalesceMessagesIovec groups equal-sized datagrams into UDP_SEGMENT messages
// using scatter-gather net.Buffers (iovecs) without copying payload bytes
// between message buffers.
func coalesceMessagesIovec(addr net.Addr, ep *linuxEndpoint, bufs [][]byte, msgs []ipv6.Message) int {
	var (
		base     = -1
		gsoSize  int
		baseLen  int
		dgramCnt int
		endBatch bool
	)
	maxPayloadLen := maxIPv4PayloadLen
	if ep.DstIP().Is6() {
		maxPayloadLen = maxIPv6PayloadLen
	}
	for i, buf := range bufs {
		msgLen := len(buf)
		if i > 0 &&
			msgLen+baseLen <= maxPayloadLen &&
			msgLen <= gsoSize &&
			dgramCnt < udpSegmentMaxDatagrams &&
			!endBatch {
			msgs[base].Buffers = append(msgs[base].Buffers, buf)
			baseLen += msgLen
			if i == len(bufs)-1 {
				setGSOSize(&msgs[base].OOB, uint16(gsoSize))
			}
			dgramCnt++
			if msgLen < gsoSize {
				endBatch = true
			}
			continue
		}
		if dgramCnt > 1 {
			setGSOSize(&msgs[base].OOB, uint16(gsoSize))
		}
		endBatch = false
		base++
		gsoSize = msgLen
		baseLen = msgLen
		setSrcControl(&msgs[base].OOB, ep)
		msgs[base].Buffers = append(msgs[base].Buffers[:0], buf)
		msgs[base].Addr = addr
		dgramCnt = 1
	}
	return base + 1
}

func splitCoalescedMessages(msgs []ipv6.Message, firstMsgAt int) (n int, err error) {
	for i := firstMsgAt; i < len(msgs); i++ {
		msg := &msgs[i]
		if msg.N == 0 {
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
			return n, err
		}
		if gsoSize > 0 {
			numToSplit = (msg.N + gsoSize - 1) / gsoSize
			end = gsoSize
		}
		for j := 0; j < numToSplit; j++ {
			if n > i {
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
	return n, nil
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

func getSrcFromControl(control []byte, ep *linuxEndpoint) {
	ep.ClearSrc()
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
				ep.src = make([]byte, 0, sz)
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
				ep.src = make([]byte, 0, sz)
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
	if cap(*control) < len(ep.src) {
		return
	}
	*control = (*control)[:0]
	*control = append(*control, ep.src...)
}

func errShouldDisableUDPGSO(err error) bool {
	var serr *os.SyscallError
	if errors.As(err, &serr) {
		return serr.Err == unix.EIO
	}
	return false
}

func linuxKernelVersion() (major, minor int) {
	var uname unix.Utsname
	if err := unix.Uname(&uname); err != nil {
		return 0, 0
	}
	var values [2]int
	var value, vi int
	for _, c := range uname.Release {
		if '0' <= c && c <= '9' {
			value = (value * 10) + int(c-'0')
		} else {
			values[vi] = value
			vi++
			if vi >= len(values) {
				break
			}
			value = 0
		}
	}
	return values[0], values[1]
}
