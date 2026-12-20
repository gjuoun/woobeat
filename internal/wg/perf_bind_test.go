//go:build unix

package wg

// Test-only fork Bind for the Step 4 socket-buffer A/B (plan Step 2 verdict:
// darwin StdNetBind does not implement PeekLookAtSocketFd, so there is no
// supported wrapper-setsockopt road; this file forks the Open path instead).
//
// This Bind deliberately mirrors ONLY the upstream non-Linux path: one
// packet per ReceiveFunc call, BatchSize()==1, no GSO/GRO, no PKTINFO sticky
// source. It exists to vary SO_RCVBUF/SO_SNDBUF and nothing else, and is
// used only when WOOBEAT_PERF_BUFSIZE is set in the perf harness. It must
// never be wired into production New()/device.go (Step 8 gate).

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"syscall"

	"golang.zx2c4.com/wireguard/conn"
)

type perfBufBind struct {
	mu        sync.Mutex
	size      int
	ipv4      *net.UDPConn
	ipv6      *net.UDPConn
	effective int // SO_RCVBUF getsockopt readback after Open (-1 = unknown)
}

type perfEndpoint struct {
	netip.AddrPort
}

func (e *perfEndpoint) ClearSrc()           {}
func (e *perfEndpoint) SrcToString() string { return "" }
func (e *perfEndpoint) DstToString() string { return e.String() }
func (e *perfEndpoint) DstToBytes() []byte {
	b, err := e.MarshalBinary()
	if err != nil {
		return nil
	}
	return b
}
func (e *perfEndpoint) DstIP() netip.Addr { return e.Addr() }
func (e *perfEndpoint) SrcIP() netip.Addr { return e.Addr() }

func newPerfBufBind(size int) *perfBufBind { return &perfBufBind{size: size, effective: -1} }

func (b *perfBufBind) listen(network string, port int) (*net.UDPConn, int, error) {
	lc := &net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error {
		return c.Control(func(fd uintptr) {
			_ = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_RCVBUF, b.size)
			_ = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_SNDBUF, b.size)
		})
	}}
	pc, err := lc.ListenPacket(context.Background(), network, ":"+strconv.Itoa(port))
	if err != nil {
		return nil, 0, err
	}
	uc, ok := pc.(*net.UDPConn)
	if !ok {
		return nil, 0, fmt.Errorf("packet conn is %T, want *net.UDPConn", pc)
	}
	ua, err := net.ResolveUDPAddr(network, uc.LocalAddr().String())
	if err != nil {
		uc.Close()
		return nil, 0, err
	}
	return uc, ua.Port, nil
}

func (b *perfBufBind) readback(c *net.UDPConn) int {
	if c == nil {
		return -1
	}
	sc, err := c.SyscallConn()
	if err != nil {
		return -1
	}
	v := -1
	if err := sc.Control(func(fd uintptr) {
		opt, optErr := syscall.GetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_RCVBUF)
		if optErr != nil {
			return
		}
		v = opt
	}); err != nil {
		return -1
	}
	return v
}

func (b *perfBufBind) Open(uport uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.ipv4 != nil || b.ipv6 != nil {
		return nil, 0, conn.ErrBindAlreadyOpen
	}
	port := int(uport)
	v4, p4, err := b.listen("udp4", port)
	if err != nil {
		return nil, 0, fmt.Errorf("perf bind udp4: %w", err)
	}
	port = p4
	v6, _, err := b.listen("udp6", port)
	if err != nil {
		v6 = nil // udp6 unavailable: continue v4-only like upstream EAFNOSUPPORT path
	}
	b.ipv4, b.ipv6 = v4, v6
	b.effective = b.readback(v4)
	var fns []conn.ReceiveFunc
	mk := func(c *net.UDPConn) conn.ReceiveFunc {
		return func(bufs [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
			n, addr, err := c.ReadFromUDP(bufs[0])
			if err != nil {
				return 0, err
			}
			sizes[0] = n
			eps[0] = &perfEndpoint{AddrPort: addr.AddrPort()}
			return 1, nil
		}
	}
	fns = append(fns, mk(v4))
	if v6 != nil {
		fns = append(fns, mk(v6))
	}
	return fns, uint16(port), nil
}

func (b *perfBufBind) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	var err error
	if b.ipv4 != nil {
		err = b.ipv4.Close()
		b.ipv4 = nil
	}
	if b.ipv6 != nil {
		if e := b.ipv6.Close(); err == nil {
			err = e
		}
		b.ipv6 = nil
	}
	return err
}

func (b *perfBufBind) SetMark(mark uint32) error { return nil }

func (b *perfBufBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	pe, ok := ep.(*perfEndpoint)
	if !ok {
		return conn.ErrWrongEndpointType
	}
	b.mu.Lock()
	c := b.ipv6
	if pe.Addr().Is4() {
		c = b.ipv4
	}
	b.mu.Unlock()
	if c == nil {
		return fmt.Errorf("perf bind: no socket for endpoint %s", pe.String())
	}
	ua := &net.UDPAddr{IP: pe.Addr().AsSlice(), Port: int(pe.Port())}
	for _, buf := range bufs {
		if len(buf) == 0 {
			continue
		}
		if _, err := c.WriteToUDP(buf, ua); err != nil {
			return err
		}
	}
	return nil
}

func (b *perfBufBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	ap, err := netip.ParseAddrPort(s)
	if err != nil {
		return nil, err
	}
	return &perfEndpoint{AddrPort: ap}, nil
}

// BatchSize mirrors the darwin upstream value (1). This fork intentionally
// does not replicate the Linux GRO/GSO batch path; Step 4 numbers are
// darwin-loopback numbers.
func (b *perfBufBind) BatchSize() int { return 1 }

// EffectiveRCVBUF is the getsockopt SO_RCVBUF readback after Open, i.e. the
// kernel-effective buffer (post-clamp), which is what reports must name.
func (b *perfBufBind) EffectiveRCVBUF() int { return b.effective }

var _ conn.Bind = (*perfBufBind)(nil)
