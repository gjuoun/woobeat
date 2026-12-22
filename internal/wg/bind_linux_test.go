//go:build linux

package wg

import (
	"bytes"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/net/ipv6"
	"golang.zx2c4.com/wireguard/conn"
)

func TestCoalesceMessagesIovec(t *testing.T) {
	addr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 51820}
	ep := &linuxEndpoint{AddrPort: netip.MustParseAddrPort("127.0.0.1:51820")}

	mkBuf := func(n int, fill byte) []byte {
		b := make([]byte, n)
		for i := range b {
			b[i] = fill
		}
		return b
	}

	in := [][]byte{
		mkBuf(100, 'a'),
		mkBuf(100, 'b'),
		mkBuf(100, 'c'),
		mkBuf(40, 'd'),
		mkBuf(100, 'e'),
	}

	msgs := make([]ipv6.Message, conn.IdealBatchSize)
	for i := range msgs {
		msgs[i].Buffers = make(net.Buffers, 0, udpSegmentMaxDatagrams)
		msgs[i].OOB = make([]byte, 0, stickyControlSize+gsoControlSize)
	}
	n := coalesceMessagesIovec(addr, ep, in, msgs)
	if n != 2 {
		t.Fatalf("coalesced into %d msgs, want 2", n)
	}
	if len(msgs[0].Buffers) != 4 {
		t.Fatalf("msg[0] has %d iovecs, want 4", len(msgs[0].Buffers))
	}
	gso0, err := getGSOSize(msgs[0].OOB)
	if err != nil {
		t.Fatalf("getGSOSize: %v", err)
	}
	if gso0 != 0 || len(msgs[0].OOB) == 0 {
		t.Fatalf("msg[0] OOB len=%d, want non-empty UDP_SEGMENT cmsg", len(msgs[0].OOB))
	}
	if len(msgs[1].Buffers) != 1 || !bytes.Equal(msgs[1].Buffers[0], in[4]) {
		t.Fatalf("msg[1] mismatch: len=%d", len(msgs[1].Buffers))
	}
	if len(msgs[1].OOB) != 0 {
		t.Fatalf("msg[1] OOB len=%d, want 0", len(msgs[1].OOB))
	}
}

func TestLinuxBindOpenSendReceiveAndFallback(t *testing.T) {
	for _, allowConnect := range []bool{false, true} {
		name := "unconnected"
		if allowConnect {
			name = "connected"
		}
		t.Run(name, func(t *testing.T) {
			srv1 := newLinuxBind(false)
			defer srv1.Close()
			srv1Fns, srv1Port, err := srv1.Open(0)
			if err != nil {
				t.Fatalf("srv1.Open: %v", err)
			}
			if _, _, err := srv1.Open(0); !errors.Is(err, conn.ErrBindAlreadyOpen) {
				t.Fatalf("second Open err = %v, want ErrBindAlreadyOpen", err)
			}

			srv2 := newLinuxBind(false)
			defer srv2.Close()
			srv2Fns, srv2Port, err := srv2.Open(0)
			if err != nil {
				t.Fatalf("srv2.Open: %v", err)
			}

			cli := newLinuxBind(allowConnect)
			defer cli.Close()
			if _, _, err := cli.Open(0); err != nil {
				t.Fatalf("cli.Open: %v", err)
			}

			ep1, err := cli.ParseEndpoint(netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), srv1Port).String())
			if err != nil {
				t.Fatalf("ParseEndpoint 1: %v", err)
			}
			ep2, err := cli.ParseEndpoint(netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), srv2Port).String())
			if err != nil {
				t.Fatalf("ParseEndpoint 2: %v", err)
			}

			readN := func(fn conn.ReceiveFunc, want int) <-chan int {
				ch := make(chan int, 1)
				go func() {
					bufs := make([][]byte, conn.IdealBatchSize)
					for i := range bufs {
						bufs[i] = make([]byte, 2048)
					}
					sizes := make([]int, conn.IdealBatchSize)
					eps := make([]conn.Endpoint, conn.IdealBatchSize)
					got := 0
					for got < want {
						n, err := fn(bufs, sizes, eps)
						if err != nil {
							ch <- -1
							return
						}
						got += n
					}
					ch <- got
				}()
				return ch
			}

			p1 := make([]byte, 128)
			p2 := make([]byte, 127)
			copy(p1, "hello-batch-1")
			copy(p2, "hello-batch-2")

			r1 := readN(srv1Fns[0], 2)
			if err := cli.Send([][]byte{p1, p2}, ep1); err != nil {
				t.Fatalf("Send to srv1: %v", err)
			}
			got1, ok := recvWithin(r1, 5*time.Second)
			if !ok {
				t.Fatal("srv1 receive timed out after 5s")
			}
			if got1 != 2 {
				t.Fatalf("srv1 received %d, want 2", got1)
			}

			r2 := readN(srv2Fns[0], 1)
			if err := cli.Send([][]byte{p1}, ep2); err != nil {
				t.Fatalf("Send to srv2 after connect: %v", err)
			}
			got2, ok := recvWithin(r2, 5*time.Second)
			if !ok {
				t.Fatal("srv2 receive timed out after 5s")
			}
			if got2 != 1 {
				t.Fatalf("srv2 received %d, want 1", got2)
			}
			if allowConnect && !cli.state.Load().connectDisabled {
				t.Fatal("expected connectDisabled=true after destination change")
			}
		})
	}
}

func recvWithin(ch <-chan int, timeout time.Duration) (int, bool) {
	select {
	case v := <-ch:
		return v, true
	case <-time.After(timeout):
		return 0, false
	}
}

func TestRecvWithin(t *testing.T) {
	empty := make(chan int, 1)
	if v, ok := recvWithin(empty, 20*time.Millisecond); ok {
		t.Fatalf("recvWithin(empty) = (%d, true), want (_, false)", v)
	}
	ready := make(chan int, 1)
	ready <- 7
	if v, ok := recvWithin(ready, time.Second); !ok || v != 7 {
		t.Fatalf("recvWithin(ready) = (%d, %v), want (7, true)", v, ok)
	}
}

func TestLinuxBindOpenReturnsBoundPort(t *testing.T) {
	b := newLinuxBind(false)
	defer b.Close()
	fns, port, err := b.Open(0)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if port == 0 {
		t.Fatal("Open returned port 0")
	}
	b.mu.Lock()
	v4 := b.ipv4
	v6 := b.ipv6
	b.mu.Unlock()
	if v4 == nil {
		t.Fatal("Open did not bind an ipv4 socket")
	}
	v4addr, ok := v4.LocalAddr().(*net.UDPAddr)
	if !ok {
		t.Fatalf("ipv4 LocalAddr = %T, want *net.UDPAddr", v4.LocalAddr())
	}
	if int(port) != v4addr.Port {
		t.Fatalf("Open port = %d, ipv4 bound port = %d", port, v4addr.Port)
	}
	if v6 != nil {
		v6addr, ok6 := v6.LocalAddr().(*net.UDPAddr)
		if !ok6 {
			t.Fatalf("ipv6 LocalAddr = %T, want *net.UDPAddr", v6.LocalAddr())
		}
		if int(port) != v6addr.Port {
			t.Fatalf("Open port = %d, ipv6 bound port = %d", port, v6addr.Port)
		}
	}

	ep, err := b.ParseEndpoint(netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port).String())
	if err != nil {
		t.Fatalf("ParseEndpoint: %v", err)
	}
	ch := make(chan int, 1)
	go func() {
		bufs := make([][]byte, conn.IdealBatchSize)
		for i := range bufs {
			bufs[i] = make([]byte, 2048)
		}
		sizes := make([]int, conn.IdealBatchSize)
		eps := make([]conn.Endpoint, conn.IdealBatchSize)
		n, rerr := fns[0](bufs, sizes, eps)
		if rerr != nil {
			ch <- -1
			return
		}
		ch <- n
	}()
	if err := b.Send([][]byte{[]byte("port-check")}, ep); err != nil {
		t.Fatalf("Send to bound port %d: %v", port, err)
	}
	got, ok := recvWithin(ch, 5*time.Second)
	if !ok {
		t.Fatalf("receive on bound port %d timed out after 5s", port)
	}
	if got != 1 {
		t.Fatalf("received %d, want 1", got)
	}
}
