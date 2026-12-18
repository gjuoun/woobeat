//go:build linux

package wg

import (
	"bytes"
	"errors"
	"net"
	"net/netip"
	"testing"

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

	// 3 equal packets + 1 shorter tail + 1 next packet -> 2 messages:
	// msg 0: [100, 100, 100, 40] with gsoSize=100; msg 1: [100] with no GSO cmsg.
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
	// Note getGSOSize parses UDP_GRO (RX), whereas setGSOSize writes UDP_SEGMENT (TX);
	// verify OOB is non-empty for msg[0] and empty for single-datagram msg[1].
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
			// Different sizes avoid the equal-tail GSO sentinel: on kernels
			// with UDP_SEGMENT the sender coalesces two equal-size datagrams
			// into a super-packet and appends a 1-byte sentinel datagram,
			// which would show up as a third packet on the receiving bind.
			p2 := make([]byte, 127)
			copy(p1, "hello-batch-1")
			copy(p2, "hello-batch-2")

			r1 := readN(srv1Fns[0], 2)
			if err := cli.Send([][]byte{p1, p2}, ep1); err != nil {
				t.Fatalf("Send to srv1: %v", err)
			}
			if got := <-r1; got != 2 {
				t.Fatalf("srv1 received %d, want 2", got)
			}

			// Verify sending to a second destination seamlessly disconnects via AF_UNSPEC.
			r2 := readN(srv2Fns[0], 1)
			if err := cli.Send([][]byte{p1}, ep2); err != nil {
				t.Fatalf("Send to srv2 after connect: %v", err)
			}
			if got := <-r2; got != 1 {
				t.Fatalf("srv2 received %d, want 1", got)
			}
			if allowConnect && !cli.state.Load().connectDisabled {
				t.Fatal("expected connectDisabled=true after destination change")
			}
		})
	}
}
