//go:build linux

package wg

import (
	"net"
	"net/netip"
	"testing"

	"golang.org/x/net/ipv4"
)

func TestBindRXStatsNonGRO(t *testing.T) {
	b := newLinuxBind(false)
	bufs, sizes, eps := newRXTestBufs()
	addr := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 40), Port: 51820}
	reader := &fakeBatchReader{
		n:       3,
		payload: make([]byte, 128),
		addr:    addr,
		oob:     testPktinfo4Cmsg([4]byte{10, 0, 0, 5}),
	}

	before := MeasurementStats()
	n, err := b.receiveIPWithOverflow(reader, false, nil, bufs, sizes, eps)
	if err != nil {
		t.Fatalf("receiveIPWithOverflow: %v", err)
	}
	if n != 3 {
		t.Fatalf("n = %d, want 3", n)
	}
	after := MeasurementStats()

	if got := after.BindRxBatches - before.BindRxBatches; got != 1 {
		t.Fatalf("bind_rx_batches delta = %d, want 1", got)
	}
	if got := after.BindRxPackets - before.BindRxPackets; got != 3 {
		t.Fatalf("bind_rx_packets delta = %d, want 3", got)
	}
	if got := after.BindRxGROSplits - before.BindRxGROSplits; got != 0 {
		t.Fatalf("bind_rx_gro_splits delta = %d, want 0", got)
	}
}

func TestBindRXStatsGRO(t *testing.T) {
	b := newLinuxBind(false)
	bufs, sizes, eps := newRXTestBufs()
	addr := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 41), Port: 51820}

	const dgramSize = 256
	const segs = 4
	payload := make([]byte, dgramSize*segs)
	oob := append(testPktinfo4Cmsg([4]byte{10, 0, 0, 6}), testGROCmsg(dgramSize)...)
	reader := &fakeBatchReader{
		n:       1,
		payload: payload,
		addr:    addr,
		oob:     oob,
	}

	before := MeasurementStats()
	n, err := b.receiveIPWithOverflow(reader, true, nil, bufs, sizes, eps)
	if err != nil {
		t.Fatalf("receiveIPWithOverflow GRO: %v", err)
	}
	if n != segs {
		t.Fatalf("n = %d, want %d", n, segs)
	}
	after := MeasurementStats()

	if got := after.BindRxBatches - before.BindRxBatches; got != 1 {
		t.Fatalf("bind_rx_batches delta = %d, want 1", got)
	}
	// GRO counts the split packets returned to wireguard-go, not the raw
	// recvmmsg slot count.
	if got := after.BindRxPackets - before.BindRxPackets; got != segs {
		t.Fatalf("bind_rx_packets delta = %d, want %d", got, segs)
	}
	if got := after.BindRxGROSplits - before.BindRxGROSplits; got != segs {
		t.Fatalf("bind_rx_gro_splits delta = %d, want %d", got, segs)
	}
}

func TestBindTXStatsPlainUDP(t *testing.T) {
	recv, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen recv: %v", err)
	}
	defer recv.Close()
	send, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen send: %v", err)
	}
	defer send.Close()

	b := newLinuxBind(false)
	b.state.Store(&linuxBindState{
		ipv4:   send,
		ipv4PC: ipv4.NewPacketConn(send),
	})
	ep := &linuxEndpoint{AddrPort: netip.MustParseAddrPort(recv.LocalAddr().String())}
	bufs := [][]byte{[]byte("one"), []byte("two")}

	before := MeasurementStats()
	if err := b.Send(bufs, ep); err != nil {
		t.Fatalf("Send: %v", err)
	}
	after := MeasurementStats()

	if got := after.BindTxCalls - before.BindTxCalls; got != 1 {
		t.Fatalf("bind_tx_calls delta = %d, want 1", got)
	}
	if got := after.BindTxPackets - before.BindTxPackets; got != 2 {
		t.Fatalf("bind_tx_packets delta = %d, want 2", got)
	}
	if got := after.BindTxGSO - before.BindTxGSO; got != 0 {
		t.Fatalf("bind_tx_gso delta = %d, want 0", got)
	}
}
