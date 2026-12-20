//go:build linux

package wg

import (
	"net"
	"net/netip"
	"testing"
	"unsafe"

	"golang.org/x/net/ipv6"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/conn"
)

type fakeMultiMsgBatchReader struct {
	payloads [][]byte
	oobs     [][]byte
	addr     net.Addr
}

func (r *fakeMultiMsgBatchReader) ReadBatch(ms []ipv6.Message, _ int) (int, error) {
	count := len(r.payloads)
	if count > len(ms) {
		count = len(ms)
	}
	for i := 0; i < count; i++ {
		m := &ms[i]
		n := copy(m.Buffers[0], r.payloads[i])
		m.N = n
		m.Addr = r.addr
		m.NN = copy(m.OOB, r.oobs[i])
	}
	return count, nil
}

func newRXTestBufs() ([][]byte, []int, []conn.Endpoint) {
	bufs := make([][]byte, conn.IdealBatchSize)
	for i := range bufs {
		bufs[i] = make([]byte, 2048)
	}
	return bufs, make([]int, conn.IdealBatchSize), make([]conn.Endpoint, conn.IdealBatchSize)
}

func rxTestOOB(parts ...[]byte) []byte {
	var out []byte
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

func TestReceiveOverflowAllMessagesNonGRO(t *testing.T) {
	b := newLinuxBind(false)
	bufs, sizes, eps := newRXTestBufs()
	addr := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 30), Port: 51820}
	pktinfo := testPktinfo4Cmsg([4]byte{10, 0, 0, 3})
	payload := make([]byte, 128)

	// Only some messages carry SO_RXQ_OVFL (the kernel attaches it when drops
	// occurred); the tail message has no cmsg, so tail-only sampling would miss
	// the 5 -> 9 increment carried by the first three messages.
	reader := &fakeMultiMsgBatchReader{
		payloads: [][]byte{payload, payload, payload, payload},
		oobs: [][]byte{
			rxTestOOB(pktinfo, testRXQOverflowCmsg(5)),
			pktinfo,
			rxTestOOB(pktinfo, testRXQOverflowCmsg(9)),
			pktinfo,
		},
		addr: addr,
	}
	b.rxOverflow4.reset()
	n, err := b.receiveIPWithOverflow(reader, false, &b.rxOverflow4, bufs, sizes, eps)
	if err != nil {
		t.Fatalf("receiveIPWithOverflow: %v", err)
	}
	if n != 4 {
		t.Fatalf("n = %d, want 4", n)
	}
	if got := b.RXQueueOverflows(); got != 9 {
		t.Fatalf("RXQueueOverflows = %d, want 9", got)
	}

	// Tail message carries no overflow cmsg; an earlier message does.
	reader = &fakeMultiMsgBatchReader{
		payloads: [][]byte{payload, payload, payload},
		oobs: [][]byte{
			rxTestOOB(pktinfo, testRXQOverflowCmsg(15)),
			pktinfo,
			pktinfo,
		},
		addr: addr,
	}
	n, err = b.receiveIPWithOverflow(reader, false, &b.rxOverflow4, bufs, sizes, eps)
	if err != nil || n != 3 {
		t.Fatalf("second receiveIPWithOverflow: n=%d err=%v", n, err)
	}
	if got := b.RXQueueOverflows(); got != 15 {
		t.Fatalf("RXQueueOverflows after delta = %d, want 15", got)
	}
}

func TestReceiveOverflowAllMessagesGRO(t *testing.T) {
	b := newLinuxBind(false)
	bufs, sizes, eps := newRXTestBufs()
	addr := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 31), Port: 51820}
	pktinfo := testPktinfo4Cmsg([4]byte{10, 0, 0, 4})

	const dgramSize = 128
	const segsPerMsg = 4
	payload := make([]byte, dgramSize*segsPerMsg)

	// Raw GRO batch (2 recvmmsg slots): the first raw message carries the
	// overflow cmsg, the tail has none. After splitting into 8 packets the
	// overflow must still be observed.
	reader := &fakeMultiMsgBatchReader{
		payloads: [][]byte{payload, payload},
		oobs: [][]byte{
			rxTestOOB(pktinfo, testGROCmsg(dgramSize), testRXQOverflowCmsg(30)),
			rxTestOOB(pktinfo, testGROCmsg(dgramSize)),
		},
		addr: addr,
	}
	b.rxOverflow4.reset()
	n, err := b.receiveIPWithOverflow(reader, true, &b.rxOverflow4, bufs, sizes, eps)
	if err != nil {
		t.Fatalf("receiveIPWithOverflow GRO: %v", err)
	}
	if n != 2*segsPerMsg {
		t.Fatalf("n = %d, want %d", n, 2*segsPerMsg)
	}
	for i := 0; i < n; i++ {
		if sizes[i] != dgramSize {
			t.Fatalf("sizes[%d] = %d, want %d", i, sizes[i], dgramSize)
		}
	}
	if got := b.RXQueueOverflows(); got != 30 {
		t.Fatalf("RXQueueOverflows = %d, want 30", got)
	}

	// Now the overflow cmsg sits on the tail raw message.
	reader = &fakeMultiMsgBatchReader{
		payloads: [][]byte{payload},
		oobs: [][]byte{
			rxTestOOB(pktinfo, testGROCmsg(dgramSize), testRXQOverflowCmsg(42)),
		},
		addr: addr,
	}
	n, err = b.receiveIPWithOverflow(reader, true, &b.rxOverflow4, bufs, sizes, eps)
	if err != nil || n != segsPerMsg {
		t.Fatalf("second GRO receive: n=%d err=%v", n, err)
	}
	if got := b.RXQueueOverflows(); got != 42 {
		t.Fatalf("RXQueueOverflows after delta = %d, want 42", got)
	}
}

func TestUDPGROEnvDisablesReceivingOffload(t *testing.T) {
	t.Setenv(envUDPGRO, "0")
	b := newLinuxBind(false)
	defer b.Close()
	if _, _, err := b.Open(0); err != nil {
		t.Skipf("Open unavailable: %v", err)
	}
	if b.ipv4 != nil && b.ipv4RxOffload {
		t.Fatal("ipv4RxOffload = true with WOOBEAT_UDP_GRO=0")
	}
	if b.ipv6 != nil && b.ipv6RxOffload {
		t.Fatal("ipv6RxOffload = true with WOOBEAT_UDP_GRO=0")
	}
}

func testNetlinkMsg(typ uint16, payload []byte) []byte {
	b := make([]byte, unix.SizeofNlMsghdr+len(payload))
	hdr := (*unix.NlMsghdr)(unsafe.Pointer(&b[0]))
	hdr.Len = uint32(len(b))
	hdr.Type = typ
	copy(b[unix.SizeofNlMsghdr:], payload)
	return b
}

func appendNetlinkMsg(dst, msg []byte) []byte {
	dst = append(dst, msg...)
	for len(dst)%4 != 0 {
		dst = append(dst, 0)
	}
	return dst
}

func TestNetlinkBufferRequiresSrcClear(t *testing.T) {
	triggers := []uint16{
		unix.RTM_NEWROUTE,
		unix.RTM_DELROUTE,
		unix.RTM_NEWLINK,
		unix.RTM_DELLINK,
		unix.RTM_NEWADDR,
		unix.RTM_DELADDR,
	}
	for _, typ := range triggers {
		if !netlinkMessageTypeRequiresSrcClear(typ) {
			t.Errorf("type %d should require src clear", typ)
		}
		msg := testNetlinkMsg(typ, []byte{1, 2, 3, 4})
		if !netlinkBufferRequiresSrcClear(msg) {
			t.Errorf("single message type %d not detected", typ)
		}
	}
	for _, typ := range []uint16{unix.RTM_NEWNEIGH, unix.RTM_GETROUTE, unix.RTM_NEWQDISC} {
		if netlinkMessageTypeRequiresSrcClear(typ) {
			t.Errorf("type %d should not require src clear", typ)
		}
	}

	if netlinkBufferRequiresSrcClear(nil) {
		t.Fatal("empty buffer reported a change")
	}
	if netlinkBufferRequiresSrcClear(make([]byte, unix.SizeofNlMsghdr-1)) {
		t.Fatal("short buffer reported a change")
	}

	// Unrelated message with unaligned payload padded to 4 bytes, followed by
	// an aligned route change message.
	unrelated := testNetlinkMsg(unix.RTM_NEWNEIGH, []byte{1, 2, 3})
	buf := appendNetlinkMsg(nil, unrelated)
	if len(buf)%4 != 0 {
		t.Fatalf("test buffer not aligned: %d", len(buf))
	}
	if netlinkBufferRequiresSrcClear(buf) {
		t.Fatal("unrelated message reported a change")
	}
	buf = appendNetlinkMsg(buf, testNetlinkMsg(unix.RTM_DELROUTE, []byte{9, 9, 9, 9}))
	if !netlinkBufferRequiresSrcClear(buf) {
		t.Fatal("concatenated route change after unrelated message not detected")
	}

	// Malformed headers must be rejected rather than panic or trigger.
	shortHdr := make([]byte, unix.SizeofNlMsghdr)
	(*unix.NlMsghdr)(unsafe.Pointer(&shortHdr[0])).Len = unix.SizeofNlMsghdr - 1
	(*unix.NlMsghdr)(unsafe.Pointer(&shortHdr[0])).Type = unix.RTM_NEWROUTE
	if netlinkBufferRequiresSrcClear(shortHdr) {
		t.Fatal("header with Len < sizeof(NlMsghdr) triggered clear")
	}

	longHdr := make([]byte, unix.SizeofNlMsghdr)
	(*unix.NlMsghdr)(unsafe.Pointer(&longHdr[0])).Len = uint32(len(longHdr) + 64)
	(*unix.NlMsghdr)(unsafe.Pointer(&longHdr[0])).Type = unix.RTM_NEWROUTE
	if netlinkBufferRequiresSrcClear(longHdr) {
		t.Fatal("header with Len > buffer triggered clear")
	}

	// A trailing partial message after a valid unrelated message is ignored.
	pad := appendNetlinkMsg(nil, testNetlinkMsg(unix.RTM_NEWNEIGH, []byte{1, 2, 3}))
	partial := testNetlinkMsg(unix.RTM_NEWROUTE, nil)[:unix.SizeofNlMsghdr-2]
	if netlinkBufferRequiresSrcClear(append(pad, partial...)) {
		t.Fatal("trailing partial message triggered clear")
	}
}

func TestEndpointRegistryClearOnRouteChange(t *testing.T) {
	b := newLinuxBind(false)
	epIface, err := b.ParseEndpoint("192.0.2.1:51820")
	if err != nil {
		t.Fatalf("ParseEndpoint: %v", err)
	}
	ep, ok := epIface.(*linuxEndpoint)
	if !ok {
		t.Fatalf("ParseEndpoint returned %T, want *linuxEndpoint", epIface)
	}

	// No source cached yet: clearing is a no-op.
	b.clearRegisteredEndpointSrc()
	if ep.SrcIP().IsValid() {
		t.Fatal("unexpected source before caching")
	}

	pktinfo := testPktinfo4Cmsg([4]byte{10, 0, 0, 7})
	arm := func() {
		ep.srcMu.Lock()
		ep.src = append(ep.srcBuf[:0], pktinfo...)
		ep.srcMu.Unlock()
	}
	arm()
	if got := ep.SrcIP(); got != netip.MustParseAddr("10.0.0.7") {
		t.Fatalf("SrcIP = %v, want 10.0.0.7", got)
	}
	b.clearRegisteredEndpointSrc()
	if ep.SrcIP().IsValid() {
		t.Fatalf("SrcIP = %v after clear, want invalid", ep.SrcIP())
	}

	// Unregistered endpoints are left alone.
	arm()
	b.unregisterEndpoint(ep)
	b.clearRegisteredEndpointSrc()
	if got := ep.SrcIP(); got != netip.MustParseAddr("10.0.0.7") {
		t.Fatalf("unregistered endpoint SrcIP = %v, want 10.0.0.7", got)
	}
}

func TestRouteListenerLifecycle(t *testing.T) {
	b := newLinuxBind(false)
	b.stopRouteListener() // no-op without a listener

	b.startRouteListener()
	if b.routeListen == nil {
		t.Log("netlink route listener unavailable (degraded path)")
		return
	}
	rl := b.routeListen
	b.stopRouteListener()
	if b.routeListen != nil {
		t.Fatal("route listener not cleared by stopRouteListener")
	}
	rl.close() // idempotent close
}
