//go:build linux

package wg

import (
	"bytes"
	"encoding/binary"
	"net"
	"net/netip"
	"syscall"
	"testing"
	"unsafe"

	"golang.org/x/net/ipv6"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/conn"
)

func testPktinfo4Cmsg(specDst [4]byte) []byte {
	b := make([]byte, unix.CmsgSpace(unix.SizeofInet4Pktinfo))
	hdr := (*unix.Cmsghdr)(unsafe.Pointer(&b[0]))
	hdr.Level = unix.IPPROTO_IP
	hdr.Type = unix.IP_PKTINFO
	hdr.SetLen(unix.CmsgLen(unix.SizeofInet4Pktinfo))
	info := (*unix.Inet4Pktinfo)(unsafe.Pointer(&b[unix.CmsgLen(0)]))
	info.Spec_dst = specDst
	return b
}

func testRXQOverflowCmsg(v uint32) []byte {
	b := make([]byte, unix.CmsgSpace(4))
	hdr := (*unix.Cmsghdr)(unsafe.Pointer(&b[0]))
	hdr.Level = unix.SOL_SOCKET
	hdr.Type = unix.SO_RXQ_OVFL
	hdr.SetLen(unix.CmsgLen(4))
	binary.NativeEndian.PutUint32(b[unix.CmsgLen(0):], v)
	return b
}

func testGROCmsg(gsoSize uint16) []byte {
	b := make([]byte, unix.CmsgSpace(sizeOfGSOData))
	hdr := (*unix.Cmsghdr)(unsafe.Pointer(&b[0]))
	hdr.Level = unix.SOL_UDP
	hdr.Type = unix.UDP_GRO
	hdr.SetLen(unix.CmsgLen(sizeOfGSOData))
	binary.NativeEndian.PutUint16(b[unix.CmsgLen(0):], gsoSize)
	return b
}

func testSegmentGSOSize(t *testing.T, oob []byte) int {
	t.Helper()
	rem := oob
	for len(rem) > unix.SizeofCmsghdr {
		hdr, data, next, err := unix.ParseOneSocketControlMessage(rem)
		if err != nil {
			t.Fatalf("parse control: %v", err)
		}
		rem = next
		if hdr.Level == unix.SOL_UDP && hdr.Type == unix.UDP_SEGMENT && len(data) >= sizeOfGSOData {
			return int(binary.NativeEndian.Uint16(data[:sizeOfGSOData]))
		}
	}
	return 0
}

func newTestSendMsgs() []ipv6.Message {
	msgs := make([]ipv6.Message, conn.IdealBatchSize)
	for i := range msgs {
		msgs[i].Buffers = make(net.Buffers, 0, udpSegmentMaxDatagrams)
		msgs[i].OOB = make([]byte, 0, stickyControlSize+gsoControlSize+overflowControlSize)
	}
	return msgs
}

func testBufs(n, size int) [][]byte {
	bs := make([][]byte, n)
	for i := range bs {
		bs[i] = make([]byte, size)
		bs[i][0] = byte(i)
	}
	return bs
}

func TestCoalesceMessagesIovecEqualTailSentinel(t *testing.T) {
	addr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 51820}
	ep := &linuxEndpoint{AddrPort: netip.MustParseAddrPort("127.0.0.1:51820")}

	msgs := newTestSendMsgs()
	in := testBufs(4, 100)
	n := coalesceMessagesIovecEx(addr, ep, in, msgs, true)
	if n != 1 {
		t.Fatalf("got %d msgs, want 1", n)
	}
	if len(msgs[0].Buffers) != len(in)+1 {
		t.Fatalf("iovec count = %d, want %d (4 datagrams + sentinel)", len(msgs[0].Buffers), len(in)+1)
	}
	tail := msgs[0].Buffers[len(msgs[0].Buffers)-1]
	if len(tail) != gsoTailSentinelSize || !bytes.Equal(tail, gsoTailSentinel) {
		t.Fatalf("tail = %v, want sentinel %v", tail, gsoTailSentinel)
	}
	if got := testSegmentGSOSize(t, msgs[0].OOB); got != 100 {
		t.Fatalf("UDP_SEGMENT gsoSize = %d, want 100", got)
	}

	// Mixed-size tail already gives the kernel a short final segment: no sentinel.
	msgs = newTestSendMsgs()
	mixed := [][]byte{make([]byte, 100), make([]byte, 100), make([]byte, 40)}
	n = coalesceMessagesIovecEx(addr, ep, mixed, msgs, true)
	if n != 1 || len(msgs[0].Buffers) != 3 {
		t.Fatalf("mixed tail: n=%d iovecs=%d, want 1/3", n, len(msgs[0].Buffers))
	}
	if got := testSegmentGSOSize(t, msgs[0].OOB); got != 100 {
		t.Fatalf("mixed tail gsoSize = %d, want 100", got)
	}

	// The stock/unpatched coalescing mode is kept testable for A/B comparisons.
	msgs = newTestSendMsgs()
	n = coalesceMessagesIovecEx(addr, ep, in, msgs, false)
	if n != 1 || len(msgs[0].Buffers) != 4 {
		t.Fatalf("no-workaround: n=%d iovecs=%d, want 1/4", n, len(msgs[0].Buffers))
	}

	// A 1-byte gsoSize cannot be made into a shorter tail by a 1-byte
	// sentinel, so coalescing is skipped for it.
	msgs = newTestSendMsgs()
	ones := testBufs(3, 1)
	n = coalesceMessagesIovecEx(addr, ep, ones, msgs, true)
	if n != 3 {
		t.Fatalf("1-byte datagrams coalesced into %d msgs, want 3", n)
	}
	for i := 0; i < n; i++ {
		if got := testSegmentGSOSize(t, msgs[i].OOB); got != 0 {
			t.Fatalf("msg[%d] has gsoSize=%d, want none", i, got)
		}
	}

	// Segment count must leave room for the sentinel (63 datagrams + sentinel).
	msgs = newTestSendMsgs()
	many := testBufs(udpSegmentMaxDatagrams, 10)
	n = coalesceMessagesIovecEx(addr, ep, many, msgs, true)
	if n != 2 {
		t.Fatalf("64 equal datagrams -> %d msgs, want 2", n)
	}
	if len(msgs[0].Buffers) != udpSegmentMaxDatagrams {
		t.Fatalf("first msg iovecs = %d, want %d", len(msgs[0].Buffers), udpSegmentMaxDatagrams)
	}
	if len(msgs[0].Buffers[len(msgs[0].Buffers)-1]) != gsoTailSentinelSize {
		t.Fatal("first msg missing sentinel tail")
	}
	if len(msgs[1].Buffers) != 1 {
		t.Fatalf("second msg iovecs = %d, want 1", len(msgs[1].Buffers))
	}

	// Payload accounting reserves one byte for the sentinel.
	maxPayload := maxIPv4PayloadLen - gsoTailSentinelSize
	half := maxPayload / 2
	msgs = newTestSendMsgs()
	edge := [][]byte{make([]byte, half), make([]byte, maxPayload-half)}
	n = coalesceMessagesIovecEx(addr, ep, edge, msgs, true)
	if n != 1 || len(msgs[0].Buffers) != 3 {
		t.Fatalf("max payload edge: n=%d iovecs=%d, want 1/3", n, len(msgs[0].Buffers))
	}
	if len(msgs[0].Buffers[0])+len(msgs[0].Buffers[1])+1 > maxIPv4PayloadLen {
		t.Fatal("coalesced payload plus sentinel exceeds maxIPv4PayloadLen")
	}
}

type fakeBatchReader struct {
	n       int
	payload []byte
	addr    net.Addr
	oob     []byte
}

func (r *fakeBatchReader) ReadBatch(ms []ipv6.Message, _ int) (int, error) {
	count := r.n
	if count > len(ms) {
		count = len(ms)
	}
	for i := 0; i < count; i++ {
		m := &ms[i]
		n := copy(m.Buffers[0], r.payload)
		m.N = n
		m.Addr = r.addr
		nn := copy(m.OOB, r.oob)
		m.NN = nn
	}
	return count, nil
}

func TestReceiveIPEndpointArenaAndOverflow(t *testing.T) {
	const batch = 64
	b := newLinuxBind(false)
	bufs := make([][]byte, conn.IdealBatchSize)
	for i := range bufs {
		bufs[i] = make([]byte, 2048)
	}
	sizes := make([]int, conn.IdealBatchSize)
	eps := make([]conn.Endpoint, conn.IdealBatchSize)

	srcAddr := netip.MustParseAddr("10.1.2.3")
	udpAddr := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 9), Port: 51820}
	oob := append(testPktinfo4Cmsg(srcAddr.As4()), testRXQOverflowCmsg(7)...)
	reader := &fakeBatchReader{
		n:       batch,
		payload: bytes.Repeat([]byte{0xAB}, 128),
		addr:    udpAddr,
		oob:     oob,
	}
	b.rxOverflow4.reset()
	var firstEPs [batch]*linuxEndpoint
	n, err := b.receiveIPWithOverflow(reader, false, &b.rxOverflow4, bufs, sizes, eps)
	if err != nil {
		t.Fatalf("receiveIPWithOverflow: %v", err)
	}
	if n != batch {
		t.Fatalf("n = %d, want %d", n, batch)
	}
	for i := 0; i < n; i++ {
		if sizes[i] != 128 {
			t.Fatalf("sizes[%d] = %d, want 128", i, sizes[i])
		}
		ep, ok := eps[i].(*linuxEndpoint)
		if !ok {
			t.Fatalf("eps[%d] type = %T", i, eps[i])
		}
		if ep.AddrPort != udpAddr.AddrPort() {
			t.Fatalf("eps[%d] addr = %v, want %v", i, ep.AddrPort, udpAddr.AddrPort())
		}
		if got := ep.SrcIP(); got != srcAddr {
			t.Fatalf("eps[%d] SrcIP = %v, want %v", i, got, srcAddr)
		}
		if len(ep.src) == 0 || &ep.src[0] != &ep.srcBuf[0] {
			t.Fatalf("eps[%d] src not backed by inline buffer", i)
		}
		for j := 0; j < i; j++ {
			if firstEPs[j] == ep {
				t.Fatalf("eps[%d] aliases eps[%d]", i, j)
			}
		}
		firstEPs[i] = ep
	}
	if got := b.RXQueueOverflows(); got != 7 {
		t.Fatalf("RXQueueOverflows = %d, want 7", got)
	}

	// Endpoints escape ReceiveFunc in wireguard-go: verify a later receive
	// batch cannot overwrite an endpoint handed out earlier.
	reader.oob = append(testPktinfo4Cmsg(netip.MustParseAddr("10.9.9.9").As4()), testRXQOverflowCmsg(12)...)
	udpAddr2 := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 10), Port: 51821}
	reader.addr = udpAddr2
	reader.n = 4
	if _, err := b.receiveIPWithOverflow(reader, false, &b.rxOverflow4, bufs, sizes, eps); err != nil {
		t.Fatalf("second receiveIPWithOverflow: %v", err)
	}
	for i := 0; i < 4; i++ {
		ep, ok := eps[i].(*linuxEndpoint)
		if !ok {
			t.Fatalf("second batch eps[%d] is %T", i, eps[i])
		}
		if ep.AddrPort != udpAddr2.AddrPort() {
			t.Fatalf("second batch eps[%d] addr = %v", i, ep.AddrPort)
		}
	}
	for i := 0; i < batch; i++ {
		if firstEPs[i].AddrPort != udpAddr.AddrPort() || firstEPs[i].SrcIP() != srcAddr {
			t.Fatalf("first-batch endpoint %d mutated: %v %v", i, firstEPs[i].AddrPort, firstEPs[i].SrcIP())
		}
	}
	if got := b.RXQueueOverflows(); got != 12 {
		t.Fatalf("RXQueueOverflows after delta = %d, want 12", got)
	}
}

func TestReceiveIPGROSplitArena(t *testing.T) {
	b := newLinuxBind(false)
	bufs := make([][]byte, conn.IdealBatchSize)
	for i := range bufs {
		bufs[i] = make([]byte, 2048)
	}
	sizes := make([]int, conn.IdealBatchSize)
	eps := make([]conn.Endpoint, conn.IdealBatchSize)

	const dgramSize = 256
	const count = 4
	payload := make([]byte, dgramSize*count)
	for i := range payload {
		payload[i] = byte(i / dgramSize)
	}
	addr := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 20), Port: 51820}
	oob := append(testPktinfo4Cmsg([4]byte{10, 0, 0, 1}), testGROCmsg(dgramSize)...)
	reader := &fakeBatchReader{n: 1, payload: payload, addr: addr, oob: oob}
	n, err := b.receiveIPWithOverflow(reader, true, nil, bufs, sizes, eps)
	if err != nil {
		t.Fatalf("receiveIPWithOverflow GRO: %v", err)
	}
	if n != count {
		t.Fatalf("n = %d, want %d", n, count)
	}
	seen := make(map[*linuxEndpoint]bool, count)
	for i := 0; i < n; i++ {
		if sizes[i] != dgramSize {
			t.Fatalf("sizes[%d] = %d, want %d", i, sizes[i], dgramSize)
		}
		ep, ok := eps[i].(*linuxEndpoint)
		if !ok {
			t.Fatalf("eps[%d] type = %T", i, eps[i])
		}
		if ep.AddrPort != addr.AddrPort() {
			t.Fatalf("eps[%d] addr = %v, want %v", i, ep.AddrPort, addr.AddrPort())
		}
		if seen[ep] {
			t.Fatalf("eps[%d] aliases earlier endpoint", i)
		}
		seen[ep] = true
	}
}

func TestReceiveIPBatchAllocs(t *testing.T) {
	if raceEnabled {
		t.Skip("alloc count unreliable under -race")
	}
	b := newLinuxBind(false)
	const batch = 64
	bufs := make([][]byte, conn.IdealBatchSize)
	for i := range bufs {
		bufs[i] = make([]byte, 2048)
	}
	sizes := make([]int, conn.IdealBatchSize)
	eps := make([]conn.Endpoint, conn.IdealBatchSize)
	udpAddr := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 9), Port: 51820}
	oob := append(testPktinfo4Cmsg([4]byte{10, 1, 2, 3}), testRXQOverflowCmsg(1)...)
	reader := &fakeBatchReader{n: batch, payload: make([]byte, 128), addr: udpAddr, oob: oob}
	allocs := testing.AllocsPerRun(20, func() {
		if _, err := b.receiveIPWithOverflow(reader, false, &b.rxOverflow4, bufs, sizes, eps); err != nil {
			t.Fatal(err)
		}
	})
	// One arena allocation per batch replaces the old per-datagram endpoint
	// and src slice allocations (2 * batch before this change).
	if allocs > 3 {
		t.Fatalf("receiveIP allocs per %d-packet batch = %.1f, want <= 3", batch, allocs)
	}
}

func TestPutSendMessagesUsedResetsOnlyUsed(t *testing.T) {
	b := newLinuxBind(false)
	msgs := newTestSendMsgs()
	msgs[0].Buffers = append(msgs[0].Buffers, []byte{1}, []byte{2})
	msgs[0].OOB = append(msgs[0].OOB, 0xff, 0xff)
	msgs[0].N = 3
	msgs[1].Buffers = append(msgs[1].Buffers, []byte{3})
	msgs[2].Buffers = append(msgs[2].Buffers, []byte{4})
	b.putSendMessagesUsed(&msgs, 2)
	if len(msgs[0].Buffers) != 0 || len(msgs[0].OOB) != 0 || msgs[0].N != 0 || msgs[0].Addr != nil {
		t.Fatal("used message 0 was not fully reset")
	}
	if len(msgs[1].Buffers) != 0 || len(msgs[1].OOB) != 0 {
		t.Fatal("used message 1 was not fully reset")
	}
	if cap(msgs[0].Buffers) != udpSegmentMaxDatagrams {
		t.Fatalf("Buffers cap = %d, want reuse of %d", cap(msgs[0].Buffers), udpSegmentMaxDatagrams)
	}
	if len(msgs[2].Buffers) != 1 {
		t.Fatal("unused message 2 should not be cleared")
	}
}

func TestSO_RXQ_OVFLEnabledAndParsed(t *testing.T) {
	b := newLinuxBind(false)
	defer b.Close()
	if _, _, err := b.Open(0); err != nil {
		t.Fatalf("Open: %v", err)
	}
	if b.ipv4 == nil {
		t.Skip("no ipv4 socket")
	}
	rc, err := b.ipv4.SyscallConn()
	if err != nil {
		t.Fatalf("SyscallConn: %v", err)
	}
	enabled := 0
	var sockErr error
	if err := rc.Control(func(fd uintptr) {
		enabled, sockErr = syscall.GetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_RXQ_OVFL)
	}); err != nil {
		t.Fatalf("Control: %v", err)
	}
	if sockErr != nil {
		t.Fatalf("GetsockoptInt(SO_RXQ_OVFL): %v", sockErr)
	}
	if enabled != 1 {
		t.Fatalf("SO_RXQ_OVFL = %d, want 1", enabled)
	}

	oob := append(testPktinfo4Cmsg([4]byte{10, 0, 0, 5}), testRXQOverflowCmsg(42)...)
	got, ok, err := getRXQOverflow(oob)
	if err != nil || !ok || got != 42 {
		t.Fatalf("getRXQOverflow = (%d,%v,%v), want (42,true,nil)", got, ok, err)
	}
	if _, ok, err := getRXQOverflow(testPktinfo4Cmsg([4]byte{10, 0, 0, 5})); err != nil || ok {
		t.Fatalf("missing overflow cmsg: ok=%v err=%v, want false/nil", ok, err)
	}
}

func TestRXOverflowTrackerWrapAndReset(t *testing.T) {
	var tr rxOverflowTracker
	tr.observe(5)
	tr.observe(5)
	tr.observe(12)
	if got := tr.total.Load(); got != 12 {
		t.Fatalf("total = %d, want 12", got)
	}
	// Simulate a 32-bit counter wrap.
	tr.observe(2)
	prev, cur := uint32(12), uint32(2)
	want := uint64(12) + uint64(cur-prev)
	if got := tr.total.Load(); got != want {
		t.Fatalf("total after wrap = %d, want %d", got, want)
	}
	tr.reset()
	if tr.total.Load() != 0 || tr.last.Load() != 0 {
		t.Fatal("reset did not clear tracker")
	}
}

func BenchmarkCoalesceMessagesIovecJumbo8920(bench *testing.B) {
	addr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 51820}
	ep := &linuxEndpoint{AddrPort: netip.MustParseAddrPort("127.0.0.1:51820")}
	in := testBufs(7, 8920)
	msgs := newTestSendMsgs()
	bench.ReportAllocs()
	for i := 0; i < bench.N; i++ {
		for j := range msgs {
			msgs[j].Buffers = msgs[j].Buffers[:0]
			msgs[j].OOB = msgs[j].OOB[:0]
		}
		_ = coalesceMessagesIovec(addr, ep, in, msgs)
	}
}

func BenchmarkReceiveIPBatch64(bench *testing.B) {
	b := newLinuxBind(false)
	const batch = 64
	bufs := make([][]byte, conn.IdealBatchSize)
	for i := range bufs {
		bufs[i] = make([]byte, 2048)
	}
	sizes := make([]int, conn.IdealBatchSize)
	eps := make([]conn.Endpoint, conn.IdealBatchSize)
	udpAddr := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 9), Port: 51820}
	oob := append(testPktinfo4Cmsg([4]byte{10, 1, 2, 3}), testRXQOverflowCmsg(1)...)
	reader := &fakeBatchReader{n: batch, payload: make([]byte, 128), addr: udpAddr, oob: oob}
	bench.ReportAllocs()
	for i := 0; i < bench.N; i++ {
		if _, err := b.receiveIPWithOverflow(reader, false, &b.rxOverflow4, bufs, sizes, eps); err != nil {
			bench.Fatal(err)
		}
	}
}

func TestGSOEqualTailKernelGate(t *testing.T) {
	cases := []struct {
		major, minor, patch int
		want                bool
	}{
		{7, 0, 0, true},
		{7, 0, 99, true},
		{7, 1, 4, true},
		{7, 1, 5, false},
		{7, 2, 0, false},
		{6, 17, 0, false},
		{7, 2, 12, false},
	}
	for _, c := range cases {
		if got := gsoEqualTailNeeded(c.major, c.minor, c.patch); got != c.want {
			t.Errorf("gsoEqualTailNeeded(%d.%d.%d) = %v, want %v", c.major, c.minor, c.patch, got, c.want)
		}
	}
	pm, pn, pp := parseLinuxKernelVersion("7.2.12-orbstack-00394-gbecdd6130068")
	if pm != 7 || pn != 2 || pp != 12 {
		t.Errorf("parseLinuxKernelVersion = %d.%d.%d, want 7.2.12", pm, pn, pp)
	}
}
