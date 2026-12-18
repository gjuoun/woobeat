//go:build linux

package wg

import (
	"fmt"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/conn"
)

func w3ReadN(fn conn.ReceiveFunc, want int) <-chan int {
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

func w3IPv6RecvFunc(b *linuxBind, fns []conn.ReceiveFunc) conn.ReceiveFunc {
	idx := 0
	if b.ipv4 != nil {
		idx++
	}
	if idx >= len(fns) {
		return nil
	}
	return fns[idx]
}

func TestConnected6LoopbackSendReceiveFallbackAndClose(t *testing.T) {
	srv1 := newLinuxBind(false)
	defer srv1.Close()
	srv1Fns, srv1Port, err := srv1.Open(0)
	if err != nil {
		t.Skipf("srv1.Open unavailable: %v", err)
	}
	if srv1.ipv6 == nil {
		t.Skip("ipv6 socket unavailable")
	}

	srv2 := newLinuxBind(false)
	defer srv2.Close()
	srv2Fns, srv2Port, err := srv2.Open(0)
	if err != nil {
		t.Fatalf("srv2.Open: %v", err)
	}
	if srv2.ipv6 == nil {
		t.Skip("ipv6 socket unavailable")
	}

	cli := newLinuxBind(true)
	closed := false
	defer func() {
		if !closed {
			_ = cli.Close()
		}
	}()
	cliFns, cliPort, err := cli.Open(0)
	if err != nil {
		t.Fatalf("cli.Open: %v", err)
	}
	if cli.ipv6 == nil {
		t.Skip("ipv6 socket unavailable")
	}
	srv1V6 := w3IPv6RecvFunc(srv1, srv1Fns)
	srv2V6 := w3IPv6RecvFunc(srv2, srv2Fns)
	cliV6 := w3IPv6RecvFunc(cli, cliFns)
	if srv1V6 == nil || srv2V6 == nil || cliV6 == nil {
		t.Skip("ipv6 receive func unavailable")
	}

	loopback := netip.MustParseAddr("::1")
	target1 := netip.AddrPortFrom(loopback, srv1Port)
	ep1, err := cli.ParseEndpoint(target1.String())
	if err != nil {
		t.Fatalf("ParseEndpoint target1: %v", err)
	}

	// Connected v6 send: different payload sizes avoid equal-tail GSO sentinel.
	p1 := make([]byte, 128)
	p2 := make([]byte, 127)
	copy(p1, "connected6-1")
	copy(p2, "connected6-2")
	r1 := w3ReadN(srv1V6, 2)
	if err := cli.Send([][]byte{p1, p2}, ep1); err != nil {
		t.Fatalf("Send to srv1 over connected6: %v", err)
	}
	if got := <-r1; got != 2 {
		t.Fatalf("srv1 received %d, want 2", got)
	}
	st := cli.state.Load()
	if st.connected6 != target1 {
		t.Fatalf("published connected6 = %v, want %v", st.connected6, target1)
	}
	if st.connected4.IsValid() {
		t.Fatalf("connected4 = %v, want invalid", st.connected4)
	}
	if st.connectDisabled || st.connectDisabled6 {
		t.Fatalf("connectDisabled=%v connectDisabled6=%v, want false/false", st.connectDisabled, st.connectDisabled6)
	}

	// Reply from srv1 exercises receive on the connected v6 socket.
	epCli, err := srv1.ParseEndpoint(netip.AddrPortFrom(loopback, cliPort).String())
	if err != nil {
		t.Fatalf("ParseEndpoint cli: %v", err)
	}
	rReply := w3ReadN(cliV6, 1)
	if err := srv1.Send([][]byte{[]byte("reply-from-srv1")}, epCli); err != nil {
		t.Fatalf("srv1 reply: %v", err)
	}
	if got := <-rReply; got != 1 {
		t.Fatalf("cli received %d from connected6 peer, want 1", got)
	}

	// Destination change must AF_UNSPEC-disconnect and permanently fall back
	// for IPv6 while leaving IPv4 connect state untouched.
	target2 := netip.AddrPortFrom(loopback, srv2Port)
	ep2, err := cli.ParseEndpoint(target2.String())
	if err != nil {
		t.Fatalf("ParseEndpoint target2: %v", err)
	}
	r2 := w3ReadN(srv2V6, 1)
	if err := cli.Send([][]byte{p1}, ep2); err != nil {
		t.Fatalf("Send to srv2 after destination change: %v", err)
	}
	if got := <-r2; got != 1 {
		t.Fatalf("srv2 received %d, want 1", got)
	}
	st = cli.state.Load()
	if st.connected6.IsValid() {
		t.Fatalf("connected6 = %v after destination change, want invalid", st.connected6)
	}
	if !st.connectDisabled6 {
		t.Fatal("connectDisabled6 = false after destination change, want true")
	}
	if st.connectDisabled {
		t.Fatal("IPv4 connectDisabled = true after IPv6 destination change")
	}
	if st.connected4.IsValid() {
		t.Fatalf("connected4 = %v, want invalid", st.connected4)
	}

	// Subsequent send keeps working on the unconnected fallback path.
	r2b := w3ReadN(srv2V6, 1)
	if err := cli.Send([][]byte{p2}, ep2); err != nil {
		t.Fatalf("Send to srv2 via fallback: %v", err)
	}
	if got := <-r2b; got != 1 {
		t.Fatalf("srv2 fallback received %d, want 1", got)
	}

	if err := cli.Close(); err != nil {
		t.Fatalf("cli.Close: %v", err)
	}
	closed = true
	st = cli.state.Load()
	if st.connected6.IsValid() || st.connected4.IsValid() || st.connectDisabled || st.connectDisabled6 {
		t.Fatalf("state after Close: connected6=%v connected4=%v connectDisabled=%v connectDisabled6=%v, want all reset",
			st.connected6, st.connected4, st.connectDisabled, st.connectDisabled6)
	}
}

func TestEnsureConnected6RejectsMappedNonV6AndBadZone(t *testing.T) {
	b := newLinuxBind(true)
	targets := []netip.AddrPort{
		netip.MustParseAddrPort("192.0.2.1:51820"),
		netip.MustParseAddrPort("[::ffff:192.0.2.1]:51820"),
		netip.MustParseAddrPort("[fe80::1%no_such_if0]:51820"),
	}
	for _, target := range targets {
		if b.ensureConnected6(target) {
			t.Errorf("ensureConnected6(%v) = true, want false", target)
		}
		st := b.state.Load()
		if st.connected6.IsValid() {
			t.Errorf("connected6 = %v after rejecting %v, want invalid", st.connected6, target)
		}
		if st.connectDisabled6 {
			t.Errorf("connectDisabled6 = true after rejecting %v, want false", target)
		}
	}

	zoneCases := []struct {
		zone string
		id   uint32
		ok   bool
	}{
		{"", 0, true},
		{"7", 7, true},
		{"no_such_if0", 0, false},
	}
	for _, c := range zoneCases {
		id, ok := netipZoneScopeID(c.zone)
		if ok != c.ok || (ok && id != c.id) {
			t.Errorf("netipZoneScopeID(%q) = (%d,%v), want (%d,%v)", c.zone, id, ok, c.id, c.ok)
		}
	}
}

func w3ArmEP(ep *linuxEndpoint, control []byte) {
	ep.srcMu.Lock()
	ep.src = append(ep.srcBuf[:0], control...)
	ep.srcMu.Unlock()
}

func w3MustParseEndpoint(t *testing.T, b *linuxBind, s string) *linuxEndpoint {
	t.Helper()
	e, err := b.ParseEndpoint(s)
	if err != nil {
		t.Fatalf("ParseEndpoint(%q): %v", s, err)
	}
	le, ok := e.(*linuxEndpoint)
	if !ok {
		t.Fatalf("ParseEndpoint(%q) type = %T, want *linuxEndpoint", s, e)
	}
	return le
}

func w3Pktinfo6Cmsg(addr [16]byte) []byte {
	b := make([]byte, unix.CmsgSpace(unix.SizeofInet6Pktinfo))
	hdr := (*unix.Cmsghdr)(unsafe.Pointer(&b[0]))
	hdr.Level = unix.IPPROTO_IPV6
	hdr.Type = unix.IPV6_PKTINFO
	hdr.SetLen(unix.CmsgLen(unix.SizeofInet6Pktinfo))
	info := (*unix.Inet6Pktinfo)(unsafe.Pointer(&b[unix.CmsgLen(0)]))
	info.Addr = addr
	return b
}

type w3FakeEndpoint struct{ dst string }

func (e w3FakeEndpoint) ClearSrc()           {}
func (e w3FakeEndpoint) SrcToString() string { return "" }
func (e w3FakeEndpoint) DstToString() string { return e.dst }
func (e w3FakeEndpoint) DstToBytes() []byte  { return nil }
func (e w3FakeEndpoint) DstIP() netip.Addr   { return netip.Addr{} }
func (e w3FakeEndpoint) SrcIP() netip.Addr   { return netip.Addr{} }

func TestUnregisterEndpointSelectiveClear(t *testing.T) {
	b := newLinuxBind(false)
	ep1 := w3MustParseEndpoint(t, b, "10.0.0.1:51820")
	ep2 := w3MustParseEndpoint(t, b, "192.0.2.2:51820")
	ep6 := w3MustParseEndpoint(t, b, "[2001:db8::1]:51820")

	p4 := testPktinfo4Cmsg([4]byte{10, 9, 0, 1})
	src6 := netip.MustParseAddr("2001:db8::99")
	p6 := w3Pktinfo6Cmsg(src6.As16())
	src4 := netip.MustParseAddr("10.9.0.1")

	w3ArmEP(ep1, p4)
	w3ArmEP(ep2, p4)
	w3ArmEP(ep6, p6)

	b.UnregisterEndpoint(ep2)
	b.UnregisterEndpoint(ep2) // idempotent
	b.UnregisterEndpoint(nil)
	b.UnregisterEndpoint(&linuxEndpoint{AddrPort: netip.MustParseAddrPort("198.51.100.1:1")})

	b.clearRegisteredEndpointSrc()
	if ep1.SrcIP().IsValid() {
		t.Fatalf("ep1 SrcIP = %v after clear, want invalid", ep1.SrcIP())
	}
	if ep6.SrcIP().IsValid() {
		t.Fatalf("ep6 SrcIP = %v after clear, want invalid", ep6.SrcIP())
	}
	if got := ep2.SrcIP(); got != src4 {
		t.Fatalf("unregistered ep2 SrcIP = %v after clear, want preserved %v", got, src4)
	}

	// Address-based fallback removes a peer endpoint represented by a foreign
	// conn.Endpoint implementation (e.g. UAPI endpoint string bridge).
	ep3 := w3MustParseEndpoint(t, b, "198.51.100.3:51820")
	w3ArmEP(ep3, p4)
	b.UnregisterEndpoint(w3FakeEndpoint{dst: "198.51.100.3:51820"})
	b.clearRegisteredEndpointSrc()
	if got := ep3.SrcIP(); got != src4 {
		t.Fatalf("address-unregistered ep3 SrcIP = %v after clear, want preserved %v", got, src4)
	}
}

func TestClearRegisteredEndpointSrcScope(t *testing.T) {
	b := newLinuxBind(false)
	ep4a := w3MustParseEndpoint(t, b, "10.0.0.5:51820")
	ep4b := w3MustParseEndpoint(t, b, "192.0.2.9:51820")
	ep6a := w3MustParseEndpoint(t, b, "[2001:db8::1]:51820")
	ep6b := w3MustParseEndpoint(t, b, "[2001:db9::1]:51820")

	p4 := testPktinfo4Cmsg([4]byte{10, 9, 0, 1})
	src4 := netip.MustParseAddr("10.9.0.1")
	src6 := netip.MustParseAddr("2001:db8::99")
	p6 := w3Pktinfo6Cmsg(src6.As16())
	armAll := func() {
		w3ArmEP(ep4a, p4)
		w3ArmEP(ep4b, p4)
		w3ArmEP(ep6a, p6)
		w3ArmEP(ep6b, p6)
	}
	assertSrc := func(label string, ep *linuxEndpoint, want netip.Addr) {
		t.Helper()
		if got := ep.SrcIP(); got != want {
			t.Fatalf("%s: SrcIP = %v, want %v", label, got, want)
		}
	}
	noSrc := netip.Addr{}

	armAll()
	b.clearRegisteredEndpointSrcScope(srcClearScope{})
	assertSrc("empty scope ep4a", ep4a, src4)
	assertSrc("empty scope ep4b", ep4b, src4)
	assertSrc("empty scope ep6a", ep6a, src6)
	assertSrc("empty scope ep6b", ep6b, src6)

	armAll()
	b.clearRegisteredEndpointSrcScope(srcClearScope{all4: true})
	assertSrc("all4 ep4a", ep4a, noSrc)
	assertSrc("all4 ep4b", ep4b, noSrc)
	assertSrc("all4 ep6a", ep6a, src6)
	assertSrc("all4 ep6b", ep6b, src6)

	armAll()
	b.clearRegisteredEndpointSrcScope(srcClearScope{all6: true})
	assertSrc("all6 ep4a", ep4a, src4)
	assertSrc("all6 ep4b", ep4b, src4)
	assertSrc("all6 ep6a", ep6a, noSrc)
	assertSrc("all6 ep6b", ep6b, noSrc)

	armAll()
	b.clearRegisteredEndpointSrcScope(srcClearScope{
		v4Prefixes: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24")},
	})
	assertSrc("v4 prefix ep4a", ep4a, noSrc)
	assertSrc("v4 prefix ep4b", ep4b, src4)
	assertSrc("v4 prefix ep6a", ep6a, src6)
	assertSrc("v4 prefix ep6b", ep6b, src6)

	armAll()
	b.clearRegisteredEndpointSrcScope(srcClearScope{
		v6Prefixes: []netip.Prefix{netip.MustParsePrefix("2001:db8::/32")},
	})
	assertSrc("v6 prefix ep4a", ep4a, src4)
	assertSrc("v6 prefix ep4b", ep4b, src4)
	assertSrc("v6 prefix ep6a", ep6a, noSrc)
	assertSrc("v6 prefix ep6b", ep6b, src6)

	armAll()
	b.clearRegisteredEndpointSrcScope(srcClearScope{
		v4Prefixes: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24")},
		v6Prefixes: []netip.Prefix{netip.MustParsePrefix("2001:db8::/32")},
	})
	assertSrc("mixed prefix ep4a", ep4a, noSrc)
	assertSrc("mixed prefix ep4b", ep4b, src4)
	assertSrc("mixed prefix ep6a", ep6a, noSrc)
	assertSrc("mixed prefix ep6b", ep6b, src6)
}

func TestEndpointRegistryConcurrentUnregisterAndClear(t *testing.T) {
	b := newLinuxBind(false)
	const n = 16
	eps := make([]*linuxEndpoint, n)
	p4 := testPktinfo4Cmsg([4]byte{10, 9, 0, 1})
	src6 := netip.MustParseAddr("2001:db8::99")
	p6 := w3Pktinfo6Cmsg(src6.As16())
	for i := range eps {
		if i%2 == 0 {
			eps[i] = w3MustParseEndpoint(t, b, fmt.Sprintf("10.0.%d.1:51820", i))
		} else {
			eps[i] = w3MustParseEndpoint(t, b, fmt.Sprintf("[2001:db8::%x]:51820", i+1))
		}
	}

	var wg sync.WaitGroup
	for i, ep := range eps {
		control := p4
		if i%2 == 1 {
			control = p6
		}
		w3ArmEP(ep, control)

		wg.Add(3)
		go func() {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				b.UnregisterEndpoint(ep)
			}
		}()
		go func() {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				b.clearRegisteredEndpointSrc()
				b.clearRegisteredEndpointSrcScope(srcClearScope{
					v4Prefixes: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")},
				})
			}
		}()
		go func() {
			defer wg.Done()
			oob := make([]byte, 0, stickyControlSize)
			for j := 0; j < 200; j++ {
				oob = oob[:0]
				setSrcControl(&oob, ep)
				_ = ep.SrcIP()
				ep.ClearSrc()
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for j := 0; j < 200; j++ {
			e, err := b.ParseEndpoint(fmt.Sprintf("198.51.100.%d:51820", j%200+1))
			if err == nil {
				b.UnregisterEndpoint(e)
			}
		}
	}()
	wg.Wait()

	w3ArmEP(eps[0], p4)
	b.clearRegisteredEndpointSrc()
	if got := eps[0].SrcIP(); got != netip.MustParseAddr("10.9.0.1") {
		t.Fatalf("unregistered endpoint SrcIP = %v after clear, want preserved", got)
	}
}

func w3RouteAttr(typ uint16, payload []byte) []byte {
	b := make([]byte, unix.SizeofRtAttr+len(payload))
	attr := (*unix.RtAttr)(unsafe.Pointer(&b[0]))
	attr.Type = typ
	attr.Len = uint16(len(b))
	copy(b[unix.SizeofRtAttr:], payload)
	return b
}

func w3RouteMsgRawAttrs(typ uint16, family uint8, dstLen int, attrs []byte) []byte {
	var rt unix.RtMsg
	rt.Family = family
	rt.Dst_len = uint8(dstLen)
	payload := append(unsafe.Slice((*byte)(unsafe.Pointer(&rt)), unix.SizeofRtMsg), attrs...)
	return testNetlinkMsg(typ, payload)
}

func w3RouteMsg(typ uint16, family uint8, dstLen int, dst []byte) []byte {
	var attrs []byte
	if dst != nil {
		attrs = w3RouteAttr(unix.RTA_DST, dst)
	}
	return w3RouteMsgRawAttrs(typ, family, dstLen, attrs)
}

func w3AddrMsg(typ uint16, family uint8) []byte {
	var ifa unix.IfAddrmsg
	ifa.Family = family
	return testNetlinkMsg(typ, unsafe.Slice((*byte)(unsafe.Pointer(&ifa)), unix.SizeofIfAddrmsg))
}

func w3LinkMsg(typ uint16) []byte {
	var ifi unix.IfInfomsg
	return testNetlinkMsg(typ, unsafe.Slice((*byte)(unsafe.Pointer(&ifi)), unix.SizeofIfInfomsg))
}

func w3PrefixBytes(t *testing.T, p string) []byte {
	t.Helper()
	pf := netip.MustParsePrefix(p)
	if pf.Addr().Is4() {
		a := pf.Addr().As4()
		return a[:]
	}
	a := pf.Addr().As16()
	return a[:]
}

type w3ScopeWant struct {
	all4 bool
	all6 bool
	v4   []string
	v6   []string
}

func w3CheckScope(t *testing.T, got srcClearScope, want w3ScopeWant) {
	t.Helper()
	if got.all4 != want.all4 || got.all6 != want.all6 {
		t.Fatalf("scope all4=%v all6=%v, want all4=%v all6=%v", got.all4, got.all6, want.all4, want.all6)
	}
	gotV4 := make([]string, 0, len(got.v4Prefixes))
	for _, p := range got.v4Prefixes {
		gotV4 = append(gotV4, p.String())
	}
	gotV6 := make([]string, 0, len(got.v6Prefixes))
	for _, p := range got.v6Prefixes {
		gotV6 = append(gotV6, p.String())
	}
	if !slices.Equal(gotV4, want.v4) {
		t.Fatalf("scope v4 prefixes = %v, want %v", gotV4, want.v4)
	}
	if !slices.Equal(gotV6, want.v6) {
		t.Fatalf("scope v6 prefixes = %v, want %v", gotV6, want.v6)
	}
}

func TestNetlinkBufferSrcClearScope(t *testing.T) {
	shortHdr := make([]byte, unix.SizeofNlMsghdr)
	(*unix.NlMsghdr)(unsafe.Pointer(&shortHdr[0])).Len = unix.SizeofNlMsghdr - 1
	(*unix.NlMsghdr)(unsafe.Pointer(&shortHdr[0])).Type = unix.RTM_NEWROUTE

	longHdr := make([]byte, unix.SizeofNlMsghdr)
	(*unix.NlMsghdr)(unsafe.Pointer(&longHdr[0])).Len = uint32(len(longHdr) + 64)
	(*unix.NlMsghdr)(unsafe.Pointer(&longHdr[0])).Type = unix.RTM_NEWROUTE

	badAttrLen := make([]byte, unix.SizeofRtAttr)
	badAttr := (*unix.RtAttr)(unsafe.Pointer(&badAttrLen[0]))
	badAttr.Type = unix.RTA_DST
	badAttr.Len = 8 // claims payload but buffer only has header

	tinyAttrLen := make([]byte, unix.SizeofRtAttr)
	tinyAttr := (*unix.RtAttr)(unsafe.Pointer(&tinyAttrLen[0]))
	tinyAttr.Type = unix.RTA_DST
	tinyAttr.Len = 2

	unrelated := testNetlinkMsg(unix.RTM_NEWNEIGH, []byte{1, 2, 3})
	partial := testNetlinkMsg(unix.RTM_NEWROUTE, nil)[:unix.SizeofNlMsghdr-2]
	v4PrefixMsg := w3RouteMsg(unix.RTM_NEWROUTE, unix.AF_INET, 24, w3PrefixBytes(t, "10.0.0.0/24"))
	v6PrefixMsg := w3RouteMsg(unix.RTM_NEWROUTE, unix.AF_INET6, 32, w3PrefixBytes(t, "2001:db8::/32"))

	cases := []struct {
		name string
		buf  []byte
		want w3ScopeWant
	}{
		{
			name: "empty",
			want: w3ScopeWant{},
		},
		{
			name: "short buffer",
			buf:  make([]byte, unix.SizeofNlMsghdr-1),
			want: w3ScopeWant{},
		},
		{
			name: "v4 route new default",
			buf:  w3RouteMsg(unix.RTM_NEWROUTE, unix.AF_INET, 0, nil),
			want: w3ScopeWant{all4: true},
		},
		{
			name: "v4 route del default",
			buf:  w3RouteMsg(unix.RTM_DELROUTE, unix.AF_INET, 0, nil),
			want: w3ScopeWant{all4: true},
		},
		{
			name: "v6 route new default",
			buf:  w3RouteMsg(unix.RTM_NEWROUTE, unix.AF_INET6, 0, nil),
			want: w3ScopeWant{all6: true},
		},
		{
			name: "v6 route del default",
			buf:  w3RouteMsg(unix.RTM_DELROUTE, unix.AF_INET6, 0, nil),
			want: w3ScopeWant{all6: true},
		},
		{
			name: "v4 route prefix",
			buf:  w3RouteMsg(unix.RTM_NEWROUTE, unix.AF_INET, 24, w3PrefixBytes(t, "10.0.0.0/24")),
			want: w3ScopeWant{v4: []string{"10.0.0.0/24"}},
		},
		{
			name: "v4 route host",
			buf:  w3RouteMsg(unix.RTM_DELROUTE, unix.AF_INET, 32, w3PrefixBytes(t, "192.0.2.5/32")),
			want: w3ScopeWant{v4: []string{"192.0.2.5/32"}},
		},
		{
			name: "v6 route prefix",
			buf:  w3RouteMsg(unix.RTM_NEWROUTE, unix.AF_INET6, 32, w3PrefixBytes(t, "2001:db8::/32")),
			want: w3ScopeWant{v6: []string{"2001:db8::/32"}},
		},
		{
			name: "v6 route host",
			buf:  w3RouteMsg(unix.RTM_NEWROUTE, unix.AF_INET6, 128, w3PrefixBytes(t, "2001:db8::5/128")),
			want: w3ScopeWant{v6: []string{"2001:db8::5/128"}},
		},
		{
			name: "v4 addr new",
			buf:  w3AddrMsg(unix.RTM_NEWADDR, unix.AF_INET),
			want: w3ScopeWant{all4: true},
		},
		{
			name: "v4 addr del",
			buf:  w3AddrMsg(unix.RTM_DELADDR, unix.AF_INET),
			want: w3ScopeWant{all4: true},
		},
		{
			name: "v6 addr new",
			buf:  w3AddrMsg(unix.RTM_NEWADDR, unix.AF_INET6),
			want: w3ScopeWant{all6: true},
		},
		{
			name: "v6 addr del",
			buf:  w3AddrMsg(unix.RTM_DELADDR, unix.AF_INET6),
			want: w3ScopeWant{all6: true},
		},
		{
			name: "v4/v6 addr unknown family",
			buf:  w3AddrMsg(unix.RTM_NEWADDR, unix.AF_UNSPEC),
			want: w3ScopeWant{all4: true, all6: true},
		},
		{
			name: "link new",
			buf:  w3LinkMsg(unix.RTM_NEWLINK),
			want: w3ScopeWant{all4: true, all6: true},
		},
		{
			name: "link del",
			buf:  w3LinkMsg(unix.RTM_DELLINK),
			want: w3ScopeWant{all4: true, all6: true},
		},
		{
			name: "route family unspecified",
			buf:  w3RouteMsg(unix.RTM_NEWROUTE, unix.AF_UNSPEC, 0, nil),
			want: w3ScopeWant{all4: true, all6: true},
		},
		{
			name: "route payload truncated",
			buf:  testNetlinkMsg(unix.RTM_NEWROUTE, []byte{1, 2, 3, 4}),
			want: w3ScopeWant{all4: true, all6: true},
		},
		{
			name: "addr payload truncated",
			buf:  testNetlinkMsg(unix.RTM_NEWADDR, []byte{1, 2, 3, 4}),
			want: w3ScopeWant{all4: true, all6: true},
		},
		{
			name: "link payload truncated",
			buf:  testNetlinkMsg(unix.RTM_NEWLINK, []byte{1, 2, 3, 4}),
			want: w3ScopeWant{all4: true, all6: true},
		},
		{
			name: "v4 route dst_len too large",
			buf:  w3RouteMsgRawAttrs(unix.RTM_NEWROUTE, unix.AF_INET, 33, nil),
			want: w3ScopeWant{all4: true},
		},
		{
			name: "v6 route dst_len too large",
			buf:  w3RouteMsgRawAttrs(unix.RTM_NEWROUTE, unix.AF_INET6, 129, nil),
			want: w3ScopeWant{all6: true},
		},
		{
			name: "v4 route missing RTA_DST",
			buf:  w3RouteMsg(unix.RTM_NEWROUTE, unix.AF_INET, 24, nil),
			want: w3ScopeWant{all4: true},
		},
		{
			name: "v6 route missing RTA_DST",
			buf:  w3RouteMsg(unix.RTM_NEWROUTE, unix.AF_INET6, 64, nil),
			want: w3ScopeWant{all6: true},
		},
		{
			name: "v4 route attr points past end",
			buf:  w3RouteMsgRawAttrs(unix.RTM_NEWROUTE, unix.AF_INET, 24, badAttrLen),
			want: w3ScopeWant{all4: true},
		},
		{
			name: "v4 route attr len below header",
			buf:  w3RouteMsgRawAttrs(unix.RTM_NEWROUTE, unix.AF_INET, 24, tinyAttrLen),
			want: w3ScopeWant{all4: true},
		},
		{
			name: "v4 route other attr without RTA_DST",
			buf:  w3RouteMsgRawAttrs(unix.RTM_NEWROUTE, unix.AF_INET, 24, w3RouteAttr(unix.RTA_OIF, []byte{1, 2, 3, 4})),
			want: w3ScopeWant{all4: true},
		},
		{
			name: "unrelated message",
			buf:  appendNetlinkMsg(nil, unrelated),
			want: w3ScopeWant{},
		},
		{
			name: "invalid short header",
			buf:  shortHdr,
			want: w3ScopeWant{},
		},
		{
			name: "invalid long header",
			buf:  longHdr,
			want: w3ScopeWant{},
		},
		{
			name: "trailing partial after unrelated",
			buf:  append(appendNetlinkMsg(nil, unrelated), partial...),
			want: w3ScopeWant{},
		},
		{
			name: "batch v4 and v6 prefixes",
			buf:  appendNetlinkMsg(appendNetlinkMsg(nil, v4PrefixMsg), v6PrefixMsg),
			want: w3ScopeWant{
				v4: []string{"10.0.0.0/24"},
				v6: []string{"2001:db8::/32"},
			},
		},
		{
			name: "batch v4 prefix then v4 default",
			buf:  appendNetlinkMsg(appendNetlinkMsg(nil, v4PrefixMsg), w3RouteMsg(unix.RTM_DELROUTE, unix.AF_INET, 0, nil)),
			want: w3ScopeWant{all4: true},
		},
		{
			name: "batch v6 addr and v4 default",
			buf: appendNetlinkMsg(
				appendNetlinkMsg(nil, w3AddrMsg(unix.RTM_DELADDR, unix.AF_INET6)),
				w3RouteMsg(unix.RTM_NEWROUTE, unix.AF_INET, 0, nil),
			),
			want: w3ScopeWant{all4: true, all6: true},
		},
		{
			name: "batch unrelated then v6 prefix",
			buf:  appendNetlinkMsg(appendNetlinkMsg(nil, unrelated), v6PrefixMsg),
			want: w3ScopeWant{v6: []string{"2001:db8::/32"}},
		},
		{
			name: "batch v4 prefix then malformed header",
			buf:  append(appendNetlinkMsg(nil, v4PrefixMsg), shortHdr...),
			want: w3ScopeWant{v4: []string{"10.0.0.0/24"}},
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			scope := netlinkBufferSrcClearScope(c.buf)
			w3CheckScope(t, scope, c.want)
			if got, want := netlinkBufferRequiresSrcClear(c.buf), scope.requiresClear(); got != want {
				t.Fatalf("netlinkBufferRequiresSrcClear = %v, want %v", got, want)
			}
		})
	}
}
