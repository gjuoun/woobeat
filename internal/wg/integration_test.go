package wg

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"woobeat/internal/config"
)

// TestLoopbackTunnelICMPEcho proves handshake *and* data plane without root or
// docker: two embedded devices talk over a real 127.0.0.1 UDP socket, each
// attached to an in-memory TUN. The test injects an ICMP echo request into the
// client TUN, the server TUN answers it, and the reply has to come back out of
// the client TUN with a non-zero handshake timestamp on the client device.
func TestLoopbackTunnelICMPEcho(t *testing.T) {
	srvPriv, srvPub := genKey(t)
	cliPriv, cliPub := genKey(t)
	port := freeUDPPort(t)

	serverConf := &config.Config{
		PrivateKey: srvPriv,
		MTU:        config.DefaultMTU,
		ListenPort: config.Port(port),
		Peers: []config.Peer{{
			PublicKey:  cliPub,
			AllowedIPs: mustPrefixList(t, "10.191.0.2/32"),
		}},
	}
	clientConf := &config.Config{
		PrivateKey: cliPriv,
		MTU:        config.DefaultMTU,
		Peers: []config.Peer{{
			PublicKey:  srvPub,
			Endpoint:   mustEndpoint(t, port),
			AllowedIPs: mustPrefixList(t, "10.191.0.1/32"),
		}},
	}

	serverTUN := newFakeTUN("utun-server", config.DefaultMTU.Int())
	clientTUN := newFakeTUN("utun-client", config.DefaultMTU.Int())

	server, err := New(serverConf, serverTUN)
	if err != nil {
		t.Fatalf("server New: %v", err)
	}
	defer server.Close()
	client, err := New(clientConf, clientTUN)
	if err != nil {
		t.Fatalf("client New: %v", err)
	}
	defer client.Close()

	if err := server.Up(); err != nil {
		t.Fatalf("server Up: %v", err)
	}
	if err := client.Up(); err != nil {
		t.Fatalf("client Up: %v", err)
	}
	defer func() {
		if err := client.Down(); err != nil {
			t.Errorf("client Down: %v", err)
		}
	}()
	defer func() {
		if err := server.Down(); err != nil {
			t.Errorf("server Down: %v", err)
		}
	}()

	// The "server stack": every packet that surfaces on the server tun is echoed
	// back as an ICMP reply, which is what a real peer's kernel would do.
	go func() {
		for {
			select {
			case pkt := <-serverTUN.out:
				reply, ok := echoReply(pkt)
				if !ok {
					continue
				}
				serverTUN.inject(reply)
			case <-serverTUN.closed:
				return
			}
		}
	}()

	const (
		icmpID  = 0x4c42
		icmpSeq = 7
		payload = "woobeat loopback"
	)

	request := icmpEchoRequest(netip.MustParseAddr("10.191.0.2"), netip.MustParseAddr("10.191.0.1"),
		icmpID, icmpSeq, []byte(payload))
	clientTUN.inject(request)

	deadline := time.Now().Add(10 * time.Second)
	var reply []byte
	for time.Now().Before(deadline) {
		pkt := clientTUN.next(t)
		if len(pkt) >= 20 && pkt[9] == 1 { // IPv4, ICMP
			reply = pkt
			break
		}
	}
	if reply == nil {
		t.Fatal("no ICMP packet came back out of the client tun")
	}

	src, dst, icmp, ok := parseIPv4ICMP(reply)
	if !ok {
		t.Fatalf("malformed reply: %x", reply)
	}
	if got := src.String(); got != "10.191.0.1" {
		t.Errorf("reply src = %s, want 10.191.0.1", got)
	}
	if got := dst.String(); got != "10.191.0.2" {
		t.Errorf("reply dst = %s, want 10.191.0.2", got)
	}
	if got := icmp[0]; got != 0 {
		t.Fatalf("ICMP type = %d, want 0 (echo reply)", got)
	}
	if got := int(binary.BigEndian.Uint16(icmp[4:6])); got != icmpID {
		t.Errorf("ICMP id = %#x, want %#x", got, icmpID)
	}
	if got := int(binary.BigEndian.Uint16(icmp[6:8])); got != icmpSeq {
		t.Errorf("ICMP seq = %d, want %d", got, icmpSeq)
	}
	if got := string(icmp[8:]); got != payload {
		t.Errorf("ICMP payload = %q, want %q", got, payload)
	}

	// Handshake proof: the client device recorded a handshake with the server.
	hs := waitForHandshake(t, client)
	if hs == "" {
		t.Fatalf("client IpcGet never showed a handshake:\n%s", mustIpcGet(t, client))
	}
	t.Logf("handshake recorded: %s", hs)
}

func mustEndpoint(t *testing.T, port int) config.Endpoint {
	t.Helper()
	ep, err := config.ParseEndpoint(fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		t.Fatalf("endpoint: %v", err)
	}
	return ep
}

func mustPrefixList(t *testing.T, s string) config.PrefixList {
	t.Helper()
	l, err := config.NewPrefixList([]netip.Prefix{netip.MustParsePrefix(s)})
	if err != nil {
		t.Fatalf("prefix list: %v", err)
	}
	return l
}

func genKey(t *testing.T) (priv, pub config.Key) {
	t.Helper()
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		t.Fatalf("rand: %v", err)
	}
	if err := priv.UnmarshalText([]byte(base64.StdEncoding.EncodeToString(raw))); err != nil {
		t.Fatalf("private key: %v", err)
	}
	pub, err := DerivePublicKey(priv)
	if err != nil {
		t.Fatalf("derive public key: %v", err)
	}
	return priv, pub
}

func freeUDPPort(t *testing.T) int {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve udp port: %v", err)
	}
	addr, ok := conn.LocalAddr().(*net.UDPAddr)
	if !ok {
		t.Fatalf("local addr is %T, want *net.UDPAddr", conn.LocalAddr())
	}
	port := addr.Port
	conn.Close()
	return port
}

func waitForHandshake(t *testing.T, d *Device) string {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		state := mustIpcGet(t, d)
		for _, line := range strings.Split(state, "\n") {
			if strings.HasPrefix(line, "last_handshake_time_sec=") && line != "last_handshake_time_sec=0" {
				return line
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	return ""
}

func mustIpcGet(t *testing.T, d *Device) string {
	t.Helper()
	state, err := d.IpcGet()
	if err != nil {
		t.Fatalf("IpcGet: %v", err)
	}
	return state
}

// icmpEchoRequest builds an IPv4 + ICMP echo request packet.
func icmpEchoRequest(src, dst netip.Addr, id, seq uint16, payload []byte) []byte {
	return icmpPacket(8, src, dst, id, seq, payload)
}

// icmpPacket builds one IPv4 + ICMP message of the given type (8 request, 0 reply).
func icmpPacket(typ uint8, src, dst netip.Addr, id, seq uint16, payload []byte) []byte {
	icmp := make([]byte, 8+len(payload))
	icmp[0] = typ
	icmp[1] = 0
	binary.BigEndian.PutUint16(icmp[4:6], id)
	binary.BigEndian.PutUint16(icmp[6:8], seq)
	copy(icmp[8:], payload)
	binary.BigEndian.PutUint16(icmp[2:4], ipChecksum(icmp))

	ip := make([]byte, 20)
	ip[0] = 0x45
	ip[1] = 0
	binary.BigEndian.PutUint16(ip[2:4], uint16(20+len(icmp)))
	binary.BigEndian.PutUint16(ip[4:6], 0x1234)
	binary.BigEndian.PutUint16(ip[6:8], 0)
	ip[8] = 64
	ip[9] = 1 // ICMP
	s4 := src.As4()
	d4 := dst.As4()
	copy(ip[12:16], s4[:])
	copy(ip[16:20], d4[:])
	binary.BigEndian.PutUint16(ip[10:12], ipChecksum(ip))

	return append(ip, icmp...)
}

// echoReply turns an IPv4 ICMP echo request into the matching echo reply.
func echoReply(pkt []byte) ([]byte, bool) {
	src, dst, icmp, ok := parseIPv4ICMP(pkt)
	if !ok || icmp[0] != 8 {
		return nil, false
	}
	payload := append([]byte(nil), icmp[8:]...)
	return icmpPacket(0, dst, src, binary.BigEndian.Uint16(icmp[4:6]), binary.BigEndian.Uint16(icmp[6:8]), payload), true
}

func parseIPv4ICMP(pkt []byte) (src, dst netip.Addr, icmp []byte, ok bool) {
	if len(pkt) < 20 || pkt[0]>>4 != 4 {
		return netip.Addr{}, netip.Addr{}, nil, false
	}
	ihl := int(pkt[0]&0x0f) * 4
	total := int(binary.BigEndian.Uint16(pkt[2:4]))
	if ihl < 20 || total > len(pkt) || total < ihl+8 || pkt[9] != 1 {
		return netip.Addr{}, netip.Addr{}, nil, false
	}
	src = netip.AddrFrom4([4]byte(pkt[12:16]))
	dst = netip.AddrFrom4([4]byte(pkt[16:20]))
	return src, dst, pkt[ihl:total], true
}

// ipChecksum is the RFC 1071 ones' complement sum; b must have its checksum
// field zeroed.
func ipChecksum(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i : i+2]))
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}
