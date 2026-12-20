//go:build unix

package wg

// Pipelined loopback perf harness (test-only, env-gated by WOOBEAT_PERF).
//
// Methodology and limits (do not quote these numbers as real-TUN numbers):
//   - Two embedded devices (New() construction replicated via newPerfDevice
//     with conn.NewDefaultBind) talk over a real 127.0.0.1 UDP socket, each
//     attached to an in-memory fakeTUN. Traffic is ONE-WAY and PIPELINED:
//     the test goroutine injects a fixed packet count into the client TUN
//     (flow-controlled by the fakeTUN channel depth = WOOBEAT_PERF_INFLIGHT)
//     while a drain goroutine empties the server TUN. This is not the old
//     synchronous ping-pong (~100-124us) and must not be compared to it.
//   - Packet i carries seq i (uint64, big-endian) in its first 8 payload
//     bytes at IP payload offset 28 (20B IPv4 + 8B ICMP). The drain side
//     computes one-way latency as receive-time minus the seq->send-time
//     recorded just before injection, which includes fakeTUN queueing.
//   - Throughput per round = input bytes / (last-receive - first-inject);
//     rounds report the median MiB/s across WOOBEAT_PERF_ROUNDS rounds.
//   - Harness self-pollution: fakeTUN copies every packet twice (inject and
//     Write), the drain goroutine and the seq map live in the measured
//     process, and channel scheduling is part of every number. Step 3's
//     pprof separates harness frames from device frames. Loopback-harness
//     numbers are NOT utun/tun real-device numbers; see the perf report.

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"

	"woobeat/internal/config"
)

type perfResult struct {
	Size            int     `json:"size"`
	PacketsPerRound int     `json:"packets_per_round"`
	Rounds          int     `json:"rounds"`
	Inflight        int     `json:"inflight"`
	Bufsize         int     `json:"bufsize"`
	Batch           int     `json:"batch"`
	InputBytes      int     `json:"input_bytes_per_round"`
	DurationMsMed   float64 `json:"duration_ms_median"`
	MiBSMedian      float64 `json:"mib_s_median"`
	P50US           float64 `json:"p50_us"`
	P95US           float64 `json:"p95_us"`
	Loss            int64   `json:"loss"`
	Sent            int64   `json:"sent"`
	Received        int64   `json:"received"`
}

func perfEnvInt(t *testing.T, name string, def int) int {
	t.Helper()
	v := os.Getenv(name)
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		t.Fatalf("env %s=%q: %v", name, v, err)
	}
	return n
}

// perfBind is the Bind seam for the perf harness. Step 1 always returns the
// production default; Step 4 adds the WOOBEAT_PERF_BUFSIZE test-only branch
// here (perf_bind_test.go). Production New()/device.go stay untouched.
func perfBind(t *testing.T) conn.Bind {
	t.Helper()
	if sz := perfEnvInt(t, "WOOBEAT_PERF_BUFSIZE", 0); sz > 0 {
		return newPerfBufBind(sz)
	}
	return conn.NewDefaultBind()
}

// newPerfDeviceBind mirrors New() with an explicit Bind so the harness can
// select variants without touching production device.go.
func newPerfDeviceBind(t *testing.T, conf *config.Config, tdev tun.Device) (*Device, conn.Bind) {
	t.Helper()
	bind := perfBind(t)
	dev := device.NewDevice(tdev, bind, device.NewLogger(device.LogLevelError, "wg: "))
	if err := dev.IpcSet(UAPIFromConfig(conf)); err != nil {
		dev.Close()
		t.Fatalf("perf device IpcSet: %v", err)
	}
	return &Device{conf: conf, tun: tdev, dev: dev}, bind
}

// perfTUN is the harness view of a fake TUN: a tun.Device plus the
// test-side inject/out accessors both fakes provide.
type perfTUN interface {
	tun.Device
	inject([]byte)
	outChan() <-chan []byte
}

// makePerfTUNs builds the client/server fake TUN pair. WOOBEAT_PERF_BATCH=128
// selects the batch fake (BatchSize 128, read fills queued buffers) on BOTH
// ends, mirroring a Linux real TUN pair; anything else keeps the historic
// 1-batch fakeTUN. batchUsed reports the batch actually in effect.
type wrappedPerfTUN struct {
	tun.Device
	raw *fakeTUN
}

func (w *wrappedPerfTUN) inject(pkt []byte)      { w.raw.inject(pkt) }
func (w *wrappedPerfTUN) outChan() <-chan []byte { return w.raw.outChan() }

func makePerfTUNs(t *testing.T, mtu, inflight, batchSel int) (perfTUN, perfTUN, int) {
	t.Helper()
	if batchSel == 128 {
		client := newBatchFakeTUN("utun-client", mtu, inflight, inflight)
		server := newBatchFakeTUN("utun-server", mtu, inflight, inflight)
		return client, server, 128
	}
	clientRaw := newFakeTUNWithCap("utun-client", mtu, inflight, inflight)
	serverRaw := newFakeTUNWithCap("utun-server", mtu, inflight, inflight)
	if cb := perfEnvInt(t, "WOOBEAT_PERF_COALESCE_BATCH", 0); cb > 1 {
		win := time.Duration(perfEnvInt(t, "WOOBEAT_PERF_COALESCE_US", 0)) * time.Microsecond
		cWrap := wrapCoalescingTUN(clientRaw, cb, win)
		sWrap := wrapCoalescingTUN(serverRaw, cb, win)
		return &wrappedPerfTUN{Device: cWrap, raw: clientRaw}, &wrappedPerfTUN{Device: sWrap, raw: serverRaw}, cWrap.BatchSize()
	}
	return clientRaw, serverRaw, 1
}

func perfPacket(size int, seq uint64) []byte {
	pkt := make([]byte, size)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(size))
	binary.BigEndian.PutUint16(pkt[4:6], 0x1234)
	pkt[8] = 64
	pkt[9] = 1 // ICMP
	s4 := netip.MustParseAddr("10.191.0.2").As4()
	d4 := netip.MustParseAddr("10.191.0.1").As4()
	copy(pkt[12:16], s4[:])
	copy(pkt[16:20], d4[:])
	binary.BigEndian.PutUint16(pkt[10:12], ipChecksum(pkt[:20]))
	icmp := pkt[20:]
	icmp[0] = 8
	binary.BigEndian.PutUint16(icmp[4:6], 0x4c42)
	binary.BigEndian.PutUint16(icmp[6:8], uint16(seq))
	payload := icmp[8:]
	binary.BigEndian.PutUint64(payload[:8], seq)
	for i := 8; i < len(payload); i++ {
		payload[i] = 0xAB
	}
	binary.BigEndian.PutUint16(icmp[2:4], ipChecksum(icmp))
	return pkt
}

func perfMedianFloat(vs []float64) float64 {
	if len(vs) == 0 {
		return 0
	}
	cp := append([]float64(nil), vs...)
	sort.Float64s(cp)
	return cp[len(cp)/2]
}

func perfPercentileUS(ds []time.Duration, p float64) float64 {
	if len(ds) == 0 {
		return 0
	}
	cp := append([]time.Duration(nil), ds...)
	sort.Slice(cp, func(i, j int) bool { return cp[i] < cp[j] })
	idx := int(p * float64(len(cp)-1))
	return float64(cp[idx].Microseconds()) + float64(cp[idx].Nanoseconds()%1000)/1000.0
}

func TestPerfLoopbackBaseline(t *testing.T) {
	if os.Getenv("WOOBEAT_PERF") == "" {
		t.Skip("WOOBEAT_PERF not set: perf harness is env-gated so the normal gate never runs it")
	}
	inflight := perfEnvInt(t, "WOOBEAT_PERF_INFLIGHT", 256)
	if inflight < 16 {
		inflight = 16
	}
	rounds := perfEnvInt(t, "WOOBEAT_PERF_ROUNDS", 5)
	sizes := []int{64, 512, 1200}
	if v := os.Getenv("WOOBEAT_PERF_SIZE"); v != "" {
		one := perfEnvInt(t, "WOOBEAT_PERF_SIZE", 512)
		sizes = []int{one}
	}
	bufsize := perfEnvInt(t, "WOOBEAT_PERF_BUFSIZE", 0)
	batchSel := perfEnvInt(t, "WOOBEAT_PERF_BATCH", 0)

	tunMTU := config.DefaultMTU.Int()
	for _, s := range sizes {
		if s > tunMTU {
			tunMTU = 9000
		}
	}
	srvPriv, srvPub := genKey(t)
	cliPriv, cliPub := genKey(t)
	port := freeUDPPort(t)
	serverConf := &config.Config{
		PrivateKey: srvPriv, MTU: config.DefaultMTU, ListenPort: config.Port(port),
		Peers: []config.Peer{{PublicKey: cliPub, AllowedIPs: mustPrefixList(t, "10.191.0.2/32")}},
	}
	clientConf := &config.Config{
		PrivateKey: cliPriv, MTU: config.DefaultMTU,
		Peers: []config.Peer{{PublicKey: srvPub, Endpoint: mustEndpoint(t, port), AllowedIPs: mustPrefixList(t, "10.191.0.1/32")}},
	}
	clientTUN, serverTUN, batchUsed := makePerfTUNs(t, tunMTU, inflight, batchSel)
	server, serverBind := newPerfDeviceBind(t, serverConf, serverTUN)
	defer server.Close()
	client, clientBind := newPerfDeviceBind(t, clientConf, clientTUN)
	defer client.Close()
	if err := server.Up(); err != nil {
		t.Fatalf("server Up: %v", err)
	}
	defer func() {
		if err := server.Down(); err != nil {
			t.Errorf("server Down: %v", err)
		}
	}()
	if err := client.Up(); err != nil {
		t.Fatalf("client Up: %v", err)
	}
	defer func() {
		if err := client.Down(); err != nil {
			t.Errorf("client Down: %v", err)
		}
	}()

	var mu sync.Mutex
	sentAt := make(map[uint64]time.Time)
	var latencies []time.Duration
	var received atomic.Int64
	done := make(chan struct{})
	defer close(done)
	go func() {
		for {
			select {
			case pkt := <-serverTUN.outChan():
				received.Add(1)
				if len(pkt) < 36 {
					continue
				}
				seq := binary.BigEndian.Uint64(pkt[28:36])
				mu.Lock()
				if at, ok := sentAt[seq]; ok {
					latencies = append(latencies, time.Since(at))
				}
				mu.Unlock()
			case <-done:
				return
			}
		}
	}()

	// Warmup: one packet drives the handshake before any timing.
	clientTUN.inject(perfPacket(512, ^uint64(0)))
	deadline := time.Now().Add(10 * time.Second)
	for received.Load() < 1 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if received.Load() < 1 {
		t.Fatal("warmup packet never arrived at server TUN")
	}
	if hs := waitForHandshake(t, client); hs == "" {
		t.Fatalf("no handshake:\n%s", mustIpcGet(t, client))
	}
	// Effective (post-clamp) socket buffer readback for the Step 4 variant;
	// -1/absent for the default bind. Reports name tiers by this value.
	for _, nb := range []struct {
		name string
		b    conn.Bind
	}{{"client", clientBind}, {"server", serverBind}} {
		if pb, ok := nb.b.(*perfBufBind); ok {
			t.Logf("perf: bufsize requested=%d effective_rcvbuf=%d side=%s", bufsize, pb.EffectiveRCVBUF(), nb.name)
		}
	}

	var outFile *os.File
	if outPath := os.Getenv("WOOBEAT_PERF_OUT"); outPath != "" {
		f, err := os.Create(outPath)
		if err != nil {
			t.Fatalf("create WOOBEAT_PERF_OUT: %v", err)
		}
		defer f.Close()
		outFile = f
	}

	nextSeq := uint64(1)
	for _, size := range sizes {
		packets := (4 << 20) / size
		if packets < 5000 {
			packets = 5000
		}
		if packets > 100000 {
			packets = 100000
		}
		mu.Lock()
		latencies = nil
		mu.Unlock()
		sizeStartRecv := received.Load()
		var sizeSent int64
		var roundDurMs, roundMiBS []float64
		for r := 0; r < rounds; r++ {
			startRecv := received.Load()
			startSeq := nextSeq
			start := time.Now()
			for i := 0; i < packets; i++ {
				seq := nextSeq
				nextSeq++
				mu.Lock()
				sentAt[seq] = time.Now()
				mu.Unlock()
				clientTUN.inject(perfPacket(size, seq))
			}
			sizeSent += int64(packets)
			dl := time.Now().Add(15 * time.Second)
			for received.Load() < startRecv+int64(packets) && time.Now().Before(dl) {
				time.Sleep(2 * time.Millisecond)
			}
			elapsed := time.Since(start)
			roundDurMs = append(roundDurMs, float64(elapsed.Microseconds())/1000.0)
			roundMiBS = append(roundMiBS, float64(packets*size)/elapsed.Seconds()/(1024*1024))
			mu.Lock()
			for s := startSeq; s < nextSeq; s++ {
				delete(sentAt, s)
			}
			mu.Unlock()
		}
		recvForSize := received.Load() - sizeStartRecv
		mu.Lock()
		lats := append([]time.Duration(nil), latencies...)
		mu.Unlock()
		res := perfResult{
			Size: size, PacketsPerRound: packets, Rounds: rounds, Inflight: inflight,
			Bufsize: bufsize, Batch: batchUsed,
			InputBytes:    packets * size,
			DurationMsMed: perfMedianFloat(roundDurMs),
			MiBSMedian:    perfMedianFloat(roundMiBS),
			P50US:         perfPercentileUS(lats, 0.50),
			P95US:         perfPercentileUS(lats, 0.95),
			Loss:          sizeSent - recvForSize, Sent: sizeSent, Received: recvForSize,
		}
		line, err := json.Marshal(res)
		if err != nil {
			t.Fatalf("marshal result: %v", err)
		}
		t.Logf("perf: %s", line)
		if outFile != nil {
			fmt.Fprintln(outFile, string(line))
		}
	}
}
