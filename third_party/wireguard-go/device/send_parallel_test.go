/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.
 */

package device

import (
	"bytes"
	"crypto/cipher"
	"encoding/binary"
	"net/netip"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/tun"
)

type sendTestEndpoint struct{}

func (sendTestEndpoint) ClearSrc()           {}
func (sendTestEndpoint) SrcToString() string { return "127.0.0.1:1" }
func (sendTestEndpoint) DstToString() string { return "127.0.0.1:2" }
func (sendTestEndpoint) DstToBytes() []byte  { return []byte{127, 0, 0, 1, 0, 2} }
func (sendTestEndpoint) DstIP() netip.Addr   { return netip.AddrFrom4([4]byte{127, 0, 0, 1}) }
func (sendTestEndpoint) SrcIP() netip.Addr   { return netip.Addr{} }

type sendTestBind struct {
	mu        sync.Mutex
	sends     [][][]byte
	batchSize int
	closed    atomic.Bool
}

func newSendTestBind(batchSize int) *sendTestBind {
	return &sendTestBind{batchSize: batchSize}
}

func (b *sendTestBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	return nil, 0, nil
}

func (b *sendTestBind) Close() error {
	b.closed.Store(true)
	return nil
}

func (b *sendTestBind) SetMark(mark uint32) error { return nil }

func (b *sendTestBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	batch := make([][]byte, len(bufs))
	for i, buf := range bufs {
		batch[i] = append([]byte(nil), buf...)
	}
	b.sends = append(b.sends, batch)
	return nil
}

func (b *sendTestBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	return sendTestEndpoint{}, nil
}

func (b *sendTestBind) BatchSize() int { return b.batchSize }

func (b *sendTestBind) snapshot() ([][][]byte, int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	sends := make([][][]byte, len(b.sends))
	total := 0
	for i, batch := range b.sends {
		sends[i] = make([][]byte, len(batch))
		for j, pkt := range batch {
			sends[i][j] = append([]byte(nil), pkt...)
			total++
		}
	}
	return sends, total
}

type sendTestTUN struct {
	mtu       int
	batchSize int
	events    chan tun.Event
	closed    chan struct{}
	closeOnce sync.Once
}

func newSendTestTUN(mtu, batchSize int) *sendTestTUN {
	return &sendTestTUN{
		mtu:       mtu,
		batchSize: batchSize,
		events:    make(chan tun.Event),
		closed:    make(chan struct{}),
	}
}

func (t *sendTestTUN) File() *os.File { return nil }

func (t *sendTestTUN) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	<-t.closed
	return 0, os.ErrClosed
}

func (t *sendTestTUN) Write(bufs [][]byte, offset int) (int, error) {
	return len(bufs), nil
}

func (t *sendTestTUN) MTU() (int, error)     { return t.mtu, nil }
func (t *sendTestTUN) Name() (string, error) { return "sendtest", nil }
func (t *sendTestTUN) Events() <-chan tun.Event {
	return t.events
}
func (t *sendTestTUN) Close() error {
	t.closeOnce.Do(func() {
		close(t.closed)
		close(t.events)
	})
	return nil
}
func (t *sendTestTUN) BatchSize() int { return t.batchSize }

type sendTestEnv struct {
	device *Device
	peer   *Peer
	bind   *sendTestBind
	inner  cipher.AEAD
}

func newTestAEAD(t *testing.T) cipher.AEAD {
	t.Helper()
	key := make([]byte, chacha20poly1305.KeySize)
	for i := range key {
		key[i] = byte(i + 1)
	}
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		t.Fatalf("chacha20poly1305.New: %v", err)
	}
	return aead
}

func newSendTestEnv(t *testing.T, bind *sendTestBind, sendAEAD cipher.AEAD, inner cipher.AEAD, remoteIndex uint32) *sendTestEnv {
	t.Helper()
	tunDev := newSendTestTUN(DefaultMTU, 1)
	device := NewDevice(tunDev, bind, NewLogger(LogLevelSilent, "sendtest: "))
	t.Cleanup(device.Close)

	var pk NoisePublicKey
	pk[0] = 0x42
	peer, err := device.NewPeer(pk)
	if err != nil {
		t.Fatalf("NewPeer: %v", err)
	}
	peer.endpoint.Lock()
	peer.endpoint.val = sendTestEndpoint{}
	peer.endpoint.Unlock()

	kp := &Keypair{
		send:        sendAEAD,
		remoteIndex: remoteIndex,
		created:     time.Now(),
	}
	peer.keypairs.Lock()
	peer.keypairs.current = kp
	peer.keypairs.Unlock()

	if err := device.Up(); err != nil {
		t.Fatalf("device.Up: %v", err)
	}
	return &sendTestEnv{device: device, peer: peer, bind: bind, inner: inner}
}

func waitFor(t *testing.T, timeout time.Duration, cond func() bool, what string) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(time.Millisecond)
	}
}

func testPayload(tag byte, size int) []byte {
	p := make([]byte, size)
	for i := range p {
		p[i] = tag ^ byte(i)
	}
	return p
}

func stageTestPayloads(t *testing.T, env *sendTestEnv, payloads [][]byte) {
	t.Helper()
	container := env.device.GetOutboundElementsContainer()
	for _, payload := range payloads {
		elem := env.device.NewOutboundElement()
		n := copy(elem.buffer[MessageTransportHeaderSize:], payload)
		elem.packet = elem.buffer[MessageTransportHeaderSize : MessageTransportHeaderSize+n]
		container.elems = append(container.elems, elem)
	}
	env.peer.StagePackets(container)
	env.peer.SendStagedPackets()
}

func decryptTransport(t *testing.T, aead cipher.AEAD, raw []byte) (uint64, []byte) {
	t.Helper()
	if len(raw) < MessageTransportHeaderSize+aead.Overhead() {
		t.Fatalf("transport packet too short: %d", len(raw))
	}
	header := raw[:MessageTransportHeaderSize]
	if got := binary.LittleEndian.Uint32(header[0:4]); got != MessageTransportType {
		t.Fatalf("transport type = %d, want %d", got, MessageTransportType)
	}
	nonce := binary.LittleEndian.Uint64(header[8:16])
	var nonceBuf [chacha20poly1305.NonceSize]byte
	binary.LittleEndian.PutUint64(nonceBuf[4:], nonce)
	plaintext, err := aead.Open(nil, nonceBuf[:], raw[MessageTransportHeaderSize:], nil)
	if err != nil {
		t.Fatalf("Open nonce %d: %v", nonce, err)
	}
	return nonce, plaintext
}

func checkTransportOrder(t *testing.T, aead cipher.AEAD, sends [][][]byte, payloads [][]byte, remoteIndex uint32) {
	t.Helper()
	idx := 0
	for _, batch := range sends {
		for _, raw := range batch {
			if idx >= len(payloads) {
				t.Fatalf("extra transport packet %d", idx)
			}
			nonce, plaintext := decryptTransport(t, aead, raw)
			if nonce != uint64(idx) {
				t.Fatalf("packet %d: nonce = %d, want %d", idx, nonce, idx)
			}
			if got := binary.LittleEndian.Uint32(raw[4:8]); got != remoteIndex {
				t.Fatalf("packet %d: receiver index = %#x, want %#x", idx, got, remoteIndex)
			}
			want := payloads[idx]
			if len(plaintext) < len(want) || !bytes.Equal(plaintext[:len(want)], want) {
				t.Fatalf("packet %d: plaintext does not match payload", idx)
			}
			for _, b := range plaintext[len(want):] {
				if b != 0 {
					t.Fatalf("packet %d: non-zero padding byte %d", idx, b)
				}
			}
			idx++
		}
	}
	if idx != len(payloads) {
		t.Fatalf("received %d transport packets, want %d", idx, len(payloads))
	}
}

func TestSendPipelineOrderAndNonce(t *testing.T) {
	inner := newTestAEAD(t)
	bind := newSendTestBind(128)
	const remoteIndex = 0x01020304
	env := newSendTestEnv(t, bind, inner, inner, remoteIndex)

	var payloads [][]byte
	batchSizes := []int{4, 3, 5}
	sizes := []int{32, 48, 64, 16, 40}
	id := byte(1)
	for _, n := range batchSizes {
		batch := make([][]byte, 0, n)
		for j := 0; j < n; j++ {
			p := testPayload(id, sizes[int(id-1)%len(sizes)])
			payloads = append(payloads, p)
			batch = append(batch, p)
			id++
		}
		stageTestPayloads(t, env, batch)
	}

	waitFor(t, 3*time.Second, func() bool {
		_, total := bind.snapshot()
		return total >= len(payloads)
	}, "all staged packets to be sent")
	sends, total := bind.snapshot()
	if total != len(payloads) {
		t.Fatalf("sent %d packets, want %d", total, len(payloads))
	}
	checkTransportOrder(t, inner, sends, payloads, remoteIndex)
}

type parallelAEAD struct {
	cipher.AEAD
	active    atomic.Int32
	maxActive atomic.Int32
	want      int32
	release   chan struct{}
	once      sync.Once
	sealed    atomic.Int32
}

func (a *parallelAEAD) Seal(dst, nonce, plaintext, additionalData []byte) []byte {
	a.sealed.Add(1)
	n := a.active.Add(1)
	for {
		m := a.maxActive.Load()
		if n <= m || a.maxActive.CompareAndSwap(m, n) {
			break
		}
	}
	if n < a.want {
		select {
		case <-a.release:
		case <-time.After(3 * time.Second):
		}
	} else if n == a.want {
		a.once.Do(func() { close(a.release) })
	}
	out := a.AEAD.Seal(dst, nonce, plaintext, additionalData)
	a.active.Add(-1)
	return out
}

func TestSendParallelEncryption(t *testing.T) {
	if runtime.NumCPU() < 2 {
		t.Skip("needs at least two CPUs for parallel encryption")
	}
	oldProcs := runtime.GOMAXPROCS(runtime.NumCPU())
	defer runtime.GOMAXPROCS(oldProcs)

	const elems = 8
	want := 4
	if runtime.NumCPU() < want {
		want = runtime.NumCPU()
	}
	if elems < want {
		want = elems
	}
	inner := newTestAEAD(t)
	pa := &parallelAEAD{AEAD: inner, want: int32(want), release: make(chan struct{})}
	bind := newSendTestBind(128)
	const remoteIndex = 7
	env := newSendTestEnv(t, bind, pa, inner, remoteIndex)

	payloads := make([][]byte, elems)
	for i := range payloads {
		payloads[i] = testPayload(byte(i+1), 32)
	}
	stageTestPayloads(t, env, payloads)

	waitFor(t, 5*time.Second, func() bool {
		_, total := bind.snapshot()
		return total >= len(payloads)
	}, "all parallel-encrypted packets to be sent")

	if got := int(pa.maxActive.Load()); got < want {
		t.Fatalf("max concurrent Seal calls = %d, want >= %d", got, want)
	}
	if got := int(pa.sealed.Load()); got != elems {
		t.Fatalf("Seal called %d times, want %d", got, elems)
	}
	sends, total := bind.snapshot()
	if total != elems {
		t.Fatalf("sent %d packets, want %d", total, elems)
	}
	checkTransportOrder(t, inner, sends, payloads, remoteIndex)
}

type blockingAEAD struct {
	cipher.AEAD
	blockTag  byte
	started   chan struct{}
	release   chan struct{}
	startOnce sync.Once
	completed atomic.Int32
	sealed    atomic.Int32
}

func (a *blockingAEAD) Seal(dst, nonce, plaintext, additionalData []byte) []byte {
	a.sealed.Add(1)
	if len(plaintext) > 0 && plaintext[0] == a.blockTag {
		a.startOnce.Do(func() { close(a.started) })
		<-a.release
	}
	out := a.AEAD.Seal(dst, nonce, plaintext, additionalData)
	a.completed.Add(1)
	return out
}

func TestSendWaitsForWholeContainer(t *testing.T) {
	if runtime.NumCPU() < 2 {
		t.Skip("needs at least two CPUs for parallel encryption")
	}
	oldProcs := runtime.GOMAXPROCS(runtime.NumCPU())
	defer runtime.GOMAXPROCS(oldProcs)

	const (
		elems    = 6
		blockTag = 2
	)
	inner := newTestAEAD(t)
	ba := &blockingAEAD{
		AEAD:     inner,
		blockTag: blockTag,
		started:  make(chan struct{}),
		release:  make(chan struct{}),
	}
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(ba.release) }) }
	t.Cleanup(release)

	bind := newSendTestBind(128)
	const remoteIndex = 9
	env := newSendTestEnv(t, bind, ba, inner, remoteIndex)

	payloads := make([][]byte, elems)
	for i := range payloads {
		payloads[i] = testPayload(byte(i), 32)
	}
	stageTestPayloads(t, env, payloads)

	select {
	case <-ba.started:
	case <-time.After(3 * time.Second):
		t.Fatal("blocked element never started sealing")
	}
	waitFor(t, 3*time.Second, func() bool {
		return ba.completed.Load() == elems-1
	}, "other container elements to finish sealing")
	if _, total := bind.snapshot(); total != 0 {
		t.Fatalf("sender transmitted %d packets before the whole container was encrypted", total)
	}

	release()
	waitFor(t, 3*time.Second, func() bool {
		_, total := bind.snapshot()
		return total >= elems
	}, "all packets after unblocking")
	sends, total := bind.snapshot()
	if total != elems {
		t.Fatalf("sent %d packets, want %d", total, elems)
	}
	if got := int(ba.sealed.Load()); got != elems {
		t.Fatalf("Seal called %d times, want %d", got, elems)
	}
	checkTransportOrder(t, inner, sends, payloads, remoteIndex)
}

func newRawOutboundContainer(device *Device, payloads [][]byte) *QueueOutboundElementsContainer {
	container := device.GetOutboundElementsContainer()
	for _, payload := range payloads {
		elem := device.NewOutboundElement()
		n := copy(elem.buffer[MessageTransportHeaderSize:], payload)
		elem.packet = elem.buffer[MessageTransportHeaderSize : MessageTransportHeaderSize+n]
		container.elems = append(container.elems, elem)
	}
	return container
}

func TestSequentialSenderMergesReadyContainers(t *testing.T) {
	inner := newTestAEAD(t)
	bind := newSendTestBind(4) // bounds one merged SendBuffers batch to 4 packets
	env := newSendTestEnv(t, bind, inner, inner, 1)

	// Three ready containers of two packets each: the sender should merge the
	// first two (4 packets, the batch cap) and send the third separately.
	payloads := make([][]byte, 6)
	for i := range payloads {
		payloads[i] = testPayload(byte(i+1), 40)
	}
	c1 := newRawOutboundContainer(env.device, payloads[0:2])
	c2 := newRawOutboundContainer(env.device, payloads[2:4])
	c3 := newRawOutboundContainer(env.device, payloads[4:6])
	c1.Lock()
	c2.Lock()
	c3.Lock()
	env.peer.queue.outbound.c <- c1
	env.peer.queue.outbound.c <- c2
	env.peer.queue.outbound.c <- c3
	c3.Unlock()
	c2.Unlock()
	c1.Unlock()

	waitFor(t, 3*time.Second, func() bool {
		_, total := bind.snapshot()
		return total >= 6
	}, "merged packets to be sent")
	time.Sleep(20 * time.Millisecond)
	sends, total := bind.snapshot()
	if total != 6 {
		t.Fatalf("sent %d packets, want 6", total)
	}
	if len(sends) != 2 || len(sends[0]) != 4 || len(sends[1]) != 2 {
		t.Fatalf("unexpected merged batches: total sends=%d lens=%v", len(sends), batchLens(sends))
	}
	idx := 0
	for _, batch := range sends {
		for _, raw := range batch {
			if !bytes.Equal(raw, payloads[idx]) {
				t.Fatalf("packet %d out of order or corrupted", idx)
			}
			idx++
		}
	}

	// A not-yet-ready next container must not delay the ready head container.
	c4 := newRawOutboundContainer(env.device, payloads[0:2])
	c5 := newRawOutboundContainer(env.device, payloads[2:4])
	c4.Lock()
	c5.Lock()
	env.peer.queue.outbound.c <- c4
	env.peer.queue.outbound.c <- c5
	c4.Unlock()

	waitFor(t, 3*time.Second, func() bool {
		_, total := bind.snapshot()
		return total >= 8
	}, "ready head container to be sent while next is locked")
	time.Sleep(20 * time.Millisecond)
	sends, total = bind.snapshot()
	if total != 8 || len(sends) != 3 || len(sends[2]) != 2 {
		t.Fatalf("sender waited for locked next container: total=%d lens=%v", total, batchLens(sends))
	}
	for i, raw := range sends[2] {
		if !bytes.Equal(raw, payloads[i]) {
			t.Fatalf("head packet %d out of order", i)
		}
	}

	c5.Unlock()
	waitFor(t, 3*time.Second, func() bool {
		_, total := bind.snapshot()
		return total >= 10
	}, "pending container to be sent after unlock")
	time.Sleep(20 * time.Millisecond)
	sends, total = bind.snapshot()
	if total != 10 || len(sends) != 4 || len(sends[3]) != 2 {
		t.Fatalf("pending container not sent once ready: total=%d lens=%v", total, batchLens(sends))
	}
	for i, raw := range sends[3] {
		if !bytes.Equal(raw, payloads[2+i]) {
			t.Fatalf("pending packet %d out of order", i)
		}
	}
}

func batchLens(sends [][][]byte) []int {
	lens := make([]int, len(sends))
	for i := range sends {
		lens[i] = len(sends[i])
	}
	return lens
}

func TestSendCloseCleanup(t *testing.T) {
	baseline := runtime.NumGoroutine()
	inner := newTestAEAD(t)
	ba := &blockingAEAD{
		AEAD:     inner,
		blockTag: 3,
		started:  make(chan struct{}),
		release:  make(chan struct{}),
	}
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(ba.release) }) }
	t.Cleanup(release)

	bind := newSendTestBind(128)
	env := newSendTestEnv(t, bind, ba, inner, 11)
	payloads := make([][]byte, 4)
	for i := range payloads {
		payloads[i] = testPayload(byte(i), 32)
	}
	stageTestPayloads(t, env, payloads)

	select {
	case <-ba.started:
	case <-time.After(3 * time.Second):
		t.Fatal("blocked element never started sealing")
	}

	closed := make(chan struct{})
	go func() {
		env.device.Close()
		close(closed)
	}()
	select {
	case <-closed:
		t.Fatal("Device.Close returned before in-flight encryption finished")
	case <-time.After(50 * time.Millisecond):
	}

	release()
	select {
	case <-closed:
	case <-time.After(3 * time.Second):
		t.Fatal("Device.Close did not finish after encryption unblocked")
	}
	if !bind.closed.Load() {
		t.Fatal("bind was not closed")
	}
	if !env.device.isClosed() {
		t.Fatal("device is not closed")
	}
	if _, total := bind.snapshot(); total != 0 {
		t.Fatalf("closed device transmitted %d packets", total)
	}

	waitFor(t, 3*time.Second, func() bool {
		return runtime.NumGoroutine() <= baseline
	}, "send pipeline goroutines to exit after Close")
}
