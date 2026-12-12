package wg

import (
	"bytes"
	"os"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/tun"
)

func TestCoalescingTUNPassthrough(t *testing.T) {
	// Devices already reporting BatchSize >= target (e.g. Linux TUN 128)
	// must be returned unwrapped.
	big := newBatchFakeTUN("tun-big", 1420, 16, 16)
	defer big.Close()
	if got := wrapCoalescingTUN(big, 16, 0); got != big {
		t.Fatalf("expected unwrapped device when inner.BatchSize()=%d >= 16", big.BatchSize())
	}

	raw := newFakeTUN("tun-one", 1420)
	defer raw.Close()
	if got := wrapCoalescingTUN(raw, 1, 0); got != raw {
		t.Fatalf("expected unwrapped device when batchSize=1")
	}
}

func TestCoalescingTUNDrainFakeTUN(t *testing.T) {
	raw := newFakeTUNWithCap("tun-c", 1420, 16, 16)
	defer raw.Close()

	wrapped := wrapCoalescingTUN(raw, 4, 0)
	if wrapped.BatchSize() != 4 {
		t.Fatalf("BatchSize = %d, want 4", wrapped.BatchSize())
	}

	// Single queued packet returns immediately with n=1 and no blocking.
	raw.inject([]byte("pkt0"))
	bufs := make([][]byte, 4)
	sizes := make([]int, 4)
	for i := range bufs {
		bufs[i] = make([]byte, 128)
	}
	start := time.Now()
	n, err := wrapped.Read(bufs, sizes, 16)
	if err != nil {
		t.Fatalf("single Read: %v", err)
	}
	if n != 1 || string(bufs[0][16:16+sizes[0]]) != "pkt0" {
		t.Fatalf("got n=%d payload=%q, want 1/pkt0", n, bufs[0][16:16+sizes[0]])
	}
	if elapsed := time.Since(start); elapsed > 50*time.Millisecond {
		t.Fatalf("single Read blocked too long: %v", elapsed)
	}

	// Burst of 3 queued packets coalesces into one Read returning 3.
	raw.inject([]byte("a"))
	raw.inject([]byte("bb"))
	raw.inject([]byte("ccc"))
	n, err = wrapped.Read(bufs, sizes, 16)
	if err != nil {
		t.Fatalf("burst Read: %v", err)
	}
	if n != 3 {
		t.Fatalf("burst Read n=%d, want 3", n)
	}
	want := []string{"a", "bb", "ccc"}
	for i, w := range want {
		if got := string(bufs[i][16 : 16+sizes[i]]); got != w {
			t.Fatalf("buf[%d]=%q, want %q", i, got, w)
		}
	}
}

type pipeTUN struct {
	r, w   *os.File
	events chan tun.Event
}

func (p *pipeTUN) File() *os.File           { return p.r }
func (p *pipeTUN) MTU() (int, error)        { return 1420, nil }
func (p *pipeTUN) Name() (string, error)    { return "pipe-tun", nil }
func (p *pipeTUN) Events() <-chan tun.Event { return p.events }
func (p *pipeTUN) BatchSize() int           { return 1 }
func (p *pipeTUN) Close() error             { _ = p.w.Close(); return p.r.Close() }
func (p *pipeTUN) Write(bufs [][]byte, offset int) (int, error) {
	return len(bufs), nil
}
func (p *pipeTUN) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	// Fixed 4-byte records so stream pipe behaves like framed datagrams.
	n, err := p.r.Read(bufs[0][offset : offset+4])
	if err != nil {
		return 0, err
	}
	sizes[0] = n
	return 1, nil
}

func TestCoalescingTUNFileDeadlinePath(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	pt := &pipeTUN{r: r, w: w, events: make(chan tun.Event, 1)}
	defer pt.Close()

	wrapped := wrapCoalescingTUN(pt, 2, 0)
	bufs := [][]byte{make([]byte, 64), make([]byte, 64)}
	sizes := make([]int, 2)

	// 1) One frame ready -> returns 1 immediately without hanging.
	if _, err := w.Write([]byte("1111")); err != nil {
		t.Fatalf("write 1: %v", err)
	}
	n, err := wrapped.Read(bufs, sizes, 16)
	if err != nil {
		t.Fatalf("file Read 1: %v", err)
	}
	if n != 1 || !bytes.Equal(bufs[0][16:16+sizes[0]], []byte("1111")) {
		t.Fatalf("got n=%d data=%q, want 1/1111", n, bufs[0][16:16+sizes[0]])
	}

	// 2) Two frames ready -> coalesces both in one Read.
	if _, err := w.Write([]byte("22223333")); err != nil {
		t.Fatalf("write 2: %v", err)
	}
	n, err = wrapped.Read(bufs, sizes, 16)
	if err != nil {
		t.Fatalf("file Read 2: %v", err)
	}
	if n != 2 {
		t.Fatalf("got n=%d, want 2", n)
	}
	if !bytes.Equal(bufs[0][16:16+sizes[0]], []byte("2222")) ||
		!bytes.Equal(bufs[1][16:16+sizes[1]], []byte("3333")) {
		t.Fatalf("unexpected payloads: %q %q", bufs[0][16:16+sizes[0]], bufs[1][16:16+sizes[1]])
	}

	// 3) Blocking Read after deadline reset still blocks until data arrives.
	done := make(chan int, 1)
	go func() {
		n, err := wrapped.Read(bufs, sizes, 16)
		if err != nil {
			done <- -1
			return
		}
		done <- n
	}()
	time.Sleep(15 * time.Millisecond)
	select {
	case got := <-done:
		t.Fatalf("Read returned early with %d before write (deadline was not cleared)", got)
	default:
	}
	if _, err := w.Write([]byte("4444")); err != nil {
		t.Fatalf("write 4: %v", err)
	}
	select {
	case got := <-done:
		if got != 1 {
			t.Fatalf("post-reset Read returned %d, want 1", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("post-reset Read timed out")
	}
}
