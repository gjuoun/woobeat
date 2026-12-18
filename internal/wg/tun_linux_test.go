//go:build linux

package wg

import (
	"testing"

	"golang.zx2c4.com/wireguard/conn"

	"woobeat/internal/config"
)

func TestParseTunDrainEnv(t *testing.T) {
	cases := []struct {
		name  string
		value string
		want  int
	}{
		{name: "unset", value: "", want: defaultLinuxCoalesceBatchSize},
		{name: "one", value: "1", want: 1},
		{name: "default", value: "16", want: 16},
		{name: "override", value: "32", want: 32},
		{name: "ideal", value: "128", want: 128},
		{name: "zero", value: "0", want: defaultLinuxCoalesceBatchSize},
		{name: "negative", value: "-4", want: defaultLinuxCoalesceBatchSize},
		{name: "non-numeric", value: "abc", want: defaultLinuxCoalesceBatchSize},
		{name: "trailing-junk", value: "12x", want: defaultLinuxCoalesceBatchSize},
		{name: "space", value: " ", want: defaultLinuxCoalesceBatchSize},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := parseTunDrainEnv(tc.value); got != tc.want {
				t.Fatalf("parseTunDrainEnv(%q) = %d, want %d", tc.value, got, tc.want)
			}
		})
	}
}

func TestLinuxCoalesceBatchSizeEnv(t *testing.T) {
	t.Setenv(envTunDrain, "32")
	if got := linuxCoalesceBatchSize(); got != 32 {
		t.Fatalf("linuxCoalesceBatchSize() with %s=32 = %d, want 32", envTunDrain, got)
	}
	raw := newFakeTUN("tun-drain-env", config.DefaultMTU.Int())
	defer raw.Close()
	wrapped := wrapCoalescingTUNForced(raw, linuxCoalesceBatchSize(), 0)
	c, ok := wrapped.(*coalescingTUN)
	if !ok {
		t.Fatalf("wrapCoalescingTUNForced returned %T, want *coalescingTUN", wrapped)
	}
	if c.drainSize != 32 {
		t.Fatalf("drainSize = %d, want 32", c.drainSize)
	}
	if c.batchSize != 32 {
		t.Fatalf("batchSize = %d, want 32", c.batchSize)
	}

	t.Setenv(envTunDrain, "not-a-number")
	if got := linuxCoalesceBatchSize(); got != defaultLinuxCoalesceBatchSize {
		t.Fatalf("linuxCoalesceBatchSize() with invalid env = %d, want %d", got, defaultLinuxCoalesceBatchSize)
	}
}

func TestDeviceRetainsLinuxBindOverflowGetter(t *testing.T) {
	priv, _ := genKey(t)
	conf := &config.Config{PrivateKey: priv, MTU: config.DefaultMTU}
	tdev := newFakeTUN("tun-retain-bind", conf.MTU.Int())
	d, err := New(conf, tdev)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer d.Close()

	b, ok := d.bind.(*linuxBind)
	if !ok || b == nil {
		t.Fatalf("Device.bind = %T, want *linuxBind", d.bind)
	}
	if got := d.RXQueueOverflows(); got != 0 {
		t.Fatalf("fresh Device.RXQueueOverflows = %d, want 0", got)
	}
	b.rxOverflow4.total.Store(5)
	b.rxOverflow6.total.Store(7)
	if got := d.RXQueueOverflows(); got != 12 {
		t.Fatalf("Device.RXQueueOverflows = %d, want 12 (bind getter = %d)", got, b.RXQueueOverflows())
	}
	if got := (&Device{}).RXQueueOverflows(); got != 0 {
		t.Fatalf("zero Device.RXQueueOverflows = %d, want 0", got)
	}
}

// fakeOverflowBind satisfies conn.Bind so it can replace Device.bind in tests;
// only RXQueueOverflows is exercised.
type fakeOverflowBind struct {
	overflows uint64
}

func (f *fakeOverflowBind) Open(uint16) ([]conn.ReceiveFunc, uint16, error) { return nil, 0, nil }
func (f *fakeOverflowBind) Close() error                                    { return nil }
func (f *fakeOverflowBind) SetMark(uint32) error                            { return nil }
func (f *fakeOverflowBind) Send([][]byte, conn.Endpoint) error              { return nil }
func (f *fakeOverflowBind) ParseEndpoint(string) (conn.Endpoint, error)     { return nil, nil }
func (f *fakeOverflowBind) BatchSize() int                                  { return 1 }
func (f *fakeOverflowBind) RXQueueOverflows() uint64                        { return f.overflows }

func TestUserspaceCarrierStatusRXOverflows(t *testing.T) {
	priv, _ := genKey(t)
	conf := &config.Config{PrivateKey: priv, MTU: config.DefaultMTU}
	tdev := newFakeTUN("tun-status-overflow", conf.MTU.Int())
	d, err := New(conf, tdev)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer d.Close()

	bind := &fakeOverflowBind{overflows: 42}
	d.bind = bind
	u := newUserspaceCarrier("tun-status-overflow", tdev, d)
	st, err := u.Status()
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	if st.RXOverflows != 42 {
		t.Fatalf("Status.RXOverflows = %d, want 42", st.RXOverflows)
	}
	if st.Carrier != config.CarrierUserspace {
		t.Fatalf("Status.Carrier = %q, want userspace", st.Carrier)
	}

	bind.overflows = 77
	st, err = u.Status()
	if err != nil {
		t.Fatalf("Status after overflow change: %v", err)
	}
	if st.RXOverflows != 77 {
		t.Fatalf("Status.RXOverflows = %d, want 77", st.RXOverflows)
	}
}
