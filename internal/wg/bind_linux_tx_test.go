//go:build linux

package wg

import (
	"net/netip"
	"os"
	"sync"
	"testing"

	"golang.zx2c4.com/wireguard/conn"
)

func TestParseUDPOffloadEnv(t *testing.T) {
	cases := []struct {
		value string
		want  bool
	}{
		{"0", false},
		{"1", true},
		{"", true},
		{"true", true},
		{"off", true},
		{"00", true},
		{" 0", true},
	}
	for _, c := range cases {
		if got := parseUDPOffloadEnv(c.value); got != c.want {
			t.Errorf("parseUDPOffloadEnv(%q) = %v, want %v", c.value, got, c.want)
		}
	}
}

func TestUDPOffloadEnabledEnv(t *testing.T) {
	const name = "WOOBEAT_UDP_TEST_SWITCH"
	if old, ok := os.LookupEnv(name); ok {
		t.Cleanup(func() { _ = os.Setenv(name, old) })
	} else {
		t.Cleanup(func() { _ = os.Unsetenv(name) })
	}

	if err := os.Unsetenv(name); err != nil {
		t.Fatalf("Unsetenv: %v", err)
	}
	if !udpOffloadEnabled(name) {
		t.Fatal("unset switch should keep behavior enabled")
	}

	t.Setenv(name, "0")
	if udpOffloadEnabled(name) {
		t.Fatal("\"0\" should disable")
	}
	t.Setenv(name, "1")
	if !udpOffloadEnabled(name) {
		t.Fatal("\"1\" should enable")
	}
	t.Setenv(name, "bogus")
	if !udpOffloadEnabled(name) {
		t.Fatal("invalid value should keep behavior enabled")
	}
}

func TestUDPGSOEnvDisablesTXOffloadAndSends(t *testing.T) {
	for _, allowConnect := range []bool{false, true} {
		name := "unconnected"
		if allowConnect {
			name = "connected"
		}
		t.Run(name, func(t *testing.T) {
			t.Setenv(envUDPGSO, "0")

			srv := newLinuxBind(false)
			defer srv.Close()
			srvFns, srvPort, err := srv.Open(0)
			if err != nil {
				t.Skipf("server Open unavailable: %v", err)
			}

			cli := newLinuxBind(allowConnect)
			defer cli.Close()
			if _, _, err := cli.Open(0); err != nil {
				t.Fatalf("cli.Open: %v", err)
			}
			if cli.ipv4 != nil && cli.ipv4TxOffload {
				t.Fatal("ipv4TxOffload = true with WOOBEAT_UDP_GSO=0")
			}
			if cli.ipv6 != nil && cli.ipv6TxOffload {
				t.Fatal("ipv6TxOffload = true with WOOBEAT_UDP_GSO=0")
			}
			if st := cli.state.Load(); st.ipv4TxOffload || st.ipv6TxOffload {
				t.Fatal("published state still advertises TX offload with WOOBEAT_UDP_GSO=0")
			}

			ep, err := cli.ParseEndpoint(netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), srvPort).String())
			if err != nil {
				t.Fatalf("ParseEndpoint: %v", err)
			}

			gotCh := make(chan int, 1)
			go func() {
				bufs := make([][]byte, conn.IdealBatchSize)
				for i := range bufs {
					bufs[i] = make([]byte, 2048)
				}
				sizes := make([]int, conn.IdealBatchSize)
				eps := make([]conn.Endpoint, conn.IdealBatchSize)
				got := 0
				for got < 2 {
					n, err := srvFns[0](bufs, sizes, eps)
					if err != nil {
						gotCh <- -1
						return
					}
					got += n
				}
				gotCh <- got
			}()

			p1 := make([]byte, 128)
			p2 := make([]byte, 128)
			copy(p1, "no-gso-1")
			copy(p2, "no-gso-2")
			if err := cli.Send([][]byte{p1, p2}, ep); err != nil {
				t.Fatalf("Send with WOOBEAT_UDP_GSO=0: %v", err)
			}
			if got := <-gotCh; got != 2 {
				t.Fatalf("server received %d, want 2", got)
			}
		})
	}
}

// TestLinuxEndpointClearSrcRace guards the src lock against a route-listener
// ClearSrc racing with TX control-message construction or SrcIP reads.
func TestLinuxEndpointClearSrcRace(t *testing.T) {
	ep := &linuxEndpoint{}
	getSrcFromControl(testPktinfo4Cmsg([4]byte{10, 1, 2, 3}), ep)
	oob := make([]byte, 0, stickyControlSize)

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 500; i++ {
			ep.ClearSrc()
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 500; i++ {
			oob = oob[:0]
			setSrcControl(&oob, ep)
			_ = ep.SrcIP()
			_ = ep.SrcToString()
		}
	}()
	wg.Wait()
}
