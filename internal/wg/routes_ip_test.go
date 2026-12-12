package wg

import (
	"errors"
	"net/netip"
	"reflect"
	"strings"
	"testing"
)

// TestIPAddressAndLinkCommands pins the iproute2 argv shape that replaces the
// macOS `ifconfig <iface> inet <a> <a> netmask <hex> up` pair.
func TestIPAddressAndLinkCommands(t *testing.T) {
	rec := newRecorder()
	r := rec.runner()
	if err := r.SetIPAddress("woobeat", netip.MustParsePrefix("10.191.0.2/24")); err != nil {
		t.Fatalf("SetIPAddress: %v", err)
	}
	if err := r.LinkUp("woobeat"); err != nil {
		t.Fatalf("LinkUp: %v", err)
	}
	want := [][]string{
		{"ip", "address", "add", "10.191.0.2/24", "dev", "woobeat"},
		{"ip", "link", "set", "dev", "woobeat", "up"},
	}
	if !reflect.DeepEqual(rec.cmds, want) {
		t.Errorf("commands = %v, want %v", rec.cmds, want)
	}
	for _, line := range []string{
		"run: ip address add 10.191.0.2/24 dev woobeat",
		"run: ip link set dev woobeat up",
	} {
		if !strings.Contains(rec.out.String(), line) {
			t.Errorf("audit log %q does not contain %q", rec.out.String(), line)
		}
	}
}

// TestIPRouteCommands pins the add/del pair. The prefix is masked before it
// reaches the argv, the same normalization the macOS AddRoute does.
func TestIPRouteCommands(t *testing.T) {
	rec := newRecorder()
	r := rec.runner()
	if err := r.AddIPRoute("woobeat", netip.MustParsePrefix("198.18.77.9/24")); err != nil {
		t.Fatalf("AddIPRoute: %v", err)
	}
	if err := r.DeleteIPRoute("woobeat", netip.MustParsePrefix("198.18.77.0/24")); err != nil {
		t.Fatalf("DeleteIPRoute: %v", err)
	}
	want := [][]string{
		{"ip", "route", "add", "198.18.77.0/24", "dev", "woobeat"},
		{"ip", "route", "del", "198.18.77.0/24", "dev", "woobeat"},
	}
	if !reflect.DeepEqual(rec.cmds, want) {
		t.Errorf("commands = %v, want %v", rec.cmds, want)
	}
	if !strings.Contains(rec.out.String(), "run: ip route add 198.18.77.0/24 dev woobeat") {
		t.Errorf("audit log = %q", rec.out.String())
	}
}

// TestIPHelpersRejectIPv6 keeps the Linux layer on the same IPv4-only footing
// as SetAddress this round: nothing is run when the address is not IPv4.
func TestIPHelpersRejectIPv6(t *testing.T) {
	rec := newRecorder()
	r := rec.runner()
	if err := r.SetIPAddress("woobeat", netip.MustParsePrefix("fd00::2/64")); err == nil {
		t.Error("SetIPAddress(fd00::2/64) = nil, want an error this round")
	}
	if err := r.AddIPRoute("woobeat", netip.MustParsePrefix("fd00:191::/64")); err == nil {
		t.Error("AddIPRoute(fd00:191::/64) = nil, want an error this round")
	}
	if len(rec.cmds) != 0 {
		t.Errorf("ran %v despite rejecting IPv6", rec.cmds)
	}
}

// TestIPCommandFailureIsReported proves a failed ip call names the command.
func TestIPCommandFailureIsReported(t *testing.T) {
	rec := newRecorder()
	rec.err = errors.New("exit status 2")
	err := rec.runner().AddIPRoute("woobeat", netip.MustParsePrefix("198.18.77.0/24"))
	if err == nil {
		t.Fatal("AddIPRoute = nil error, want the wrapped failure")
	}
	if !strings.Contains(err.Error(), "ip route add") {
		t.Errorf("error = %q, want it to name the command", err)
	}
}
