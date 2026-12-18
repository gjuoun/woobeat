package wg

import (
	"bytes"
	"errors"
	"net/netip"
	"reflect"
	"strings"
	"testing"
)

// recorder captures the exact command lines the privileged phase would run,
// so the shape of `ifconfig` / `route` calls is testable without root.
type recorder struct {
	out  bytes.Buffer
	cmds [][]string
	err  error
}

func newRecorder() *recorder { return &recorder{} }

func (r *recorder) runner() *Runner {
	return &Runner{
		Out: &r.out,
		Run: func(name string, args ...string) error {
			r.cmds = append(r.cmds, append([]string{name}, args...))
			return r.err
		},
	}
}

func TestSetAddressCommand(t *testing.T) {
	rec := newRecorder()
	if err := rec.runner().SetAddress("utun4", netip.MustParsePrefix("10.191.0.2/24")); err != nil {
		t.Fatalf("SetAddress: %v", err)
	}
	want := [][]string{{"ifconfig", "utun4", "inet", "10.191.0.2", "10.191.0.2", "netmask", "0xffffff00", "up"}}
	if !reflect.DeepEqual(rec.cmds, want) {
		t.Errorf("commands = %v, want %v", rec.cmds, want)
	}
	if !strings.Contains(rec.out.String(), "run: ifconfig utun4 inet 10.191.0.2 10.191.0.2 netmask 0xffffff00 up") {
		t.Errorf("audit log = %q", rec.out.String())
	}
}

func TestSetAddressIPv6Command(t *testing.T) {
	rec := newRecorder()
	if err := rec.runner().SetAddress("utun4", netip.MustParsePrefix("fd00::2/64")); err != nil {
		t.Fatalf("SetAddress(fd00::2/64): %v", err)
	}
	want := [][]string{{"ifconfig", "utun4", "inet6", "fd00::2/64", "up"}}
	if !reflect.DeepEqual(rec.cmds, want) {
		t.Errorf("commands = %v, want %v", rec.cmds, want)
	}
	if !strings.Contains(rec.out.String(), "run: ifconfig utun4 inet6 fd00::2/64 up") {
		t.Errorf("audit log = %q", rec.out.String())
	}
}

func TestSetAddressIPv6BareAddress(t *testing.T) {
	rec := newRecorder()
	prefix := netip.PrefixFrom(netip.MustParseAddr("fd00::2"), 0)
	if err := rec.runner().SetAddress("utun4", prefix); err != nil {
		t.Fatalf("SetAddress(bare fd00::2): %v", err)
	}
	want := [][]string{{"ifconfig", "utun4", "inet6", "fd00::2", "up"}}
	if !reflect.DeepEqual(rec.cmds, want) {
		t.Errorf("commands = %v, want %v", rec.cmds, want)
	}
}

func TestAddAndDeleteRouteCommands(t *testing.T) {
	rec := newRecorder()
	r := rec.runner()
	prefix := netip.MustParsePrefix("198.18.77.0/24")
	if err := r.AddRoute("utun4", prefix); err != nil {
		t.Fatalf("AddRoute: %v", err)
	}
	if err := r.DeleteRoute("utun4", prefix); err != nil {
		t.Fatalf("DeleteRoute: %v", err)
	}
	want := [][]string{
		{"route", "-n", "add", "-net", "198.18.77.0", "-netmask", "255.255.255.0", "-interface", "utun4"},
		{"route", "-n", "delete", "-net", "198.18.77.0", "-netmask", "255.255.255.0"},
	}
	if !reflect.DeepEqual(rec.cmds, want) {
		t.Errorf("commands = %v, want %v", rec.cmds, want)
	}
}

func TestRouteIPv6UsesPrefixForm(t *testing.T) {
	rec := newRecorder()
	if err := rec.runner().AddRoute("utun4", netip.MustParsePrefix("fd00:191::/64")); err != nil {
		t.Fatalf("AddRoute: %v", err)
	}
	want := [][]string{{"route", "-n", "add", "-inet6", "-net", "fd00:191::/64", "-interface", "utun4"}}
	if !reflect.DeepEqual(rec.cmds, want) {
		t.Errorf("commands = %v, want %v", rec.cmds, want)
	}
}

func TestRouteIPv6HostAndDeleteCommands(t *testing.T) {
	rec := newRecorder()
	r := rec.runner()
	prefix := netip.MustParsePrefix("2001:db8::1/128")
	if err := r.AddRoute("utun4", prefix); err != nil {
		t.Fatalf("AddRoute: %v", err)
	}
	if err := r.DeleteRoute("utun4", prefix); err != nil {
		t.Fatalf("DeleteRoute: %v", err)
	}
	want := [][]string{
		{"route", "-n", "add", "-inet6", "-net", "2001:db8::1/128", "-interface", "utun4"},
		{"route", "-n", "delete", "-inet6", "-net", "2001:db8::1/128"},
	}
	if !reflect.DeepEqual(rec.cmds, want) {
		t.Errorf("commands = %v, want %v", rec.cmds, want)
	}
}

func TestRouteCommandFailureIsReported(t *testing.T) {
	rec := newRecorder()
	rec.err = errors.New("exit status 1")
	err := rec.runner().AddRoute("utun4", netip.MustParsePrefix("198.18.77.0/24"))
	if err == nil {
		t.Fatal("AddRoute = nil error, want the wrapped failure")
	}
	if !strings.Contains(err.Error(), "route -n add") {
		t.Errorf("error = %q, want it to name the command", err)
	}
}

func TestIsRouteExists(t *testing.T) {
	if !isRouteExists(errors.New("route -n add ...: exit status 1: route: writing to routing socket: File exists")) {
		t.Error("isRouteExists(File exists) = false, want true")
	}
	if isRouteExists(errors.New("route: bad address")) {
		t.Error("isRouteExists(bad address) = true, want false")
	}
}

func TestMaskHelpers(t *testing.T) {
	cases := []struct {
		bits   int
		hex    string
		dotted string
	}{
		{0, "0x00000000", "0.0.0.0"},
		{8, "0xff000000", "255.0.0.0"},
		{24, "0xffffff00", "255.255.255.0"},
		{32, "0xffffffff", "255.255.255.255"},
	}
	for _, c := range cases {
		if got := netmaskHex(c.bits); got != c.hex {
			t.Errorf("netmaskHex(%d) = %s, want %s", c.bits, got, c.hex)
		}
		if got := netmaskDotted(c.bits); got != c.dotted {
			t.Errorf("netmaskDotted(%d) = %s, want %s", c.bits, got, c.dotted)
		}
	}
}

// TestIsRouteExistsLinuxShape locks the iproute2 wording in: ip route add
// reports EEXIST as "RTNETLINK answers: File exists" on stderr.
func TestIsRouteExistsLinuxShape(t *testing.T) {
	exists := errors.New("ip route add 10.191.0.0/24 dev woobeat: exit status 2: RTNETLINK answers: File exists")
	if !isRouteExists(exists) {
		t.Errorf("isRouteExists(%q) = false, want true", exists)
	}
	other := errors.New("ip route add 10.191.0.0/24 dev woobeat: exit status 2: RTNETLINK answers: Network is unreachable")
	if isRouteExists(other) {
		t.Errorf("isRouteExists(%q) = true, want false", other)
	}
}
