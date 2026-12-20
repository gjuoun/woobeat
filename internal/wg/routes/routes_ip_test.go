package routes

import (
	"errors"
	"net/netip"
	"reflect"
	"strings"
	"testing"
)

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

func TestIPHelpersIPv6Commands(t *testing.T) {
	rec := newRecorder()
	r := rec.runner()
	if err := r.SetIPAddress("woobeat", netip.MustParsePrefix("fd00::2/64")); err != nil {
		t.Fatalf("SetIPAddress(fd00::2/64): %v", err)
	}
	if err := r.AddIPRoute("woobeat", netip.MustParsePrefix("fd00:191::9/64")); err != nil {
		t.Fatalf("AddIPRoute(fd00:191::9/64): %v", err)
	}
	if err := r.DeleteIPRoute("woobeat", netip.MustParsePrefix("fd00:191::/64")); err != nil {
		t.Fatalf("DeleteIPRoute(fd00:191::/64): %v", err)
	}
	want := [][]string{
		{"ip", "-6", "addr", "add", "fd00::2/64", "dev", "woobeat"},
		{"ip", "-6", "route", "add", "fd00:191::/64", "dev", "woobeat"},
		{"ip", "-6", "route", "del", "fd00:191::/64", "dev", "woobeat"},
	}
	if !reflect.DeepEqual(rec.cmds, want) {
		t.Errorf("commands = %v, want %v", rec.cmds, want)
	}
	for _, line := range []string{
		"run: ip -6 addr add fd00::2/64 dev woobeat",
		"run: ip -6 route add fd00:191::/64 dev woobeat",
		"run: ip -6 route del fd00:191::/64 dev woobeat",
	} {
		if !strings.Contains(rec.out.String(), line) {
			t.Errorf("audit log %q does not contain %q", rec.out.String(), line)
		}
	}
}

func TestFlushIPRouteTableBothFamilies(t *testing.T) {
	rec := newRecorder()
	if err := rec.runner().FlushIPRouteTable(51820); err != nil {
		t.Fatalf("FlushIPRouteTable: %v", err)
	}
	want := [][]string{
		{"ip", "route", "flush", "table", "51820"},
		{"ip", "-6", "route", "flush", "table", "51820"},
	}
	if !reflect.DeepEqual(rec.cmds, want) {
		t.Errorf("commands = %v, want %v", rec.cmds, want)
	}
}

func TestFlushIPRouteTableAttemptsBothFamiliesOnError(t *testing.T) {
	rec := newRecorder()
	rec.err = errors.New("exit status 2")
	err := rec.runner().FlushIPRouteTable(51820)
	if err == nil {
		t.Fatal("FlushIPRouteTable = nil, want the wrapped failure")
	}
	if !strings.Contains(err.Error(), "ip -6 route flush") {
		t.Errorf("error = %q, want it to name the v6 command", err)
	}
	if len(rec.cmds) != 2 {
		t.Errorf("ran %v, want both v4 and v6 flush commands", rec.cmds)
	}
}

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
