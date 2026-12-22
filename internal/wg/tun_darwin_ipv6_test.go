//go:build darwin

package wg

import (
	"errors"
	"net/netip"
	"reflect"
	"testing"
	"time"

	"woobeat/internal/config"
	"woobeat/internal/rules"
	"woobeat/internal/wg/routes"
)

func TestDarwinConfigureAddressesLoopV4AndV6(t *testing.T) {
	addrs, err := config.NewAddressList([]netip.Prefix{
		netip.MustParsePrefix("10.191.0.2/24"),
		netip.MustParsePrefix("fd00::2/64"),
	})
	if err != nil {
		t.Fatalf("NewAddressList: %v", err)
	}
	rec := newRecorder()
	if err := configureDarwinAddresses(rec.runner(), "utun4", addrs); err != nil {
		t.Fatalf("configureDarwinAddresses: %v", err)
	}
	want := [][]string{
		{"ifconfig", "utun4", "inet", "10.191.0.2", "10.191.0.2", "netmask", "0xffffff00", "up"},
		{"ifconfig", "utun4", "inet6", "fd00::2/64", "up"},
	}
	if !reflect.DeepEqual(rec.cmds, want) {
		t.Errorf("commands = %v, want %v", rec.cmds, want)
	}
}

func TestDarwinPolicyObserverIPv6DynamicRoutes(t *testing.T) {
	rec := newRecorder()
	dp := &darwinPolicy{
		iface:   "utun4",
		runner:  rec.runner(),
		dynHost: make(map[netip.Prefix]struct{}),
	}
	ips := []netip.Addr{
		netip.MustParseAddr("192.0.2.10"),
		netip.MustParseAddr("2001:db8::53"),
		netip.MustParseAddr("::ffff:192.0.2.9"),
		netip.MustParseAddr("2001:db8::53"),
		{},
	}
	dp.onDNSResolve("api.example.com", 0, rules.Route, ips, time.Second)
	want := [][]string{
		{"route", "-n", "add", "-net", "192.0.2.10", "-netmask", "255.255.255.255", "-interface", "utun4"},
		{"route", "-n", "add", "-inet6", "-net", "2001:db8::53/128", "-interface", "utun4"},
		{"route", "-n", "add", "-net", "192.0.2.9", "-netmask", "255.255.255.255", "-interface", "utun4"},
	}
	if !reflect.DeepEqual(rec.cmds, want) {
		t.Errorf("commands = %v, want %v", rec.cmds, want)
	}
	for _, p := range []netip.Prefix{
		netip.MustParsePrefix("192.0.2.10/32"),
		netip.MustParsePrefix("192.0.2.9/32"),
		netip.MustParsePrefix("2001:db8::53/128"),
	} {
		if _, ok := dp.dynHost[p]; !ok {
			t.Errorf("dynHost missing %s; got %v", p, dp.dynHost)
		}
	}
	if len(dp.dynHost) != 3 {
		t.Errorf("dynHost size = %d, want 3", len(dp.dynHost))
	}

	dp.onDNSResolve("api.example.com", 0, rules.Route, []netip.Addr{
		netip.MustParseAddr("2001:db8::53"),
		netip.MustParseAddr("192.0.2.10"),
	}, time.Second)
	if len(rec.cmds) != len(want) {
		t.Errorf("duplicate resolve added commands: %v", rec.cmds)
	}

	dp.onDNSResolve("direct.example.com", -1, rules.Direct, []netip.Addr{
		netip.MustParseAddr("2001:db8::99"),
	}, time.Second)
	if len(rec.cmds) != len(want) {
		t.Errorf("direct decision installed a route: %v", rec.cmds)
	}
}

func TestDarwinPolicyCloseDeletesV4AndV6AndToleratesGone(t *testing.T) {
	rec := newRecorder()
	dp := &darwinPolicy{
		iface:  "utun4",
		runner: rec.runner(),
		dynHost: map[netip.Prefix]struct{}{
			netip.MustParsePrefix("192.0.2.10/32"):    {},
			netip.MustParsePrefix("2001:db8::53/128"): {},
		},
	}
	if err := dp.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	want := map[string]bool{
		"route -n delete -net 192.0.2.10 -netmask 255.255.255.255": true,
		"route -n delete -inet6 -net 2001:db8::53/128":             true,
	}
	if len(rec.cmds) != 2 {
		t.Fatalf("close commands = %v, want 2", rec.cmds)
	}
	for _, cmd := range rec.cmds {
		line := cmd[0]
		for _, a := range cmd[1:] {
			line += " " + a
		}
		if !want[line] {
			t.Errorf("unexpected close command %q", line)
		}
	}
	if dp.dynHost != nil {
		t.Errorf("dynHost = %v, want nil after Close", dp.dynHost)
	}

	gone := &routes.Runner{Run: func(string, ...string) error {
		return errors.New("route: writing to routing socket: Address not found")
	}}
	dp2 := &darwinPolicy{
		iface:  "utun4",
		runner: gone,
		dynHost: map[netip.Prefix]struct{}{
			netip.MustParsePrefix("2001:db8::53/128"): {},
		},
	}
	if err := dp2.Close(); err != nil {
		t.Errorf("Close with already-gone v6 route = %v, want nil", err)
	}
}

func TestDarwinLocalPrefixExclusionCoversBothFamilies(t *testing.T) {
	locals := []netip.Prefix{
		netip.MustParsePrefix("10.191.0.2/24"),
		netip.MustParsePrefix("fd00::2/64"),
	}
	in := []netip.Prefix{
		netip.MustParsePrefix("10.191.0.0/24"),
		netip.MustParsePrefix("10.191.0.3/32"),
		netip.MustParsePrefix("fd00::/64"),
		netip.MustParsePrefix("fd00::3/128"),
		netip.MustParsePrefix("198.18.77.0/24"),
		netip.MustParsePrefix("2001:db8::/32"),
	}
	got := excludeLocalPrefixes(in, locals)
	want := []netip.Prefix{
		netip.MustParsePrefix("198.18.77.0/24"),
		netip.MustParsePrefix("2001:db8::/32"),
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("excludeLocalPrefixes = %v, want %v", got, want)
	}
	for _, p := range []netip.Prefix{
		netip.MustParsePrefix("10.191.0.0/24"),
		netip.MustParsePrefix("fd00::3/128"),
	} {
		if !prefixWithinAny(p, locals) {
			t.Errorf("prefixWithinAny(%s) = false, want true", p)
		}
	}
}

func TestDarwinLocalSubnetRoutes(t *testing.T) {
	addrs, err := config.NewAddressList([]netip.Prefix{
		netip.MustParsePrefix("10.191.0.2/24"),
		netip.MustParsePrefix("fd00::2/64"),
		netip.MustParsePrefix("192.168.5.2/32"),
		netip.MustParsePrefix("fd00::9/128"),
	})
	if err != nil {
		t.Fatalf("NewAddressList: %v", err)
	}
	rec := newRecorder()
	got, err := installDarwinLocalSubnetRoutes(rec.runner(), "utun4", addrs, nil, nil)
	if err != nil {
		t.Fatalf("install: %v", err)
	}
	wantRoutes := []netip.Prefix{netip.MustParsePrefix("10.191.0.0/24"), netip.MustParsePrefix("fd00::/64")}
	if !reflect.DeepEqual(got, wantRoutes) {
		t.Errorf("routes = %v, want %v", got, wantRoutes)
	}
	wantCmds := [][]string{
		{"route", "-n", "add", "-net", "10.191.0.0", "-netmask", "255.255.255.0", "-interface", "utun4"},
		{"route", "-n", "add", "-inet6", "-net", "fd00::/64", "-interface", "utun4"},
	}
	if !reflect.DeepEqual(rec.cmds, wantCmds) {
		t.Errorf("cmds = %v, want %v", rec.cmds, wantCmds)
	}
	recDup := newRecorder()
	gotDup, err := installDarwinLocalSubnetRoutes(recDup.runner(), "utun4", addrs, wantRoutes, nil)
	if err != nil {
		t.Fatalf("install dup: %v", err)
	}
	if len(gotDup) != 0 || len(recDup.cmds) != 0 {
		t.Errorf("dup install = %v cmds %v, want none", gotDup, recDup.cmds)
	}
	recExists := newRecorder()
	recExists.err = errRouteExistsForTest()
	gotExists, err := installDarwinLocalSubnetRoutes(recExists.runner(), "utun4", addrs, nil, nil)
	if err != nil {
		t.Fatalf("install exists: %v", err)
	}
	if !reflect.DeepEqual(gotExists, wantRoutes) {
		t.Errorf("exists routes = %v, want %v (still tracked)", gotExists, wantRoutes)
	}
}

func errRouteExistsForTest() error {
	return &routeExistsError{}
}

type routeExistsError struct{}

func (e *routeExistsError) Error() string { return "route: File exists" }
