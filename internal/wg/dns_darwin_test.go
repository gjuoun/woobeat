//go:build darwin

package wg

import (
	"bytes"
	"errors"
	"net/netip"
	"reflect"
	"strings"
	"testing"

	"woobeat/internal/config"
	"woobeat/internal/wg/routes"
)

func fakeOutput(outputs map[string]string, errs map[string]error) outputRunner {
	return func(name string, args ...string) (string, error) {
		key := name + " " + strings.Join(args, " ")
		if errs != nil {
			if err, ok := errs[key]; ok {
				return "", err
			}
			if err, ok := errs[name]; ok {
				return "", err
			}
		}
		return outputs[key], nil
	}
}

func TestParseDarwinDNS(t *testing.T) {
	if got := parseDarwinDNS("There aren't any DNS Servers set on Wi-Fi.\n"); got != nil {
		t.Errorf("DHCP parse = %v, want nil", got)
	}
	got := parseDarwinDNS(" 8.8.8.8 \r\n\n1.1.1.1\r\n  \n")
	want := []string{"8.8.8.8", "1.1.1.1"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("parse = %v, want %v", got, want)
	}
}

const darwinRouteOut = "route to: default\ndestination: default\n  gateway: 192.168.1.1\n  interface: en0\n"

const darwinServiceOrderOut = "An asterisk denotes that a network service is disabled.\n(1) Thunderbolt Bridge\n(Hardware Port: Thunderbolt Bridge, Device: bridge0)\n\n(2) Wi-Fi\n(Hardware Port: Wi-Fi, Device: en0)\n"

func TestDetectDarwinService(t *testing.T) {
	out := fakeOutput(map[string]string{
		"route -n get default":                  darwinRouteOut,
		"networksetup -listnetworkserviceorder": darwinServiceOrderOut,
	}, nil)
	got, err := detectDarwinService(out, "")
	if err != nil {
		t.Fatalf("detect: %v", err)
	}
	if got != "Wi-Fi" {
		t.Errorf("detect = %q, want Wi-Fi", got)
	}
	got, err = detectDarwinService(out, "Ethernet")
	if err != nil || got != "Ethernet" {
		t.Errorf("override = %q %v, want Ethernet", got, err)
	}
	fail := fakeOutput(nil, map[string]error{"route": errors.New("route failed")})
	if _, err := detectDarwinService(fail, ""); err == nil {
		t.Error("detect with failing route = nil, want error")
	}
}

func TestDarwinDNSApplyFlushOrder(t *testing.T) {
	rec := newRecorder()
	if err := applyDarwinDNS("Wi-Fi", "127.0.0.1", nil, rec.runner()); err != nil {
		t.Fatalf("apply: %v", err)
	}
	want := [][]string{
		{"networksetup", "-setdnsservers", "Wi-Fi", "127.0.0.1"},
		{"dscacheutil", "-flushcache"},
		{"killall", "-HUP", "mDNSResponder"},
	}
	if !reflect.DeepEqual(rec.cmds, want) {
		t.Errorf("cmds = %v, want %v", rec.cmds, want)
	}
}

func TestDarwinDNSApplyFlushFailureRollback(t *testing.T) {
	var cmds [][]string
	var buf bytes.Buffer
	runner := &routes.Runner{Out: &buf, Run: func(name string, args ...string) error {
		cmds = append(cmds, append([]string{name}, args...))
		if name == "dscacheutil" {
			return errors.New("flush failed")
		}
		return nil
	}}
	err := applyDarwinDNS("Wi-Fi", "127.0.0.1", []string{"8.8.8.8"}, runner)
	if err == nil {
		t.Fatal("apply = nil, want flush failure")
	}
	found := false
	for _, c := range cmds {
		if strings.Join(c, " ") == "networksetup -setdnsservers Wi-Fi 8.8.8.8" {
			found = true
		}
	}
	if !found {
		t.Errorf("rollback restore missing in %v", cmds)
	}
}

func TestDarwinDNSApplyKillallFailureTolerated(t *testing.T) {
	var buf bytes.Buffer
	runner := &routes.Runner{Out: &buf, Run: func(name string, args ...string) error {
		if name == "killall" {
			return errors.New("no process")
		}
		return nil
	}}
	if err := applyDarwinDNS("Wi-Fi", "127.0.0.1", nil, runner); err != nil {
		t.Fatalf("apply killall tolerated: %v", err)
	}
}

func TestDarwinDNSRestore(t *testing.T) {
	rec := newRecorder()
	if err := restoreDarwinDNS("Wi-Fi", []string{"8.8.8.8", "1.1.1.1"}, true, rec.runner()); err != nil {
		t.Fatalf("restore orig: %v", err)
	}
	want := []string{"networksetup", "-setdnsservers", "Wi-Fi", "8.8.8.8", "1.1.1.1"}
	if len(rec.cmds) == 0 || !reflect.DeepEqual(rec.cmds[0], want) {
		t.Errorf("restore cmds = %v, want first %v", rec.cmds, want)
	}
	rec2 := newRecorder()
	if err := restoreDarwinDNS("Wi-Fi", nil, true, rec2.runner()); err != nil {
		t.Fatalf("restore empty: %v", err)
	}
	if len(rec2.cmds) == 0 || rec2.cmds[0][len(rec2.cmds[0])-1] != "Empty" {
		t.Errorf("restore empty cmds = %v, want Empty arg", rec2.cmds)
	}
	rec3 := newRecorder()
	if err := restoreDarwinDNS("Wi-Fi", []string{"8.8.8.8"}, false, rec3.runner()); err != nil {
		t.Fatalf("restore unmanaged: %v", err)
	}
	if len(rec3.cmds) != 0 {
		t.Errorf("unmanaged cmds = %v, want none", rec3.cmds)
	}
}

func TestDarwinPolicyCloseRestoresDNS(t *testing.T) {
	rec := newRecorder()
	dp := &darwinPolicy{iface: "utun4", runner: rec.runner(), dynHost: make(map[netip.Prefix]struct{}), dnsService: "Wi-Fi", dnsOrig: []string{"8.8.8.8"}, dnsManaged: true}
	if err := dp.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	found := false
	for _, c := range rec.cmds {
		if strings.Join(c, " ") == "networksetup -setdnsservers Wi-Fi 8.8.8.8" {
			found = true
		}
	}
	if !found {
		t.Errorf("close cmds = %v, want DNS restore", rec.cmds)
	}
	rec2 := newRecorder()
	dp2 := &darwinPolicy{iface: "utun4", runner: rec2.runner(), dynHost: make(map[netip.Prefix]struct{})}
	if err := dp2.Close(); err != nil {
		t.Fatalf("close unmanaged: %v", err)
	}
	if len(rec2.cmds) != 0 {
		t.Errorf("unmanaged close cmds = %v, want none", rec2.cmds)
	}
}

func TestTunnelStateCarriesDNSFields(t *testing.T) {
	addrs, err := config.NewAddressList([]netip.Prefix{netip.MustParsePrefix("10.191.0.2/24")})
	if err != nil {
		t.Fatalf("NewAddressList: %v", err)
	}
	tun := &Tunnel{iface: "utun4", conf: &config.Config{Addresses: addrs}, policy: &darwinPolicy{dnsService: "Wi-Fi", dnsOrig: []string{"1.1.1.1"}, dnsManaged: true}}
	st := tun.State("client.yaml")
	if st.DarwinDNSService != "Wi-Fi" || !st.DarwinDNSManaged || len(st.DarwinOrigDNS) != 1 || st.DarwinOrigDNS[0] != "1.1.1.1" {
		t.Errorf("state = %+v, want DNS fields", st)
	}
}

func TestDarwinCleanupLeftoversRestoresDNS(t *testing.T) {
	rec := newRecorder()
	state := State{Interface: "utun4", DarwinDNSService: "Wi-Fi", DarwinOrigDNS: []string{"8.8.8.8"}, DarwinDNSManaged: true, Routes: []string{"10.191.0.0/24"}}
	if err := cleanupDarwinLeftovers(state, nil, rec.runner(), fakeOutput(nil, nil)); err != nil {
		t.Fatalf("cleanup: %v", err)
	}
	joined := ""
	for _, c := range rec.cmds {
		joined += strings.Join(c, " ") + "\n"
	}
	if !strings.Contains(joined, "networksetup -setdnsservers Wi-Fi 8.8.8.8") {
		t.Errorf("cmds = %v, want DNS restore first", rec.cmds)
	}
	if !strings.Contains(joined, "route -n delete") {
		t.Errorf("cmds = %v, want route delete", rec.cmds)
	}
	rec2 := newRecorder()
	state2 := State{Interface: "utun4", DarwinOrigDNS: []string{"8.8.8.8"}, DarwinDNSManaged: true, Routes: nil}
	out := fakeOutput(map[string]string{"route -n get default": darwinRouteOut, "networksetup -listnetworkserviceorder": darwinServiceOrderOut}, nil)
	if err := cleanupDarwinLeftovers(state2, nil, rec2.runner(), out); err != nil {
		t.Fatalf("cleanup detect: %v", err)
	}
	if len(rec2.cmds) == 0 || !strings.Contains(strings.Join(rec2.cmds[0], " "), "Wi-Fi") {
		t.Errorf("detect cleanup cmds = %v, want Wi-Fi", rec2.cmds)
	}
}
