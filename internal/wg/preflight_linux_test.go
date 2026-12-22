//go:build linux

package wg

import (
	"errors"
	"os"
	"strings"
	"testing"

	"woobeat/internal/config"
)

func fakeLookPath(missing map[string]bool) func(string) (string, error) {
	return func(name string) (string, error) {
		if missing[name] {
			return "", errors.New(name + " not in PATH")
		}
		return "/usr/bin/" + name, nil
	}
}

func fakeStatOK(string) (os.FileInfo, error) { return nil, nil }

func fakeStatErr(string) (os.FileInfo, error) { return nil, errors.New("no such file") }

func okOpen() error { return nil }

func errOpen() error { return errors.New("permission denied") }

func TestCheckServerPreflightAllPresent(t *testing.T) {
	conf := &config.Config{Carrier: config.CarrierUserspace}
	if err := checkServerPreflight(conf, fakeLookPath(nil), fakeStatOK, okOpen); err != nil {
		t.Fatalf("preflight ok: %v", err)
	}
}

func TestCheckServerPreflightMissingCommands(t *testing.T) {
	conf := &config.Config{Carrier: config.CarrierKernel}
	err := checkServerPreflight(conf, fakeLookPath(map[string]bool{"ip": true, "nft": true}), fakeStatOK, okOpen)
	want := "server preflight: missing required commands: nft (install nftables), ip (install iproute2)"
	if err == nil || err.Error() != want {
		t.Fatalf("preflight = %v, want %q", err, want)
	}
	err = checkServerPreflight(conf, fakeLookPath(map[string]bool{"ip": true}), fakeStatOK, okOpen)
	if err == nil || !strings.Contains(err.Error(), "ip (install iproute2)") {
		t.Fatalf("preflight ip only = %v, want ip hint", err)
	}
}

func TestCheckServerPreflightUserspaceTun(t *testing.T) {
	conf := &config.Config{Carrier: config.CarrierUserspace}
	err := checkServerPreflight(conf, fakeLookPath(nil), fakeStatErr, okOpen)
	if err == nil || !strings.Contains(err.Error(), "/dev/net/tun") || !strings.Contains(err.Error(), "--device=/dev/net/tun") {
		t.Fatalf("preflight missing tun = %v, want tun path and cause", err)
	}
	err = checkServerPreflight(conf, fakeLookPath(nil), fakeStatOK, errOpen)
	if err == nil || !strings.Contains(err.Error(), "cannot open /dev/net/tun") {
		t.Fatalf("preflight open tun = %v, want cannot open", err)
	}
}

func TestCheckServerPreflightKernelSkipsTun(t *testing.T) {
	conf := &config.Config{Carrier: config.CarrierKernel}
	if err := checkServerPreflight(conf, fakeLookPath(nil), fakeStatErr, errOpen); err != nil {
		t.Fatalf("kernel carrier preflight should skip tun: %v", err)
	}
}
