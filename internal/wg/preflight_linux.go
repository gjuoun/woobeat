//go:build linux

package wg

import (
	"fmt"
	"os"
	"os/exec"
	"strings"

	"woobeat/internal/config"
)

const tunDevicePath = "/dev/net/tun"

var preflightLookPath = exec.LookPath

var preflightStatPath = os.Stat

var preflightOpenTun = func() error {
	f, err := os.OpenFile(tunDevicePath, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	return f.Close()
}

func checkServerPreflight(conf *config.Config, lookPath func(string) (string, error), statPath func(string) (os.FileInfo, error), openTun func() error) error {
	var issues []string
	var missing []string
	if _, err := lookPath("nft"); err != nil {
		missing = append(missing, "nft (install nftables)")
	}
	if _, err := lookPath("ip"); err != nil {
		missing = append(missing, "ip (install iproute2)")
	}
	if len(missing) > 0 {
		issues = append(issues, "missing required commands: "+strings.Join(missing, ", "))
	}
	if conf != nil && conf.Carrier == config.CarrierUserspace {
		if err := checkTunPreflight(statPath, openTun); err != nil {
			issues = append(issues, err.Error())
		}
	}
	if len(issues) > 0 {
		return fmt.Errorf("server preflight: %s", strings.Join(issues, "; "))
	}
	return nil
}

func checkTunPreflight(statPath func(string) (os.FileInfo, error), openTun func() error) error {
	if _, err := statPath(tunDevicePath); err != nil {
		return fmt.Errorf("missing %s: %w (ensure --device=/dev/net/tun is passed and the kernel tun module is loaded)", tunDevicePath, err)
	}
	if err := openTun(); err != nil {
		return fmt.Errorf("cannot open %s: %w (ensure --device=/dev/net/tun is passed and the kernel tun module is loaded)", tunDevicePath, err)
	}
	return nil
}
