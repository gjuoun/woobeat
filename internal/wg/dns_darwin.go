//go:build darwin

package wg

import (
	"errors"
	"fmt"
	"os/exec"
	"strings"

	"woobeat/internal/wg/routes"
)

func execOutput(name string, args ...string) (string, error) {
	b, err := exec.Command(name, args...).Output()
	if err != nil {
		return string(b), fmt.Errorf("%s %s: %w", name, strings.Join(args, " "), err)
	}
	return string(b), nil
}

func detectDarwinService(out outputRunner, override string) (string, error) {
	if strings.TrimSpace(override) != "" {
		return strings.TrimSpace(override), nil
	}
	if out == nil {
		return "", fmt.Errorf("detect darwin dns service: no output runner")
	}
	routeOut, err := out("route", "-n", "get", "default")
	if err != nil {
		return "", fmt.Errorf("detect darwin dns service: route get default: %w", err)
	}
	iface := parseDarwinDefaultInterface(routeOut)
	if iface == "" {
		return "", fmt.Errorf("detect darwin dns service: no default interface in route output")
	}
	listOut, err := out("networksetup", "-listnetworkserviceorder")
	if err != nil {
		return "", fmt.Errorf("detect darwin dns service: list services: %w", err)
	}
	svc := parseDarwinServiceForDevice(listOut, iface)
	if svc == "" {
		return "", fmt.Errorf("detect darwin dns service: no service for device %s", iface)
	}
	return svc, nil
}

func parseDarwinDefaultInterface(routeOut string) string {
	for _, line := range strings.Split(routeOut, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "interface:") {
			return strings.TrimSpace(strings.TrimPrefix(line, "interface:"))
		}
	}
	return ""
}

func parseDarwinServiceForDevice(listOut string, device string) string {
	pending := ""
	for _, raw := range strings.Split(listOut, "\n") {
		line := strings.TrimSpace(raw)
		if isDarwinServiceLine(line) {
			pending = darwinServiceName(line)
			continue
		}
		if pending != "" && darwinHardwareDevice(line) == device {
			return pending
		}
		if strings.HasPrefix(line, "(Hardware Port:") {
			pending = ""
		}
	}
	return ""
}

func isDarwinServiceLine(line string) bool {
	if len(line) < 3 || line[0] != '(' {
		return false
	}
	end := strings.Index(line, ")")
	if end < 2 {
		return false
	}
	for _, r := range line[1:end] {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

func darwinServiceName(line string) string {
	end := strings.Index(line, ")")
	if end < 0 {
		return ""
	}
	return strings.TrimSpace(lineFormFeed(line[end+1:]))
}

func lineFormFeed(s string) string { return strings.TrimSpace(s) }

func darwinHardwareDevice(line string) string {
	if !strings.HasPrefix(line, "(Hardware Port:") {
		return ""
	}
	idx := strings.Index(line, "Device:")
	if idx < 0 {
		return ""
	}
	rest := strings.TrimSpace(line[idx+len("Device:"):])
	rest = strings.TrimSuffix(rest, ")")
	return strings.TrimSpace(rest)
}

func parseDarwinDNS(out string) []string {
	if strings.Contains(out, "There aren't any DNS Servers set") {
		return nil
	}
	var servers []string
	for _, raw := range strings.Split(out, "\n") {
		s := strings.TrimSpace(raw)
		if s != "" {
			servers = append(servers, s)
		}
	}
	return servers
}

func flushDarwinDNSCache(runner *routes.Runner) error {
	if runner == nil {
		return fmt.Errorf("flush darwin dns cache: no runner")
	}
	if err := runner.Exec("dscacheutil", "-flushcache"); err != nil {
		return err
	}
	if err := runner.Exec("killall", "-HUP", "mDNSResponder"); err != nil && runner.Out != nil {
		fmt.Fprintf(runner.Out, "warning: killall -HUP mDNSResponder: %v\n", err)
	}
	return nil
}

func applyDarwinDNS(service string, ip string, orig []string, runner *routes.Runner) error {
	if err := runner.Exec("networksetup", "-setdnsservers", service, ip); err != nil {
		return err
	}
	if err := flushDarwinDNSCache(runner); err != nil {
		if rollbackErr := restoreDarwinDNS(service, orig, true, runner); rollbackErr != nil {
			return errors.Join(err, fmt.Errorf("rollback restore: %w", rollbackErr))
		}
		return err
	}
	return nil
}

func restoreDarwinDNS(service string, orig []string, managed bool, runner *routes.Runner) error {
	if !managed {
		return nil
	}
	if service == "" {
		return fmt.Errorf("restore darwin dns: empty service")
	}
	args := []string{"-setdnsservers", service}
	if len(orig) == 0 {
		args = append(args, "Empty")
	} else {
		args = append(args, orig...)
	}
	if err := runner.Exec("networksetup", args...); err != nil {
		return err
	}
	return flushDarwinDNSCache(runner)
}
