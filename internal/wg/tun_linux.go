//go:build linux

package wg

import (
	"fmt"
	"io"
	"net/netip"
	"os"

	"golang.zx2c4.com/wireguard/tun"

	"woobeat/internal/config"
)

// ErrNeedsRoot is returned when an operation needs privileges it does not have.
// The caller (cmd/labctl) turns it into exit 77, the same contract as darwin.
var ErrNeedsRoot = os.ErrPermission

// tunName is the name handed to TUNSETIFF, which the Linux kernel honours
// verbatim (probe 2026-12-11: CreateTUN("woobeat") -> Name() == "woobeat").
// BringUp still reads Name() back, so a kernel-assigned suffix would not be
// silently ignored. Keep it under IFNAMSIZ (15 chars).
const tunName = "woobeat"

// Tunnel is a live TUN interface with the embedded device attached. It mirrors
// the darwin contract exactly: BringUp / Interface / Routes / RouteCount /
// State / Close, and the same JSON state shape.
type Tunnel struct {
	iface  string
	conf   *config.Config
	tdev   tun.Device
	dev    *Device
	runner *Runner
	routes []netip.Prefix
}

// BringUp creates the TUN interface, configures its address, installs one route
// per tunnel CIDR and starts the embedded device. It must run as root; the
// error is wrapped so callers can tell "needs sudo" from a real failure.
//
// The command sequence is the iproute2 counterpart of the macOS one:
//
//	ip address add <addr> dev <iface>   (also installs the connected route)
//	ip link set dev <iface> up
//	ip route add <prefix> dev <iface>   (per non-local AllowedIPs entry)
func BringUp(conf *config.Config, audit io.Writer) (*Tunnel, error) {
	if os.Geteuid() != 0 {
		return nil, ErrNeedsRoot
	}
	if len(conf.Addresses) == 0 {
		return nil, fmt.Errorf("config has no [Interface] Address")
	}

	tdev, err := tun.CreateTUN(tunName, conf.MTU.Int())
	if err != nil {
		return nil, fmt.Errorf("create tun %q: %w", tunName, err)
	}
	name, err := tdev.Name()
	if err != nil {
		tdev.Close()
		return nil, fmt.Errorf("tun name: %w", err)
	}
	t := &Tunnel{iface: name, conf: conf, tdev: tdev, runner: NewRunner(audit)}

	if err := t.runner.SetIPAddress(name, conf.Addresses[0]); err != nil {
		tdev.Close()
		return nil, err
	}
	// Unlike macOS, where the trailing "up" rides along on the ifconfig line,
	// Linux needs the link up before a route can point at it: `ip route add …
	// dev <iface>` answers "Device for nexthop is not up" on a down device.
	if err := t.runner.LinkUp(name); err != nil {
		tdev.Close()
		return nil, err
	}

	dev, err := New(conf, tdev)
	if err != nil {
		tdev.Close()
		return nil, err
	}
	t.dev = dev

	// ip addr add already installed the connected route for the interface
	// subnet, so only the remaining tunnel CIDRs need an explicit route.
	local := conf.Addresses[0].Masked()
	for _, prefix := range AllowedIPs(conf) {
		p := prefix.Masked()
		if p == local {
			continue
		}
		if err := t.runner.AddIPRoute(name, p); err != nil {
			if !isRouteExists(err) {
				_ = t.Close()
				return nil, err
			}
			fmt.Fprintf(audit, "route %s already present, keeping it\n", p)
		}
		t.routes = append(t.routes, p)
	}

	if err := dev.Up(); err != nil {
		_ = t.Close()
		return nil, fmt.Errorf("device up: %w", err)
	}
	return t, nil
}

// Interface is the TUN name read back from the kernel, e.g. woobeat.
func (t *Tunnel) Interface() string { return t.iface }

// Routes returns the CIDRs routed through the tunnel.
func (t *Tunnel) Routes() []netip.Prefix {
	out := make([]netip.Prefix, len(t.routes))
	copy(out, t.routes)
	return out
}

// RouteCount is how many routes were installed (printed in the contract line).
func (t *Tunnel) RouteCount() int { return len(t.routes) }

// State renders what a later `labctl down` needs. The JSON shape is identical
// to darwin's on purpose: state files stay portable between the two.
func (t *Tunnel) State(configPath string) State {
	routes := make([]string, 0, len(t.routes))
	for _, p := range t.routes {
		routes = append(routes, p.String())
	}
	return State{
		Interface: t.iface,
		Address:   t.conf.Addresses[0].String(),
		Routes:    routes,
		Config:    configPath,
		PID:       os.Getpid(),
	}
}

// Close removes the routes, stops the device and closes the interface.
//
// No explicit `ip link del` is needed: a TUN interface created through
// TUNSETIFF without IFF_PERSIST is destroyed when its last fd closes. The
// probe measured exactly that (iface_gone_after_close=yes, 2026-12-11), and
// Step 6's teardown check re-confirms it in the e2e container.
func (t *Tunnel) Close() error {
	var firstErr error
	keep := func(err error) {
		if err != nil && firstErr == nil {
			firstErr = err
		}
	}
	for _, p := range t.routes {
		keep(t.runner.DeleteIPRoute(t.iface, p))
	}
	t.routes = nil
	if t.dev != nil {
		keep(t.dev.Down())
		t.dev.Close()
		t.dev = nil
	}
	if t.tdev != nil {
		keep(t.tdev.Close())
		t.tdev = nil
	}
	return firstErr
}
