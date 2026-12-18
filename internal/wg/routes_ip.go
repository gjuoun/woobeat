// Package wg routing helpers: Linux (iproute2) counterparts of the ifconfig/route helpers above.
//
// These carry no build tag on purpose: the argv shape is platform independent
// (ip is only ever handed strings), and the recorder tests have to run under
// the darwin host's `go test ./...` — a //go:build linux file would be skipped
// there because the test binary cannot be cross-compiled with an executor.
package wg

import (
	"errors"
	"fmt"
	"net/netip"
)

// SetIPAddress assigns addr to iface, the Linux counterpart of SetAddress:
// `ip address add` also installs the connected route for the interface subnet.
func (r *Runner) SetIPAddress(iface string, addr netip.Prefix) error {
	if !addr.IsValid() {
		return fmt.Errorf("interface address %s: invalid prefix", addr)
	}
	if addr.Addr().Is4() {
		return r.exec("ip", "address", "add", addr.String(), "dev", iface)
	}
	if addr.Addr().Is6() {
		return r.exec("ip", "-6", "addr", "add", addr.String(), "dev", iface)
	}
	return fmt.Errorf("interface address %s: unsupported address family", addr)
}

// LinkUp brings iface up, replacing ifconfig's trailing "up" argument.
func (r *Runner) LinkUp(iface string) error {
	return r.exec("ip", "link", "set", "dev", iface, "up")
}

// AddIPRoute sends prefix through iface.
func (r *Runner) AddIPRoute(iface string, prefix netip.Prefix) error {
	p := prefix.Masked()
	if !p.IsValid() {
		return fmt.Errorf("route %s: invalid prefix", prefix)
	}
	if p.Addr().Is4() {
		return r.exec("ip", "route", "add", p.String(), "dev", iface)
	}
	if p.Addr().Is6() {
		return r.exec("ip", "-6", "route", "add", p.String(), "dev", iface)
	}
	return fmt.Errorf("route %s: unsupported address family", p)
}

// DeleteIPRoute removes the route for prefix through iface. Unlike macOS route
// delete, iproute2 needs the interface, so the caller's iface is always passed.
func (r *Runner) DeleteIPRoute(iface string, prefix netip.Prefix) error {
	p := prefix.Masked()
	if !p.IsValid() {
		return fmt.Errorf("route %s: invalid prefix", prefix)
	}
	if p.Addr().Is4() {
		return r.exec("ip", "route", "del", p.String(), "dev", iface)
	}
	if p.Addr().Is6() {
		return r.exec("ip", "-6", "route", "del", p.String(), "dev", iface)
	}
	return fmt.Errorf("route %s: unsupported address family", p)
}

// DeleteLink removes a Linux network interface (used for kernel WireGuard
// leftover cleanup in `labctl down`).
func (r *Runner) DeleteLink(iface string) error {
	return r.exec("ip", "link", "del", "dev", iface)
}

// FlushIPRouteTable flushes all routes in a numbered Linux routing table for
// both address families, using the same table number in the v4 and v6 tables.
func (r *Runner) FlushIPRouteTable(table int) error {
	t := fmt.Sprintf("%d", table)
	v4Err := r.exec("ip", "route", "flush", "table", t)
	v6Err := r.exec("ip", "-6", "route", "flush", "table", t)
	return errors.Join(v4Err, v6Err)
}
