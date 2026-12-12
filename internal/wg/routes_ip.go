// Linux (iproute2) counterparts of the ifconfig/route helpers above.
//
// These carry no build tag on purpose: the argv shape is platform independent
// (ip is only ever handed strings), and the recorder tests have to run under
// the darwin host's `go test ./...` — a //go:build linux file would be skipped
// there because the test binary cannot be cross-compiled with an executor.
package wg

import (
	"fmt"
	"net/netip"
)

// ipOnlyIPv4 explains the Linux layer's IPv4-only scope this round.
func ipOnlyIPv4(what string, prefix netip.Prefix) error {
	return fmt.Errorf("%s %s: only IPv4 is supported this round", what, prefix)
}

// SetIPAddress assigns addr to iface, the Linux counterpart of SetAddress:
// `ip address add` also installs the connected route for the interface subnet.
func (r *Runner) SetIPAddress(iface string, addr netip.Prefix) error {
	if !addr.Addr().Is4() {
		return ipOnlyIPv4("interface address", addr)
	}
	return r.exec("ip", "address", "add", addr.String(), "dev", iface)
}

// LinkUp brings iface up, replacing ifconfig's trailing "up" argument.
func (r *Runner) LinkUp(iface string) error {
	return r.exec("ip", "link", "set", "dev", iface, "up")
}

// AddIPRoute sends prefix through iface.
func (r *Runner) AddIPRoute(iface string, prefix netip.Prefix) error {
	p := prefix.Masked()
	if !p.Addr().Is4() {
		return ipOnlyIPv4("route", p)
	}
	return r.exec("ip", "route", "add", p.String(), "dev", iface)
}

// DeleteIPRoute removes the route for prefix through iface. Unlike macOS route
// delete, iproute2 needs the interface, so the caller's iface is always passed.
func (r *Runner) DeleteIPRoute(iface string, prefix netip.Prefix) error {
	p := prefix.Masked()
	if !p.Addr().Is4() {
		return ipOnlyIPv4("route", p)
	}
	return r.exec("ip", "route", "del", p.String(), "dev", iface)
}

// DeleteLink removes a Linux network interface (used for kernel WireGuard
// leftover cleanup in `labctl down`).
func (r *Runner) DeleteLink(iface string) error {
	return r.exec("ip", "link", "del", "dev", iface)
}

// FlushIPRouteTable flushes all routes in a numbered Linux routing table.
func (r *Runner) FlushIPRouteTable(table int) error {
	return r.exec("ip", "route", "flush", "table", fmt.Sprintf("%d", table))
}
